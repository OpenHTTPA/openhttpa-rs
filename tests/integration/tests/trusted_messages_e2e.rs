// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

//! What an attacker on the network can do to trusted requests, responses and
//! streams after the handshake: reorder, withhold, cut short, redirect, replay.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::response::IntoResponse as _;
use axum::routing::{get, post};
use bytes::Bytes;
use futures::StreamExt as _;
use http_body_util::BodyExt as _;
use openhttpa_attestation::{MockVerifier, QuoteVerifier};
use openhttpa_client::OpenHttpaClient;
use openhttpa_client::builder::OpenHttpaClientBuilder;
use openhttpa_server::extractors::{EncryptedJson, EncryptedStream, LlmError, OpenHttpaSession};
use openhttpa_server::{
    AttestWsHandler, AttestWsSession, AttestWsState, OpenHttpaServerBuilder, TrRequestLayer,
    WsPayload, attested_ws_upgrade,
};
use openhttpa_tee::mock::MockTeeProvider;
use openhttpa_tee::provider::TeeProvider;
use openhttpa_transport::connection::{
    AttestTransport, SendError, TransportBody, TransportRequest, TransportResponse, full_body,
    full_body_from_stream,
};
use openhttpa_transport::reqwest_adapter::ReqwestTransport;

/// What the attacker does to the next trusted messages.
#[derive(Clone, Copy, PartialEq)]
enum Attack {
    None,
    /// Drop the response, keeping a copy.
    Withhold,
    /// Answer with the withheld response.
    AnswerWithWithheld,
    /// Cut this many frames off the end of the response stream.
    CutResponse(usize),
    /// Cut this many frames off the end of the request stream.
    CutRequest(usize),
    /// Send the request to another path.
    Redirect(&'static str),
    /// Claim that the session never ends.
    Expires(&'static str),
}

struct Wire {
    inner: ReqwestTransport,
    attack: Mutex<Attack>,
    kept: Mutex<Option<Bytes>>,
}

fn cut_frames(raw: &Bytes, n: usize) -> Bytes {
    let mut starts = vec![];
    let mut at = 0;
    while at < raw.len() {
        starts.push(at);
        let len = u32::from_be_bytes(raw[at..at + 4].try_into().unwrap()) & 0x7fff_ffff;
        at += 12 + len as usize;
    }
    raw.slice(..starts[starts.len() - n])
}

impl AttestTransport for Wire {
    fn send(
        &self,
        mut req: TransportRequest,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<TransportResponse, SendError>> + Send + '_>,
    > {
        Box::pin(async move {
            let trusted = req.headers.contains_key("attest-ticket");
            let now = *self.attack.lock().unwrap();
            let attack = if trusted || matches!(now, Attack::Expires(_)) {
                now
            } else {
                Attack::None
            };
            match attack {
                Attack::Redirect(path) => {
                    let mut parts = req.uri.into_parts();
                    parts.path_and_query = Some(path.parse().unwrap());
                    req.uri = http::Uri::from_parts(parts).unwrap();
                }
                Attack::CutRequest(n) => {
                    let raw = req.body.collect().await.unwrap().to_bytes();
                    req.body = full_body(cut_frames(&raw, n).to_vec());
                }
                _ => {}
            }
            let mut resp = self.inner.send(req).await?;
            match attack {
                Attack::Withhold => {
                    let raw = resp.body.collect().await.unwrap().to_bytes();
                    *self.kept.lock().unwrap() = Some(raw);
                    return Err(SendError::Connection("dropped".into()));
                }
                Attack::AnswerWithWithheld => {
                    let kept = self.kept.lock().unwrap().clone().unwrap();
                    resp.body = full_body(kept.to_vec());
                }
                Attack::Expires(secs) if resp.headers.contains_key("attest-expires") => {
                    resp.headers.insert("attest-expires", secs.parse().unwrap());
                }
                Attack::CutResponse(n) => {
                    let raw = resp.body.collect().await.unwrap().to_bytes();
                    resp.body = full_body(cut_frames(&raw, n).to_vec());
                }
                _ => {}
            }
            Ok(resp)
        })
    }
}

async fn echo(
    session: OpenHttpaSession,
    EncryptedJson(v): EncryptedJson<serde_json::Value>,
) -> impl axum::response::IntoResponse {
    session.seal(&v)
}

/// Answers with the number of bytes received, or the error that ended the body.
async fn count(session: OpenHttpaSession, mut body: EncryptedStream) -> axum::response::Response {
    let mut n = 0;
    while let Some(chunk) = body.0.next().await {
        match chunk {
            Ok(c) => n += c.len(),
            Err(e) => return (http::StatusCode::BAD_REQUEST, e.to_string()).into_response(),
        }
    }
    session.seal_stream(futures::stream::iter([Ok::<_, LlmError>(n)]))
}

async fn words(
    session: OpenHttpaSession,
    _body: EncryptedStream,
) -> impl axum::response::IntoResponse {
    session.seal_stream(futures::stream::iter(
        ["one", "two", "three"].map(Ok::<_, LlmError>),
    ))
}

struct WsEcho;

impl AttestWsHandler for WsEcho {
    async fn handle(&self, mut ws: AttestWsSession) {
        while let Some(Ok(WsPayload::Text(t))) = ws.recv().await {
            if ws.send_text(&t).await.is_err() {
                return;
            }
        }
        let _ = ws.close().await;
    }
}

/// Mock attestation, or this TDX guest's own if `OPENHTTPA_TEST_REAL_TDX` is set.
fn attestation() -> (Arc<dyn TeeProvider>, Arc<dyn QuoteVerifier>) {
    #[cfg(feature = "tee-hardware")]
    if std::env::var_os("OPENHTTPA_TEST_REAL_TDX").is_some() {
        use openhttpa_attestation::tdx_dcap_verifier::{TdxDcapVerifier, TdxPolicy};
        use openhttpa_tee::{QuoteRequest, tdx::TdxTeeProvider};
        let request = QuoteRequest {
            report_data: [0; 64],
        };
        let quote = TdxTeeProvider.generate_quote(&request).expect("TDX quote");
        let mrtd: [u8; 48] = quote.raw[184..232].try_into().unwrap();
        let verifier = TdxDcapVerifier::new(TdxPolicy::cloud_host(vec![mrtd]));
        return (Arc::new(TdxTeeProvider), Arc::new(verifier));
    }
    (
        Arc::new(MockTeeProvider::default()),
        Arc::new(MockVerifier::default()),
    )
}

async fn setup() -> (Arc<OpenHttpaClient>, Arc<Wire>, std::net::SocketAddr) {
    let (tee, verifier) = attestation();
    let executor = Arc::new(openhttpa_core::handshake::AtHsExecutor::with_config(
        vec![],
        vec![openhttpa_proto::ProtocolVersion::V2],
        false,
        true,
    ));
    let builder = OpenHttpaServerBuilder::new()
        .with_executor(executor)
        .with_tee_provider(tee.clone())
        .with_verifier(verifier.clone());
    let registry = builder.registry.clone();
    let app = builder.build().merge(
        axum::Router::new()
            .route("/echo", post(echo))
            .route("/count", post(count))
            .route("/count-other", post(count))
            .route("/words", post(words))
            .route(
                "/state",
                get(|s: OpenHttpaSession| async move { s.seal(&"state") }),
            )
            .route_layer(TrRequestLayer::new(registry.clone()))
            .with_state(registry.clone()),
    );
    let ws = Arc::new(AttestWsState::new(registry, Arc::new(WsEcho)));
    let app = app.merge(
        axum::Router::new()
            .route("/ws", get(attested_ws_upgrade::<WsEcho>))
            .with_state(ws),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let wire = Arc::new(Wire {
        inner: ReqwestTransport::new(),
        attack: Mutex::new(Attack::None),
        kept: Mutex::new(None),
    });
    let client = OpenHttpaClientBuilder::default()
        .server_uri(format!("http://{addr}").parse().unwrap())
        .tee_provider(tee)
        .verifier(verifier)
        .transport(wire.clone())
        .require_preflight(true)
        .build();
    (Arc::new(client), wire, addr)
}

fn body(chunks: &[&'static str]) -> TransportBody {
    let chunks: Vec<_> = chunks
        .iter()
        .map(|c| Ok::<_, std::io::Error>(Bytes::from_static(c.as_bytes())))
        .collect();
    full_body_from_stream(futures::stream::iter(chunks))
}

async fn read_all(b: TransportBody) -> Result<Vec<u8>, String> {
    let mut s = b.into_data_stream();
    let mut out = vec![];
    while let Some(c) = s.next().await {
        out.extend_from_slice(&c.map_err(|e| e.to_string())?);
    }
    Ok(out)
}

#[tokio::test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "release builds refuse simulated hardware"
)]
async fn a_withheld_response_cannot_answer_a_later_request() {
    let (client, wire, _) = setup().await;
    let s = client.attest_handshake().await.unwrap();
    *wire.attack.lock().unwrap() = Attack::Withhold;
    assert!(
        client
            .trusted_request(&s, "POST", "/echo", b"\"A\"")
            .await
            .is_err()
    );
    *wire.attack.lock().unwrap() = Attack::AnswerWithWithheld;
    let got = client.trusted_request(&s, "POST", "/echo", b"\"B\"").await;
    assert!(got.is_err(), "the answer to A was accepted for B: {got:?}");

    // Neither the loss nor the forgery breaks the session.
    *wire.attack.lock().unwrap() = Attack::None;
    let got = client.trusted_request(&s, "POST", "/echo", b"\"C\"").await;
    assert_eq!(got.unwrap(), b"\"C\"");
}

#[tokio::test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "release builds refuse simulated hardware"
)]
async fn concurrent_requests_each_get_their_own_answer() {
    let (client, _, _) = setup().await;
    let s = client.attest_handshake().await.unwrap();
    let answers = futures::future::join_all((0..40).map(|i| {
        let (client, s) = (client.clone(), s.clone());
        async move {
            let r = client
                .trusted_request(&s, "POST", "/echo", i.to_string().as_bytes())
                .await;
            (i, r)
        }
    }))
    .await;
    for (i, r) in answers {
        assert_eq!(r.unwrap(), i.to_string().into_bytes());
    }
}

#[tokio::test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "release builds refuse simulated hardware"
)]
async fn streams_of_many_chunks_work_and_leave_the_session_usable() {
    let (client, _, _) = setup().await;
    let s = client.attest_handshake().await.unwrap();
    for _ in 0..3 {
        let r = client
            .trusted_request_streaming(&s, "POST", "/count", body(&["a"; 50]))
            .await
            .unwrap();
        assert_eq!(read_all(r).await.unwrap(), b"50\n");
    }
    let got = client.trusted_request(&s, "POST", "/echo", b"1").await;
    assert_eq!(got.unwrap(), b"1");
}

#[tokio::test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "release builds refuse simulated hardware"
)]
async fn a_stream_cut_at_a_frame_boundary_is_an_error() {
    let (client, wire, _) = setup().await;
    let s = client.attest_handshake().await.unwrap();
    for n in 1..=3 {
        *wire.attack.lock().unwrap() = Attack::CutResponse(n);
        let r = client
            .trusted_request_streaming(&s, "POST", "/words", body(&["x"]))
            .await
            .unwrap();
        assert!(read_all(r).await.is_err(), "missing {n} response frames");

        *wire.attack.lock().unwrap() = Attack::CutRequest(n);
        let r = client
            .trusted_request_streaming(&s, "POST", "/count", body(&["x", "y", "z"]))
            .await;
        assert!(r.is_err(), "missing {n} request frames");
    }
}

#[tokio::test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "release builds refuse simulated hardware"
)]
async fn a_streamed_request_cannot_be_redirected() {
    let (client, wire, _) = setup().await;
    let s = client.attest_handshake().await.unwrap();
    *wire.attack.lock().unwrap() = Attack::Redirect("/count-other");
    let r = client
        .trusted_request_streaming(&s, "POST", "/count", body(&["x"]))
        .await;
    assert!(r.is_err(), "the server accepted the stream on another path");
}

#[tokio::test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "release builds refuse simulated hardware"
)]
async fn a_session_id_alone_opens_nothing_and_requests_do_not_replay() {
    let (client, _, addr) = setup().await;
    let s = client.attest_handshake().await.unwrap();
    let id = s.state().id.to_string();
    let http = reqwest::Client::new();
    let url = format!("http://{addr}/state");

    let bare = http.get(&url).header("attest-base-id", &id).send().await;
    assert_eq!(bare.unwrap().status().as_u16(), 401);

    let forged = openhttpa_headers::encode_attest_ticket(1, &[7; 48], None);
    let forged = http
        .get(&url)
        .header("attest-base-id", &id)
        .header("attest-ticket", forged)
        .send()
        .await;
    assert_eq!(forged.unwrap().status().as_u16(), 401);

    let got = client.trusted_request(&s, "GET", "/state", b"").await;
    assert_eq!(got.unwrap(), b"\"state\"");
}

/// A WebSocket client, written from the docs of `openhttpa_server::ws`.
mod ws_client {
    use futures::{SinkExt as _, StreamExt as _};
    use openhttpa_core::session::AttestSession;
    use openhttpa_crypto::aead::{AeadAlgorithm, AeadKey, AeadNonce};
    use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest as _};

    type Socket = tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >;

    /// The headers of a genuine upgrade request to `/ws`.
    pub fn ticket(s: &AttestSession, addr: std::net::SocketAddr) -> (u64, http::HeaderMap) {
        let mut headers = http::HeaderMap::new();
        let (request, _) = s
            .seal_request(
                "GET",
                "/ws",
                None,
                &addr.to_string(),
                &mut headers,
                b"",
                None,
            )
            .unwrap();
        (request, headers)
    }

    pub async fn connect(
        addr: std::net::SocketAddr,
        path: &str,
        headers: &http::HeaderMap,
    ) -> Result<(Socket, http::Response<Option<Vec<u8>>>), String> {
        let mut req = format!("ws://{addr}{path}").into_client_request().unwrap();
        req.headers_mut().extend(headers.clone());
        tokio_tungstenite::connect_async(req)
            .await
            .map_err(|e| e.to_string())
    }

    fn key(s: &AttestSession, request: u64, side: &str, n: u64) -> (AeadKey, [u8; 12]) {
        let master = s
            .peek_keys(|k| Ok::<_, std::convert::Infallible>(k.master_secret.clone()))
            .unwrap()
            .unwrap();
        let hkdf = openhttpa_crypto::hkdf::HkdfExpander::extract_sha384(
            &request.to_be_bytes(),
            master.as_ref(),
        )
        .unwrap();
        let expand = |what: &str, len| {
            hkdf.expand(format!("openhttpa_v2_ws_{side}_{what}").as_bytes(), len)
                .unwrap()
        };
        let mut nonce: [u8; 12] = expand("iv", 12).as_bytes().try_into().unwrap();
        for (b, c) in nonce[4..].iter_mut().zip(n.to_be_bytes()) {
            *b ^= c;
        }
        (
            AeadKey::new(AeadAlgorithm::Aes256Gcm, expand("key", 32).as_bytes()).unwrap(),
            nonce,
        )
    }

    pub fn frame(s: &AttestSession, request: u64, n: u64, text: &str) -> Message {
        let (key, nonce) = key(s, request, "client", n);
        let aad = openhttpa_headers::record::request_aad(&s.id().to_string());
        let mut messages = Vec::new();
        openhttpa_headers::record::push_message(&mut messages, 0, text.as_bytes()).unwrap();
        let mut data = openhttpa_headers::record::pad(&messages);
        key.seal_in_place(&AeadNonce(nonce), &aad, &mut data)
            .unwrap();
        Message::Binary([&nonce[..], &data].concat().into())
    }

    /// Send `m` and return the server's next message, if it answers.
    pub async fn exchange(
        socket: &mut Socket,
        m: Message,
        s: &AttestSession,
        request: u64,
    ) -> Option<String> {
        socket.send(m).await.ok()?;
        loop {
            let frame = next_frame(socket).await?;
            if let Some(text) = open(&frame, s, request).pop() {
                return Some(text);
            }
        }
    }

    pub async fn next_frame(socket: &mut Socket) -> Option<Vec<u8>> {
        match socket.next().await {
            Some(Ok(Message::Binary(raw))) => Some(raw.to_vec()),
            _ => None,
        }
    }

    /// The messages in a frame from the server.
    pub fn open(raw: &[u8], s: &AttestSession, request: u64) -> Vec<String> {
        let (key, _) = key(s, request, "server", 0);
        let aad = openhttpa_headers::record::request_aad(&s.id().to_string());
        let mut data = raw[12..].to_vec();
        let plain = key
            .open_in_place(&AeadNonce(raw[..12].try_into().unwrap()), &aad, &mut data)
            .unwrap();
        let plain = openhttpa_headers::record::unpad(plain.to_vec()).unwrap();
        openhttpa_headers::record::messages(&plain)
            .unwrap()
            .into_iter()
            .map(|(_, text)| String::from_utf8(text.to_vec()).unwrap())
            .collect()
    }
}

#[tokio::test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "release builds refuse simulated hardware"
)]
async fn a_websocket_opens_only_with_its_own_unused_ticket() {
    let (client, _, addr) = setup().await;
    let s = client.attest_handshake().await.unwrap();

    // The session ID travels in the clear, so it proves nothing.
    let mut id_only = http::HeaderMap::new();
    id_only.insert("attest-base-id", s.id().to_string().parse().unwrap());
    let refused = ws_client::connect(addr, "/ws", &id_only).await.unwrap_err();
    assert!(refused.contains("401"), "{refused}");

    let (request, headers) = ws_client::ticket(&s, addr);
    assert!(ws_client::connect(addr, "/ws?x=1", &headers).await.is_err());
    let (mut a, _) = ws_client::connect(addr, "/ws", &headers).await.unwrap();
    let hello = ws_client::frame(&s, request, 1, "hello");
    let answer = ws_client::exchange(&mut a, hello.clone(), &s, request).await;
    assert_eq!(answer.as_deref(), Some("hello"));

    // Replaying the upgrade would replay `hello` and reuse the keys.
    let refused = ws_client::connect(addr, "/ws", &headers).await.unwrap_err();
    assert!(refused.contains("401"), "{refused}");

    // A second connection has other keys: frames don't carry over.
    let (request2, headers) = ws_client::ticket(&s, addr);
    let (mut b, _) = ws_client::connect(addr, "/ws", &headers).await.unwrap();
    assert_ne!(ws_client::frame(&s, request2, 1, "hello"), hello);
    assert!(
        ws_client::exchange(&mut b, hello, &s, request2)
            .await
            .is_none()
    );
}

#[tokio::test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "release builds refuse simulated hardware"
)]
async fn a_dropped_websocket_frame_ends_the_connection() {
    let (client, _, addr) = setup().await;
    let s = client.attest_handshake().await.unwrap();
    let (request, headers) = ws_client::ticket(&s, addr);
    let (mut ws, _) = ws_client::connect(addr, "/ws", &headers).await.unwrap();
    let second = ws_client::frame(&s, request, 2, "after a gap");
    assert!(
        ws_client::exchange(&mut ws, second, &s, request)
            .await
            .is_none()
    );
}

#[tokio::test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "release builds refuse simulated hardware"
)]
async fn browsers_send_the_ticket_as_a_subprotocol() {
    let (client, _, addr) = setup().await;
    let s = client.attest_handshake().await.unwrap();
    let (request, mut headers) = ws_client::ticket(&s, addr);
    let ticket = headers.remove("attest-ticket").unwrap();
    headers.clear();
    let ticket = ticket.to_str().unwrap().trim_end_matches('=');
    let ticket = ticket.replace('+', "-").replace('/', "_");
    let offer = format!("openhttpa, openhttpa.ticket.{}.{ticket}", s.id());
    headers.insert("sec-websocket-protocol", offer.parse().unwrap());
    let (mut ws, resp) = ws_client::connect(addr, "/ws", &headers).await.unwrap();
    assert_eq!(resp.headers()["sec-websocket-protocol"], "openhttpa");
    let hi = ws_client::frame(&s, request, 1, "hi");
    let answer = ws_client::exchange(&mut ws, hi, &s, request).await;
    assert_eq!(answer.as_deref(), Some("hi"));
}

#[tokio::test]
async fn an_absurd_session_lifetime_is_an_error_not_a_panic() {
    let (client, wire, _) = setup().await;
    *wire.attack.lock().unwrap() = Attack::Expires("18446744073709551615");
    assert!(client.attest_handshake().await.is_err());
}

/// What the network sees of a WebSocket must not depend on how many messages the
/// server sends or when they are ready.
#[tokio::test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "release builds refuse simulated hardware"
)]
async fn websocket_frames_do_not_show_the_messages() {
    let (client, _, addr) = setup().await;
    let s = client.attest_handshake().await.unwrap();
    let mut seen = Vec::new();
    for burst in [1, 7] {
        let (request, headers) = ws_client::ticket(&s, addr);
        let (mut ws, _) = ws_client::connect(addr, "/ws", &headers).await.unwrap();
        for n in 1..=burst {
            use futures::SinkExt as _;
            let word = ws_client::frame(&s, request, n, "word");
            ws.send(word).await.unwrap();
        }
        let (mut lengths, mut messages) = (Vec::new(), 0);
        while let Ok(frame) =
            tokio::time::timeout(Duration::from_millis(400), ws_client::next_frame(&mut ws)).await
        {
            let frame = frame.expect("the connection stays open");
            messages += ws_client::open(&frame, &s, request).len();
            lengths.push(frame.len());
        }
        assert_eq!(messages as u64, burst);
        seen.push(lengths);
    }
    assert_eq!(seen[0], seen[1]);
    assert_eq!(
        seen[0].len(),
        40,
        "until a full second passed without messages"
    );
}
