// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

use axum::{
    Json,
    extract::{FromRef, FromRequest, FromRequestParts, OriginalUri, Request},
    http::{StatusCode, request::Parts},
    response::{IntoResponse, Response},
};
use serde::de::DeserializeOwned;
use std::str::FromStr;
use tracing::{debug, error};

use openhttpa_core::session::{AttestSession, SessionError, Side, StreamOpener, StreamSealer};
use openhttpa_headers::{HDR_ATTEST_BASE_ID, record::STREAM_CONTENT_TYPE};
use openhttpa_proto::AtbId;

use crate::atb_registry::AtbRegistry;

/// The session of a trusted request whose `Attest-Ticket` has been verified.
///
/// Extracting it checks the ticket MAC over the method, path, query, authority
/// and headers, and uses up the request number, so a request is never accepted
/// twice. Responses sealed with it only open as the answer to this request.
#[derive(Debug, Clone)]
pub struct OpenHttpaSession {
    pub session: AttestSession,
    request: u64,
}

impl OpenHttpaSession {
    /// Returns the session ID.
    #[must_use]
    pub fn id(&self) -> AtbId {
        self.session.state().id
    }

    /// Access the underlying session.
    #[must_use]
    pub const fn inner(&self) -> &AttestSession {
        &self.session
    }

    /// Returns the attestation transcript hash for this session.
    ///
    /// # Errors
    /// Returns [`Err`] if the session has expired.
    pub fn transcript_hash(&self) -> Result<[u8; 48], StatusCode> {
        self.session
            .peek_keys(|keys| keys.transcript_hash)
            .map_err(|_| StatusCode::UNAUTHORIZED)
    }

    /// Seal a serialisable value into an encrypted response.
    ///
    /// # Errors
    /// Returns [`Err`] if serialisation or encryption fails.
    ///
    /// # Panics
    ///
    /// Panics if the session mutex is poisoned.
    #[allow(clippy::result_large_err)]
    pub fn seal<T: serde::Serialize>(&self, value: &T) -> Result<Response, Response> {
        let plaintext = serde_json::to_vec(value).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Serialisation error: {e}"),
            )
                .into_response()
        })?;

        let (counter, ciphertext) = self
            .session
            .seal_response(self.request, &plaintext)
            .map_err(|e| (StatusCode::UNAUTHORIZED, e.to_string()).into_response())?;
        let mut res = Json(serde_json::json!({
            "nonce": counter,
            "ciphertext": hex::encode(ciphertext),
        }))
        .into_response();
        res.headers_mut().insert(
            &*HDR_ATTEST_BASE_ID,
            http::HeaderValue::from_str(&self.id().to_string())
                .expect("AtbId is a valid header value"),
        );
        Ok(res)
    }

    /// Seal a stream of serialisable values into an encrypted response stream,
    /// one JSON value per line. Frames don't show where one value ends, or when
    /// it was ready, see [`StreamSealer::seal_all`].
    #[allow(clippy::missing_panics_doc)]
    pub fn seal_stream<St, T>(self, stream: St) -> Response
    where
        St: futures::Stream<Item = Result<T, LlmError>> + Send + 'static,
        T: serde::Serialize + Send + 'static,
    {
        use futures::StreamExt;
        let chunks = stream.map(|item| {
            let mut plaintext =
                serde_json::to_vec(&item?).map_err(|e| LlmError::Transport(e.to_string()))?;
            plaintext.push(b'\n');
            Ok::<_, LlmError>(bytes::Bytes::from(plaintext))
        });
        let sealed = StreamSealer::new(self.session, Side::Server, self.request).seal_all(chunks);

        Response::builder()
            .header(http::header::CONTENT_TYPE, STREAM_CONTENT_TYPE)
            .body(axum::body::Body::from_stream(sealed))
            .expect("valid response builder")
    }
}

/// Marks a request whose ticket was verified, so that a handler can use several
/// of the extractors below.
#[derive(Clone)]
struct VerifiedTicket {
    base_id: AtbId,
    request: u64,
}

/// [`verify_ticket`], unless it already ran for this request.
#[allow(clippy::result_large_err)]
pub(crate) fn verify_ticket_once(
    parts: &mut Parts,
    session: &AttestSession,
) -> Result<u64, Response> {
    let base_id = session.id();
    if let Some(v) = parts.extensions.get::<VerifiedTicket>()
        && v.base_id == base_id
    {
        return Ok(v.request);
    }
    let request = verify_ticket(parts, session)?;
    parts.extensions.insert(VerifiedTicket { base_id, request });
    Ok(request)
}

/// Check the `Attest-Ticket` MAC and use up the request number.
#[allow(clippy::result_large_err)]
pub(crate) fn verify_ticket(parts: &Parts, session: &AttestSession) -> Result<u64, Response> {
    // Use the original URI if this request was nested (e.g. under /api), so
    // that the path matches what the client sent.
    let uri = parts
        .extensions
        .get::<OriginalUri>()
        .map_or(&parts.uri, |u| &u.0);

    // RFC 7230 §5.4: for HTTP/1.1 origin-form requests the URI has no authority
    // component; fall back to the mandatory Host header.
    let host = parts.headers.get(http::header::HOST);
    let authority = uri
        .authority()
        .map(http::uri::Authority::as_str)
        .or_else(|| host.and_then(|v| v.to_str().ok()))
        .unwrap_or("");

    session
        .accept_ticket(
            parts.method.as_str(),
            uri.path(),
            uri.query(),
            authority,
            &parts.headers,
        )
        .map_err(|e| {
            error!(
                base_id = %session.id(),
                method = %parts.method,
                path = uri.path(),
                error = %e,
                "Trusted request refused"
            );
            (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
                .into_response()
        })
}

impl<S> FromRequestParts<S> for OpenHttpaSession
where
    AtbRegistry: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let registry = AtbRegistry::from_ref(state);

        let base_id_header = parts.headers.get(&*HDR_ATTEST_BASE_ID);
        let base_id_str = base_id_header
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                error!("Missing Attest-Base-ID header");
                (StatusCode::UNAUTHORIZED, "Missing Attest-Base-ID").into_response()
            })?;

        let base_id = AtbId::from_str(base_id_str).map_err(|_| {
            error!(header = %base_id_str, "Invalid Attest-Base-ID format");
            (StatusCode::UNAUTHORIZED, "Invalid Attest-Base-ID format").into_response()
        })?;

        let session = registry.get(&base_id).ok_or_else(|| {
            error!(base_id = %base_id, "Session not found in registry (expired?)");
            (StatusCode::FORBIDDEN, "Session not found or expired").into_response()
        })?;

        debug!(base_id = %base_id, "Session matched");

        let request = verify_ticket_once(parts, &session)?;
        Ok(Self { session, request })
    }
}

/// The decrypted JSON body of a trusted request.
pub struct EncryptedJson<T>(pub T);

#[derive(serde::Deserialize)]
struct CiphertextBody {
    ciphertext: String,
}

impl<S, T> FromRequest<S> for EncryptedJson<T>
where
    T: DeserializeOwned + Send,
    AtbRegistry: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let (mut parts, body) = req.into_parts();
        let session =
            <OpenHttpaSession as FromRequestParts<S>>::from_request_parts(&mut parts, state)
                .await?;

        let Json(body_data): Json<CiphertextBody> =
            Json::from_request(Request::from_parts(parts, body), state)
                .await
                .map_err(IntoResponse::into_response)?;
        let ciphertext = hex::decode(&body_data.ciphertext)
            .map_err(|_| (StatusCode::BAD_REQUEST, "Invalid ciphertext hex").into_response())?;

        let plaintext = session
            .session
            .open_request(session.request, ciphertext)
            .map_err(|e| {
                error!(error = %e, "Decryption failed");
                let status = match e {
                    SessionError::Aead => StatusCode::BAD_REQUEST,
                    _ => StatusCode::UNAUTHORIZED,
                };
                (status, "Decryption failed").into_response()
            })?;

        let value = serde_json::from_slice(&plaintext).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                format!("Invalid plaintext JSON: {e}"),
            )
                .into_response()
        })?;

        Ok(Self(value))
    }
}

/// The decrypted body of a streamed trusted request.
///
/// It yields an error if the body is not authentic or stops before its
/// authenticated end, so act on the whole body only once the stream has ended
/// without one.
pub struct EncryptedStream(pub futures::stream::BoxStream<'static, Result<bytes::Bytes, LlmError>>);

impl<S> FromRequest<S> for EncryptedStream
where
    S: Send + Sync,
    AtbRegistry: FromRef<S>,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        use futures::StreamExt;
        let (mut parts, body) = req.into_parts();
        let session =
            <OpenHttpaSession as FromRequestParts<S>>::from_request_parts(&mut parts, state)
                .await?;
        let opened = StreamOpener::new(session.session, Side::Server, session.request)
            .open_all(body.into_data_stream());
        Ok(Self(
            opened
                .map(|r| r.map_err(|e| LlmError::Transport(e.to_string())))
                .boxed(),
        ))
    }
}

// Mock LlmError for server side if not imported
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum LlmError {
    #[error("transport error: {0}")]
    Transport(String),
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use ax_test::TestClient;
    use axum::{Router, routing::post};
    use openhttpa_crypto::hkdf::SessionKeys;
    use openhttpa_proto::{CipherSuite, ProtocolVersion};
    use std::time::Instant;

    // Helper to create a registry with a valid session
    fn setup_registry() -> (AtbRegistry, AtbId) {
        let registry = AtbRegistry::new();
        let id = AtbId::new();
        let keys = SessionKeys {
            master_secret: std::array::from_fn::<u8, 48, _>(|_| rand::random()).to_vec(),
            client_write_key: rand::random::<[u8; 32]>().to_vec(),
            server_write_key: rand::random::<[u8; 32]>().to_vec(),
            client_write_iv: rand::random::<[u8; 12]>().to_vec(),
            server_write_iv: rand::random::<[u8; 12]>().to_vec(),
            client_mac_key: std::array::from_fn::<u8, 48, _>(|_| rand::random()).to_vec(),
            server_mac_key: std::array::from_fn::<u8, 48, _>(|_| rand::random()).to_vec(),
            resumption_master_secret: std::array::from_fn::<u8, 48, _>(|_| rand::random()).to_vec(),
            transcript_hash: std::array::from_fn::<u8, 48, _>(|_| rand::random()),
        };
        registry
            .insert(AttestSession::new(
                id.clone(),
                CipherSuite::X25519Aes256GcmSha384,
                ProtocolVersion::V2,
                keys,
                Instant::now() + std::time::Duration::from_secs(3600),
                openhttpa_core::ReplayStrategy::default(),
                None,
            ))
            .expect("test registry insert failed");
        (registry, id)
    }

    #[tokio::test]
    async fn test_session_extractor_missing_header() {
        let registry = AtbRegistry::new();
        let app = Router::new()
            .route("/test", post(|_s: OpenHttpaSession| async { "ok" }))
            .with_state(registry);

        let client = TestClient::new(app);
        let res = client.post("/test").send().await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_session_extractor_invalid_id() {
        let registry = AtbRegistry::new();
        let app = Router::new()
            .route("/test", post(|_s: OpenHttpaSession| async { "ok" }))
            .with_state(registry);

        let client = TestClient::new(app);
        let res = client
            .post("/test")
            .header(HDR_ATTEST_BASE_ID.as_str(), "not-a-uuid")
            .send()
            .await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_session_extractor_not_found() {
        let registry = AtbRegistry::new();
        let app = Router::new()
            .route("/test", post(|_s: OpenHttpaSession| async { "ok" }))
            .with_state(registry);

        let client = TestClient::new(app);
        let res = client
            .post("/test")
            .header(HDR_ATTEST_BASE_ID.as_str(), &AtbId::new().to_string())
            .send()
            .await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn test_encrypted_json_missing_ticket() {
        let (registry, id) = setup_registry();
        let app = Router::new()
            .route(
                "/test",
                post(|_s: EncryptedJson<serde_json::Value>| async { "ok" }),
            )
            .with_state(registry);

        let client = TestClient::new(app);
        let res = client
            .post("/test")
            .header(HDR_ATTEST_BASE_ID.as_str(), &id.to_string())
            .send()
            .await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    mod ax_test {
        use axum::{Router, body::Body, response::Response};
        use tower::ServiceExt;

        pub struct TestClient {
            app: Router,
        }

        impl TestClient {
            pub fn new(app: Router) -> Self {
                Self { app }
            }

            pub fn post(&self, path: &str) -> RequestBuilder {
                RequestBuilder {
                    app: self.app.clone(),
                    path: path.to_owned(),
                    headers: http::HeaderMap::new(),
                }
            }
        }

        pub struct RequestBuilder {
            app: Router,
            path: String,
            headers: http::HeaderMap,
        }

        impl RequestBuilder {
            pub fn header(mut self, key: &str, value: &str) -> Self {
                self.headers.insert(
                    http::HeaderName::from_bytes(key.as_bytes()).unwrap(),
                    http::HeaderValue::from_str(value).unwrap(),
                );
                self
            }

            pub async fn send(self) -> Response {
                let mut req = http::Request::builder().method("POST").uri(self.path);

                for (k, v) in self.headers {
                    req = req.header(k.unwrap(), v);
                }

                let req = req.body(Body::empty()).unwrap();
                self.app.oneshot(req).await.unwrap()
            }

            pub async fn send_with_body(self, b: String) -> Response {
                let mut req = http::Request::builder().method("POST").uri(self.path);
                req = req.header(http::header::CONTENT_TYPE, "application/json");

                for (k, v) in self.headers {
                    req = req.header(k.unwrap(), v);
                }

                let req = req.body(Body::from(b)).unwrap();
                self.app.oneshot(req).await.unwrap()
            }
        }
    }

    /// A ticket the client would send for `POST http://localhost/test`.
    fn valid_ticket(registry: &AtbRegistry, id: &AtbId, authority: &str) -> String {
        use hmac::{KeyInit, Mac};
        let mut headers = http::HeaderMap::new();
        headers.insert(
            &*HDR_ATTEST_BASE_ID,
            http::HeaderValue::from_str(&id.to_string()).unwrap(),
        );
        let ahl = openhttpa_headers::canonicalize_ahl("POST", "/test", None, authority, &headers)
            .unwrap();
        let mac = registry
            .get(id)
            .unwrap()
            .peek_keys(|k| {
                let mut mac =
                    hmac::Hmac::<sha2::Sha384>::new_from_slice(&k.client_mac_key).unwrap();
                mac.update(&1u64.to_be_bytes());
                mac.update(&ahl);
                mac.finalize().into_bytes().to_vec()
            })
            .unwrap();
        let ticket = openhttpa_headers::encode_attest_ticket(1, &mac, None);
        ticket.to_str().unwrap().to_owned()
    }

    #[tokio::test]
    async fn test_encrypted_json_bad_mac() {
        let (registry, id) = setup_registry();
        let app = Router::new()
            .route(
                "/test",
                post(|_s: EncryptedJson<serde_json::Value>| async { "ok" }),
            )
            .with_state(registry);

        let client = TestClient::new(app);

        let bad_mac: [u8; 48] = std::array::from_fn::<u8, 48, _>(|_| rand::random());
        let t_hv = openhttpa_headers::encode_attest_ticket(12345, &bad_mac, None);

        let body = serde_json::json!({ "ciphertext": "000000" }).to_string();

        // SEC-04 requires a Host header; include one so we reach the MAC check.
        let res = client
            .post("/test")
            .header(HDR_ATTEST_BASE_ID.as_str(), &id.to_string())
            .header("Attest-Ticket", t_hv.to_str().unwrap())
            .header("Host", "localhost")
            .send_with_body(body)
            .await;

        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    /// SEC-04: Requests without a Host header or URI authority are refused, even if the MAC
    /// covers the missing authority.
    #[tokio::test]
    async fn test_encrypted_json_missing_authority_rejected() {
        let (registry, id) = setup_registry();
        let app = Router::new()
            .route(
                "/test",
                post(|_s: EncryptedJson<serde_json::Value>| async { "ok" }),
            )
            .with_state(registry.clone());

        let client = TestClient::new(app);

        let ticket = valid_ticket(&registry, &id, "");
        let body = serde_json::json!({ "ciphertext": "000000" }).to_string();

        let res = client
            .post("/test")
            .header(HDR_ATTEST_BASE_ID.as_str(), &id.to_string())
            .header("Attest-Ticket", &ticket)
            .send_with_body(body)
            .await;

        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_session_extractor_malformed_id() {
        let (registry, _id) = setup_registry();
        let app = Router::new()
            .route("/test", post(|_s: OpenHttpaSession| async { "ok" }))
            .with_state(registry);

        let client = TestClient::new(app);
        let res = client
            .post("/test")
            .header(HDR_ATTEST_BASE_ID.as_str(), "not-a-uuid")
            .send()
            .await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_encrypted_json_invalid_ciphertext() {
        let (registry, id) = setup_registry();
        let app = Router::new()
            .route(
                "/test",
                post(|_s: EncryptedJson<serde_json::Value>| async { "ok" }),
            )
            .with_state(registry.clone());

        let client = TestClient::new(app);

        let ticket = valid_ticket(&registry, &id, "localhost");

        let body = serde_json::json!({ "ciphertext": "@@!invalid-base64" }).to_string();

        let res = client
            .post("/test")
            .header(HDR_ATTEST_BASE_ID.as_str(), &id.to_string())
            .header("Attest-Ticket", &ticket)
            .header("Host", "localhost")
            .send_with_body(body)
            .await;

        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn test_encrypted_json_decryption_failure() {
        let (registry, id) = setup_registry();
        let app = Router::new()
            .route(
                "/test",
                post(|_s: EncryptedJson<serde_json::Value>| async { "ok" }),
            )
            .with_state(registry.clone());

        let client = TestClient::new(app);

        let ticket = valid_ticket(&registry, &id, "localhost");

        let body = serde_json::json!({ "ciphertext": "00".repeat(32) }).to_string();

        let res = client
            .post("/test")
            .header(HDR_ATTEST_BASE_ID.as_str(), &id.to_string())
            .header("Attest-Ticket", &ticket)
            .header("Host", "localhost")
            .send_with_body(body)
            .await;

        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn test_encrypted_json_payload_too_large() {
        let (registry, id) = setup_registry();
        let app = Router::new()
            .route(
                "/test",
                post(|_s: EncryptedJson<serde_json::Value>| async { "ok" }),
            )
            .with_state(registry.clone());

        let client = TestClient::new(app);

        let ticket = valid_ticket(&registry, &id, "localhost");

        // Axum Json extractor defaults to 2MB limit. We generate 3MB.
        let massive_ciphertext = "A".repeat(3 * 1024 * 1024);
        let body = serde_json::json!({ "ciphertext": massive_ciphertext }).to_string();

        let res = client
            .post("/test")
            .header(HDR_ATTEST_BASE_ID.as_str(), &id.to_string())
            .header("Attest-Ticket", &ticket)
            .header("Host", "localhost")
            .send_with_body(body)
            .await;

        assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }
}
