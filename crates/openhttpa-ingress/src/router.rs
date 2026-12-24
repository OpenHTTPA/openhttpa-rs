// SPDX-License-Identifier: Apache-2.0 OR MIT

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Method, Request, Response, StatusCode};
use openhttpa_core::handshake::AtHsExecutor;

/// Maximum allowed HTTP request body size (2 MiB) to prevent unauthenticated OOM DoS.
const MAX_INGRESS_BODY_BYTES: usize = 2 * 1024 * 1024;
use openhttpa_server::AtbRegistry;
use openhttpa_server::json_handshake::{JsonHandshake, JsonHandshakeError};
use openhttpa_tee::TeeProvider;
use serde::Deserialize;
use std::sync::Arc;
use tracing::{error, info, warn};

// In a real scenario, we'd use rdkafka. For this skeleton, we use a mock approach to simulate event bus dispatch.
pub struct IngressRouter {
    broker_url: String,
}

impl IngressRouter {
    pub async fn new(broker_url: &str) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        info!("Initializing Event Bus Router for broker: {}", broker_url);
        // let producer = ClientConfig::new().set("bootstrap.servers", broker_url).create()?;
        Ok(Self {
            broker_url: broker_url.to_string(),
        })
    }

    pub async fn dispatch_event(
        &self,
        topic: &str,
        payload: &[u8],
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        info!(
            "Dispatched event to {}, size: {} bytes on broker: {}",
            topic,
            payload.len(),
            self.broker_url
        );
        // producer.send(...)
        Ok(())
    }
}

#[derive(Deserialize)]
struct TrustedRequest {
    ciphertext: String,
}

pub async fn handle_request(
    req: Request<hyper::body::Incoming>,
    provider: Arc<dyn TeeProvider>,
    executor: Arc<AtHsExecutor>,
    registry: Arc<AtbRegistry>,
    router: Arc<IngressRouter>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    match (req.method(), req.uri().path()) {
        (&Method::POST, "/api/attest") => handle_handshake(req, provider, executor, registry).await,
        (&Method::POST, "/api/trusted-event") => handle_trusted_event(req, registry, router).await,
        _ => {
            let mut not_found = Response::new(Full::new(Bytes::from("Not Found")));
            *not_found.status_mut() = StatusCode::NOT_FOUND;
            Ok(not_found)
        }
    }
}

async fn handle_handshake(
    req: Request<hyper::body::Incoming>,
    provider: Arc<dyn TeeProvider>,
    executor: Arc<AtHsExecutor>,
    registry: Arc<AtbRegistry>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let whole_body = match Limited::new(req.into_body(), MAX_INGRESS_BODY_BYTES)
        .collect()
        .await
    {
        Ok(collected) => collected.to_bytes(),
        Err(_) => return Ok(bad_request("Request body too large or unreadable")),
    };
    let Ok(body) = serde_json::from_slice(&whole_body) else {
        return Ok(bad_request("Invalid JSON"));
    };
    let handshake = JsonHandshake {
        executor: &executor,
        registry: &registry,
        tee: &*provider,
        verifier: None,
        identity_key: None,
        ttl: std::time::Duration::from_secs(3600),
    };
    match handshake.answer(&body).await {
        Ok(response) => {
            let json = serde_json::to_vec(&response).unwrap_or_default();
            let mut res = Response::new(Full::new(Bytes::from(json)));
            res.headers_mut().insert(
                "Content-Type",
                hyper::header::HeaderValue::from_static("application/json"),
            );
            Ok(res)
        }
        Err(e) => {
            warn!("Handshake failed: {e}");
            Ok(match e {
                JsonHandshakeError::Invalid(_) => bad_request("Invalid key share"),
                JsonHandshakeError::Handshake(_) => forbidden("Forbidden"),
                JsonHandshakeError::Busy => internal_server_error("Failed to register session"),
            })
        }
    }
}

async fn handle_trusted_event(
    req: Request<hyper::body::Incoming>,
    registry: Arc<AtbRegistry>,
    router: Arc<IngressRouter>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let (parts, body) = req.into_parts();
    let header = |name: &str| parts.headers.get(name).and_then(|v| v.to_str().ok());

    let Some(atb_id) = header("attest-base-id").and_then(|v| v.parse().ok()) else {
        return Ok(bad_request("Missing or invalid Attest-Base-ID"));
    };
    let Some(session) = registry.get(&atb_id) else {
        return Ok(unauthorized("Session Not Found or Expired"));
    };

    // 1. Check the ticket before reading the body.
    let authority = parts
        .uri
        .authority()
        .map(|a| a.as_str())
        .or_else(|| header("host"))
        .unwrap_or("");
    let request = match session.accept_ticket(
        parts.method.as_str(),
        parts.uri.path(),
        parts.uri.query(),
        authority,
        &parts.headers,
    ) {
        Ok(n) => n,
        Err(e) => {
            warn!(base_id = %atb_id, error = %e, "Trusted event refused");
            return Ok(unauthorized("Invalid Attest-Ticket"));
        }
    };

    let whole_body = match Limited::new(body, MAX_INGRESS_BODY_BYTES).collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => return Ok(bad_request("Request body too large or unreadable")),
    };
    let trr: TrustedRequest = match serde_json::from_slice(&whole_body) {
        Ok(t) => t,
        Err(_) => return Ok(bad_request("Invalid JSON")),
    };
    let ciphertext = match hex::decode(&trr.ciphertext) {
        Ok(c) => c,
        Err(_) => return Ok(bad_request("Invalid Ciphertext Hex")),
    };

    // 2. Decrypt the request.
    let plaintext_bytes = match session.open_request(request, ciphertext) {
        Ok(p) => p,
        Err(_) => return Ok(forbidden("Decryption Failed")),
    };

    // 3. Dispatch to Event Bus
    if let Err(e) = router
        .dispatch_event("openhttpa.events", &plaintext_bytes)
        .await
    {
        error!("Event dispatch failed: {}", e);
        return Ok(internal_server_error("Event Bus Unavailable"));
    }

    // 4. Encrypt the response to this request.
    let (nonce, ciphertext) = match session.seal_response(request, br#"{"status":"logged"}"#) {
        Ok(v) => v,
        Err(_) => return Ok(internal_server_error("Response Encryption Failed")),
    };
    let resp_json = serde_json::json!({
        "nonce": nonce,
        "ciphertext": hex::encode(ciphertext),
    });

    let mut res = Response::new(Full::new(Bytes::from(resp_json.to_string())));
    res.headers_mut().insert(
        "Content-Type",
        "application/json".parse().expect("Valid header value"),
    );
    Ok(res)
}

fn bad_request(msg: &'static str) -> Response<Full<Bytes>> {
    let mut res = Response::new(Full::new(Bytes::from(msg)));
    *res.status_mut() = StatusCode::BAD_REQUEST;
    res
}

fn unauthorized(msg: &'static str) -> Response<Full<Bytes>> {
    let mut res = Response::new(Full::new(Bytes::from(msg)));
    *res.status_mut() = StatusCode::UNAUTHORIZED;
    res
}

fn forbidden(msg: &'static str) -> Response<Full<Bytes>> {
    let mut res = Response::new(Full::new(Bytes::from(msg)));
    *res.status_mut() = StatusCode::FORBIDDEN;
    res
}

fn internal_server_error(msg: &'static str) -> Response<Full<Bytes>> {
    let mut res = Response::new(Full::new(Bytes::from(msg)));
    *res.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use openhttpa_proto::{CipherSuite, ProtocolVersion};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn test_dispatch_event_mock() {
        let router = IngressRouter::new("mock://localhost").await.unwrap();
        assert!(router.dispatch_event("topic", b"payload").await.is_ok());
    }

    #[tokio::test]
    async fn test_ingress_edge_cases() {
        use openhttpa_tee::mock::MockTeeProvider;

        let provider = Arc::new(MockTeeProvider::default());
        let executor = Arc::new(AtHsExecutor::new(
            vec![CipherSuite::X25519MlKem768Aes256GcmSha384],
            vec![ProtocolVersion::V2],
        ));
        let registry = Arc::new(AtbRegistry::new());
        let ingress_router = Arc::new(IngressRouter::new("mock://localhost").await.unwrap());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let io = TokioIo::new(stream);
            let p1 = provider.clone();
            let e1 = executor.clone();
            let r1 = registry.clone();
            let ir1 = ingress_router.clone();
            let svc = service_fn(move |req| {
                handle_request(req, p1.clone(), e1.clone(), r1.clone(), ir1.clone())
            });
            let _ = http1::Builder::new().serve_connection(io, svc).await;

            // Accept one more connection for the next test
            let (stream, _) = listener.accept().await.unwrap();
            let io = TokioIo::new(stream);
            let p2 = provider.clone();
            let e2 = executor.clone();
            let r2 = registry.clone();
            let ir2 = ingress_router.clone();
            let svc = service_fn(move |req| {
                handle_request(req, p2.clone(), e2.clone(), r2.clone(), ir2.clone())
            });
            let _ = http1::Builder::new().serve_connection(io, svc).await;
        });

        let client = reqwest::Client::new();

        // Edge Case 1: Malformed JSON Handshake
        let res = client
            .post(format!("http://{}/api/attest", addr))
            .body("not valid json")
            .send()
            .await
            .unwrap();
        assert_eq!(res.status().as_u16(), 400); // Bad Request

        // Edge Case 2: Invalid keys length
        let body = serde_json::json!({
            "client_random": hex::encode([1u8; 32]),
            "client_challenge": hex::encode([2u8; 48]),
            "ecdhe_public": hex::encode([3u8; 1]), // Invalid length
            "mlkem_public": hex::encode([4u8; 1]) // Invalid length
        });

        let res2 = client
            .post(format!("http://{}/api/attest", addr))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(res2.status().as_u16(), 400);
    }
}
