// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

//! End-to-end 0-RTT resumption (SA-05, ADR-006): AtHS → ticket over TrR →
//! 0-RTT flight with fresh salted keys → decrypted response; plus single-use
//! tickets, salt-less flights and unsafe methods are refused.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use tokio::net::TcpListener;

use openhttpa_attestation::MockVerifier;
use openhttpa_client::builder::OpenHttpaClientBuilder;
use openhttpa_core::session::ticket::{TicketEngine, TicketKey};
use openhttpa_server::OpenHttpaServerBuilder;
use openhttpa_server::extractors::OpenHttpaSession;
use openhttpa_server::middleware::{LocalReplayGuard, Rtt0ResumptionLayer, TrRequestLayer};
use openhttpa_tee::mock::MockTeeProvider;
use openhttpa_transport::reqwest_adapter::ReqwestTransport;

const SECRET: &[u8] = b"0-rtt protected data";

/// Seal `plaintext` as the server's next TrR response on `session`.
fn seal_response(session: &OpenHttpaSession, plaintext: &[u8]) -> Response {
    session
        .session
        .with_keys_for_trs(|keys, counter| {
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&keys.server_write_iv);
            for (i, b) in counter.to_be_bytes().iter().enumerate() {
                nonce[4 + i] ^= b;
            }
            let nonce = openhttpa_crypto::aead::AeadNonce::from_slice(&nonce).unwrap();
            let key = openhttpa_crypto::aead::AeadKey::new(
                openhttpa_crypto::aead::AeadAlgorithm::Aes256Gcm,
                &keys.server_write_key,
            )
            .unwrap();
            let mut data = plaintext.to_vec();
            key.seal_in_place(&nonce, &session.aad, &mut data).unwrap();
            Response::builder()
                .status(200)
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(
                    serde_json::to_vec(&serde_json::json!({ "ciphertext": hex::encode(data) }))
                        .unwrap(),
                ))
                .unwrap()
        })
        .unwrap()
}

#[tokio::test]
async fn rtt0_resumption_round_trip_single_use_and_refusals() {
    let tee = Arc::new(MockTeeProvider::default());
    let verifier = Arc::new(MockVerifier::default());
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
    let base = builder.build();

    let engine = TicketEngine::new(TicketKey::generate());
    let issue = engine.clone();
    let protected = Router::new()
        .route(
            "/ticket",
            post(move |s: OpenHttpaSession| {
                let issue = issue.clone();
                async move {
                    let t = issue
                        .seal_session(&s.session.export_durable(), Duration::from_secs(600))
                        .unwrap();
                    seal_response(&s, hex::encode(&t.ticket).as_bytes())
                }
            }),
        )
        .route(
            "/data",
            get(|s: OpenHttpaSession| async move { seal_response(&s, SECRET) }),
        )
        .route_layer(TrRequestLayer::new(registry.clone()))
        .layer(Rtt0ResumptionLayer::new(
            registry.clone(),
            engine,
            Arc::new(LocalReplayGuard::new(1024, 0.001)),
        ))
        .with_state(registry.clone());
    let app = base.merge(protected);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let client = OpenHttpaClientBuilder::default()
        .server_uri(format!("http://{addr}").parse().unwrap())
        .tee_provider(tee)
        .verifier(verifier)
        .transport(Arc::new(ReqwestTransport::new()))
        .require_preflight(true)
        .build();

    // 1-RTT: handshake, then fetch a resumption ticket inside the session.
    let session = client.attest_handshake().await.expect("handshake");
    let ticket_hex = client
        .trusted_request(&session, "POST", "/ticket", b"{}")
        .await
        .expect("ticket request");
    let ticket = openhttpa_proto::types::SessionTicket {
        ticket: hex::decode(&ticket_hex).unwrap(),
        lifetime: 600,
        cipher_suite: session.state().cipher_suite,
        rtt0_eligible: true,
    };

    // 0-RTT flight: fresh salted keys on both sides decrypt end to end.
    let body = client
        .trusted_request_0rtt(&session, &ticket, "GET", "/data", b"{}")
        .await
        .expect("0-RTT request");
    assert_eq!(body, SECRET);

    // The same ticket is single-use.
    let replay = client
        .trusted_request_0rtt(&session, &ticket, "GET", "/data", b"{}")
        .await;
    assert!(replay.is_err(), "replayed ticket must be refused");

    // Unsafe methods are refused client-side before anything is sent.
    let unsafe_m = client
        .trusted_request_0rtt(&session, &ticket, "POST", "/data", b"{}")
        .await;
    assert!(unsafe_m.is_err());

    // A fresh ticket without a salt (no 0-RTT key separation) is refused
    // by the server instead of restoring the ticket's original keys.
    let fresh_hex = client
        .trusted_request(&session, "POST", "/ticket", b"{}")
        .await
        .unwrap();
    let resp = reqwest::Client::new()
        .get(format!("http://{addr}/data"))
        .header(
            "attest-ticket-resumption",
            String::from_utf8(fresh_hex).unwrap(),
        )
        .header(
            "attest-ticket",
            openhttpa_headers::encode_attest_ticket(1, &[0u8; 48], None),
        )
        .header("attest-base-id", session.state().id.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}
