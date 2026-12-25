// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

//! End-to-end 0-RTT resumption (SA-05, ADR-006): AtHS → ticket over TrR →
//! 0-RTT flight with fresh salted keys → decrypted response; plus single-use
//! tickets, salt-less flights and unsafe methods are refused.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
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

const SECRET: &str = "0-rtt protected data";

#[tokio::test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "release builds refuse simulated hardware"
)]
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
                    s.seal(&hex::encode(&t.ticket))
                }
            }),
        )
        .route(
            "/data",
            get(|s: OpenHttpaSession| async move { s.seal(&SECRET) }),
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
        ticket: hex::decode(serde_json::from_slice::<String>(&ticket_hex).unwrap()).unwrap(),
        lifetime: 600,
        cipher_suite: session.state().cipher_suite,
        rtt0_eligible: true,
    };

    // 0-RTT flight: fresh salted keys on both sides decrypt end to end.
    let body = client
        .trusted_request_0rtt(&session, &ticket, "GET", "/data", b"{}")
        .await
        .expect("0-RTT request");
    assert_eq!(serde_json::from_slice::<String>(&body).unwrap(), SECRET);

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
            serde_json::from_slice::<String>(&fresh_hex).unwrap(),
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

    // Nor can someone who saw the ticket use it up with a salt of their own.
    let ticket_hex = serde_json::from_slice::<String>(&fresh_hex).unwrap();
    let resp = reqwest::Client::new()
        .get(format!("http://{addr}/data"))
        .header("attest-ticket-resumption", &ticket_hex)
        .header(
            "attest-ticket",
            openhttpa_headers::encode_attest_ticket(1, &[0u8; 48], Some([9; 16])),
        )
        .header("attest-base-id", session.state().id.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let ticket = openhttpa_proto::types::SessionTicket {
        ticket: hex::decode(ticket_hex).unwrap(),
        ..ticket
    };
    client
        .trusted_request_0rtt(&session, &ticket, "GET", "/data", b"{}")
        .await
        .expect("the ticket is still good for its owner");
}
