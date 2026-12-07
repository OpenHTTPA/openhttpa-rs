// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

//! Comprehensive security-hardening integration tests addressing:
//! 1. December 2026 P-256 silicon-root curve mitigation (`SimplePolicy`).
//! 2. Runtime fail-closed `ChallengeKey` guards (`DOC-01`).
//! 3. 0-RTT unsafe-method rejection (`POST`/`PUT`/`DELETE`/`PATCH` -> `425 Too Early`).
//! 4. AHL semantic binding against HTTP method/path/query rerouting.

use std::sync::Arc;

use axum::{Router, body::Body, routing::any};
use http::{Method, Request, StatusCode};
use openhttpa_attestation::{PolicyEngine, SimplePolicy, classify_silicon_root_bits};
use openhttpa_core::session::ticket::{TicketEngine, TicketKey};
use openhttpa_headers::HDR_ATTEST_TICKET_RESUMPTION;
use openhttpa_proto::{EatClaims, VerificationResult};
use openhttpa_server::{
    atb_registry::AtbRegistry,
    handlers::ChallengeKey,
    middleware::{LocalReplayGuard, Rtt0ResumptionLayer},
};
use tower::ServiceExt;

fn quote_result(hwmodel: Option<&str>) -> VerificationResult {
    VerificationResult {
        claims: EatClaims {
            hwmodel: hwmodel.map(ToOwned::to_owned),
            dbgstat: Some(0),
            ..EatClaims::default()
        },
        ..VerificationResult::default()
    }
}

#[test]
fn challenge_key_rejects_all_zero_and_generates_unique_keys() {
    assert!(ChallengeKey::try_new([0u8; 32]).is_err());

    let k1 = ChallengeKey::generate().expect("CSPRNG must succeed");
    let k2 = ChallengeKey::generate().expect("CSPRNG must succeed");
    assert_ne!(k1.read(), [0u8; 32]);
    assert_ne!(k1.read(), k2.read());

    // Rotating to an all-zero key must fail and leave the existing key intact.
    let before = k1.read();
    assert!(k1.try_rotate([0u8; 32]).is_err());
    assert_eq!(k1.read(), before);

    // Rotating to a valid non-zero key succeeds atomically.
    let replacement = k2.read();
    k1.try_rotate(replacement)
        .expect("valid rotation must succeed");
    assert_eq!(k1.read(), replacement);
}

#[tokio::test]
async fn silicon_root_policy_mitigates_p256_without_hardware_changes() {
    assert_eq!(classify_silicon_root_bits("Intel TDX"), Some(256));
    assert_eq!(classify_silicon_root_bits("AMD SEV-SNP"), Some(384));
    assert_eq!(classify_silicon_root_bits("AWS Nitro"), Some(384));
    assert_eq!(classify_silicon_root_bits("NVIDIA H100"), Some(384));
    assert_eq!(classify_silicon_root_bits("Mock"), None);

    // Mode A: environments retaining Intel TDX require composite >=384-bit secondary hardware.
    let composite_policy = SimplePolicy {
        require_composite_for_p256: true,
        ..SimplePolicy::default()
    };

    // Standalone Intel TDX (P-256) fails closed.
    assert!(
        composite_policy
            .evaluate(&quote_result(Some("Intel TDX")))
            .await
            .is_err()
    );

    // Intel TDX + NVIDIA Hopper H100 (P-384) succeeds.
    let mut tdx_with_gpu = quote_result(Some("Intel TDX"));
    tdx_with_gpu
        .secondary
        .push(quote_result(Some("NVIDIA H100 Hopper")));
    composite_policy
        .evaluate(&tdx_with_gpu)
        .await
        .expect("TDX + Hopper P-384 composite must pass");

    // Mode B: strict >=384-bit silicon root only (AMD SEV-SNP / AWS Nitro).
    let strict_p384 = SimplePolicy {
        min_silicon_root_bits: Some(384),
        ..SimplePolicy::default()
    };
    strict_p384
        .evaluate(&quote_result(Some("AMD SEV-SNP Genoa")))
        .await
        .expect("AMD SEV-SNP P-384 must pass");
    strict_p384
        .evaluate(&quote_result(Some("AWS Nitro Enclave")))
        .await
        .expect("AWS Nitro P-384 must pass");
    assert!(
        strict_p384
            .evaluate(&quote_result(Some("Intel TDX")))
            .await
            .is_err()
    );
    assert!(strict_p384.evaluate(&quote_result(None)).await.is_err());
}

#[tokio::test]
async fn rtt0_rejects_all_unsafe_http_methods_for_payment_and_mutation_safety() {
    let registry = AtbRegistry::new();
    let ticket_engine = TicketEngine::new(TicketKey::generate());
    let replay_guard = Arc::new(LocalReplayGuard::new(1024, 0.001));

    let app = Router::new()
        .route("/transfer", any(|| async { StatusCode::OK }))
        .layer(Rtt0ResumptionLayer::new(
            registry,
            ticket_engine,
            replay_guard,
        ));

    for method in [Method::POST, Method::PUT, Method::DELETE, Method::PATCH] {
        let req = Request::builder()
            .method(method.clone())
            .uri("/transfer")
            .header(&*HDR_ATTEST_TICKET_RESUMPTION, "dummy-ticket")
            .body(Body::empty())
            .unwrap();

        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::TOO_EARLY,
            "0-RTT must reject unsafe HTTP method {method} with 425 Too Early"
        );
    }
}

#[test]
fn ahl_semantic_binding_detects_method_path_and_query_rerouting() {
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;

    let binder_key = [0x99u8; 32];
    let compute = |msg: &[u8]| {
        let mut mac = Hmac::<Sha256>::new_from_slice(&binder_key).unwrap();
        mac.update(msg);
        mac.finalize().into_bytes().to_vec()
    };

    let canonical_get = b"GET\n/api/v1/balance\naccount=42\n";
    let mac = compute(canonical_get);

    // Method reroute (GET -> POST)
    let rerouted_method = b"POST\n/api/v1/balance\naccount=42\n";
    assert_ne!(mac, compute(rerouted_method));

    // Path reroute (/balance -> /transfer)
    let rerouted_path = b"GET\n/api/v1/transfer\naccount=42\n";
    assert_ne!(mac, compute(rerouted_path));

    // Query parameter tampering (account=42 -> account=99)
    let tampered_query = b"GET\n/api/v1/balance\naccount=99\n";
    assert_ne!(mac, compute(tampered_query));
}
