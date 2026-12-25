// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The OpenHTTPA Foundation (openhttpa.org)

//! Tests against a real Intel TDX or AMD SEV-SNP guest. Run them as root
//! inside the guest. TDX also needs network access to Intel PCS:
//!
//! ```text
//! cargo test -p openhttpa-integration --features tee-hardware --test tee_hardware -- --ignored
//! ```
#![cfg(feature = "tee-hardware")]

use std::ops::Range;
use std::sync::Arc;

use axum::response::Response;
use axum::routing::post;
use openhttpa_attestation::snp_verifier::SevSnpVerifier;
use openhttpa_attestation::tdx_dcap_verifier::{TdxDcapVerifier, TdxPolicy};
use openhttpa_attestation::{MockVerifier, QuoteVerifier};
use openhttpa_client::builder::OpenHttpaClientBuilder;
use openhttpa_client::client::ClientError;
use openhttpa_proto::{AttestQuote, CipherSuite, QuoteType, SevSnpQuoteBundleV1};
use openhttpa_server::OpenHttpaServerBuilder;
use openhttpa_server::extractors::{EncryptedJson, OpenHttpaSession};
use openhttpa_tee::provider::TeeProvider;
use openhttpa_tee::{QuoteRequest, TeeConfig, detect_best_provider};
use openhttpa_transport::reqwest_adapter::ReqwestTransport;

/// The TEE this guest really runs on, found the way applications find it.
fn tee() -> Arc<dyn TeeProvider> {
    let config = TeeConfig {
        allow_mock: false,
        ..Default::default()
    };
    detect_best_provider(&config).expect("needs a TDX or SEV-SNP guest")
}

fn quote_for(report_data: [u8; 64]) -> AttestQuote {
    tee()
        .generate_quote(&QuoteRequest { report_data })
        .expect("hardware quote")
}

/// The part of the quote that the hardware signs.
fn signed_bytes(quote: &AttestQuote) -> Vec<u8> {
    match quote.quote_type {
        QuoteType::Tdx => quote.raw.to_vec(),
        QuoteType::SevSnp => {
            serde_json::from_slice::<SevSnpQuoteBundleV1>(&quote.raw)
                .unwrap()
                .report
        }
        ref other => panic!("not a supported hardware TEE: {other:?}"),
    }
}

fn with_signed_bytes(quote: &AttestQuote, signed: Vec<u8>) -> AttestQuote {
    let mut changed = quote.clone();
    changed.raw = if quote.quote_type == QuoteType::Tdx {
        signed.into()
    } else {
        let mut bundle: SevSnpQuoteBundleV1 = serde_json::from_slice(&quote.raw).unwrap();
        bundle.report = signed;
        serde_json::to_vec(&bundle).unwrap().into()
    };
    changed
}

/// Offsets of (launch measurement, report data) in the signed bytes.
fn offsets() -> (Range<usize>, Range<usize>) {
    match tee().quote_type() {
        QuoteType::Tdx => (184..232, 568..632),
        _ => (0x90..0xC0, 0x50..0x90),
    }
}

fn own_measurement() -> [u8; 48] {
    signed_bytes(&quote_for([0; 64]))[offsets().0]
        .try_into()
        .unwrap()
}

/// A verifier that approves only `measurement`.
fn verifier(measurement: [u8; 48]) -> Arc<dyn QuoteVerifier> {
    match tee().quote_type() {
        QuoteType::Tdx => Arc::new(TdxDcapVerifier::new(TdxPolicy::cloud_host(vec![
            measurement,
        ]))),
        _ => Arc::new(
            SevSnpVerifier::new()
                .with_min_svn(1)
                .with_expected_measurement(measurement),
        ),
    }
}

#[tokio::test]
#[ignore = "needs a TDX or SEV-SNP guest"]
async fn quote_verifies_and_tampering_is_refused() {
    let data: [u8; 64] = std::array::from_fn(|i| i as u8);
    let quote = quote_for(data);
    let ok = verifier(own_measurement());

    let result = ok.verify(&quote, &data).await.expect("genuine quote");
    println!("{:?}: tcb {}", quote.quote_type, result.tcb_status);

    // Other report data, even when the unsigned copy is changed to match.
    let other = [9u8; 64];
    assert!(ok.verify(&quote, &other).await.is_err());
    let mut relabelled = quote.clone();
    relabelled.qudd = other.to_vec().into();
    assert!(ok.verify(&relabelled, &other).await.is_err());

    // Forged fields fail on the signature even where policy allows the value.
    let (measurement, report_data) = offsets();
    let mut signed = signed_bytes(&quote);
    signed[measurement.start] ^= 1;
    let claimed = signed[measurement].try_into().unwrap();
    let forged = with_signed_bytes(&quote, signed);
    assert!(verifier(claimed).verify(&forged, &data).await.is_err());

    let mut signed = signed_bytes(&quote);
    signed[report_data].copy_from_slice(&other);
    let mut forged = with_signed_bytes(&quote, signed);
    forged.qudd = other.to_vec().into();
    assert!(ok.verify(&forged, &other).await.is_err());

    // A genuine quote from a guest that policy doesn't list.
    assert!(verifier([0xAA; 48]).verify(&quote, &data).await.is_err());
}

#[test]
#[ignore = "needs a TDX or SEV-SNP guest"]
fn concurrent_quotes_keep_their_own_report_data() {
    let threads: Vec<_> = (0..8u8)
        .map(|i| std::thread::spawn(move || (i, quote_for([i; 64]))))
        .collect();
    for t in threads {
        let (i, quote) = t.join().unwrap();
        assert_eq!(signed_bytes(&quote)[offsets().1], [i; 64]);
    }
}

async fn echo(
    session: OpenHttpaSession,
    EncryptedJson(value): EncryptedJson<serde_json::Value>,
) -> Response {
    session.seal(&value).unwrap_or_else(|error| error)
}

/// Start a server on this TEE and return a client that also attests with it.
async fn client_for(
    suite: CipherSuite,
    server_verifier: Arc<dyn QuoteVerifier>,
    client_verifier: Arc<dyn QuoteVerifier>,
) -> openhttpa_client::OpenHttpaClient {
    let builder = OpenHttpaServerBuilder::new()
        .with_tee_provider(tee())
        .with_verifier(server_verifier);
    let registry = builder.registry.clone();
    let app = builder.build().route(
        "/echo",
        post(echo)
            .with_state(registry.clone())
            .route_layer(openhttpa_server::middleware::TrRequestLayer::new(registry)),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    OpenHttpaClientBuilder::default()
        .server_uri(uri.parse().unwrap())
        .tee_provider(tee())
        .verifier(client_verifier)
        .transport(Arc::new(ReqwestTransport::new()))
        .require_preflight(true)
        .cipher_suite(suite)
        .build()
}

#[tokio::test]
#[ignore = "needs a TDX or SEV-SNP guest"]
async fn mutual_handshake_on_real_hardware() {
    let v = verifier(own_measurement());
    for suite in [
        CipherSuite::X25519MlKem768Aes256GcmSha384,
        CipherSuite::P384MlKem1024Aes256GcmSha384,
    ] {
        let client = client_for(suite, v.clone(), v.clone()).await;
        let session = client.attest_handshake().await.expect("handshake");
        assert_eq!(session.state().cipher_suite, suite);
        let reply = client
            .trusted_request(&session, "POST", "/echo", b"\"hello tee\"")
            .await
            .expect("trusted request");
        assert_eq!(reply, b"\"hello tee\"");
    }
}

#[tokio::test]
#[ignore = "needs a TDX or SEV-SNP guest"]
async fn each_side_refuses_an_unlisted_measurement() {
    let suite = CipherSuite::X25519MlKem768Aes256GcmSha384;
    let good = verifier(own_measurement());
    let wrong = verifier([0xAA; 48]);
    let mock: Arc<dyn QuoteVerifier> = Arc::new(MockVerifier::default());

    // The client refuses the server. The server accepted the client, so this
    // must be the client's own attestation error.
    for bad in [wrong.clone(), mock] {
        let client = client_for(suite, good.clone(), bad).await;
        let err = client.attest_handshake().await.expect_err("must fail");
        println!("client refused: {err}");
        assert!(matches!(err, ClientError::Attestation(_)), "{err}");
    }

    // The server refuses the client.
    let client = client_for(suite, wrong, good).await;
    let err = client.attest_handshake().await.expect_err("must fail");
    println!("server refused: {err}");
    let text = err.to_string();
    assert!(text.contains("client evidence rejected"), "{text}");
    let text = text.to_lowercase();
    assert!(
        text.contains("mrtd") || text.contains("measurement"),
        "{text}"
    );
}
