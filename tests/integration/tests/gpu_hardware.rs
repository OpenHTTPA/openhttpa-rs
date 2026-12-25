// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The OpenHTTPA Foundation (openhttpa.org)

//! Tests against a real Intel TDX guest with an NVIDIA GPU in confidential
//! computing mode. Run them as root inside the guest. They need network access
//! to Intel PCS and to NVIDIA's attestation service:
//!
//! ```text
//! cargo test -p openhttpa-integration --features tee-hardware --test gpu_hardware -- --ignored
//! ```
#![cfg(feature = "tee-hardware")]

use std::sync::Arc;

use axum::response::Response;
use axum::routing::post;
use base64ct::{Base64, Encoding as _};
use openhttpa_attestation::composite::CompositeVerifier;
use openhttpa_attestation::tdx_dcap_verifier::{TdxDcapVerifier, TdxPolicy};
use openhttpa_attestation::{NvidiaRemoteVerifier, QuoteVerifier};
use openhttpa_client::OpenHttpaClient;
use openhttpa_client::builder::OpenHttpaClientBuilder;
use openhttpa_proto::QuoteType;
use openhttpa_server::OpenHttpaServerBuilder;
use openhttpa_server::extractors::{EncryptedJson, OpenHttpaSession};
use openhttpa_tee::evidence::NvidiaGpuEvidenceList;
use openhttpa_tee::model::model_digest;
use openhttpa_tee::nvidia_gpu::NvidiaGpuTeeProvider;
use openhttpa_tee::provider::{TeeProvider, detect_all_providers};
use openhttpa_tee::tdx::TdxTeeProvider;
use openhttpa_tee::{QuoteRequest, TeeConfig};
use openhttpa_transport::reqwest_adapter::ReqwestTransport;

/// Every TEE of this machine, found the way applications find them.
fn cpu_and_gpu() -> Arc<dyn TeeProvider> {
    let config = TeeConfig {
        allow_mock: false,
        ..Default::default()
    };
    Arc::new(detect_all_providers(&config).expect("needs a TDX guest with a GPU"))
}

/// Accepts this guest's MRTD and any GPU that NVIDIA vouches for.
fn verifier() -> Arc<dyn QuoteVerifier> {
    let quote = TdxTeeProvider
        .generate_quote(&QuoteRequest {
            report_data: [0; 64],
        })
        .expect("TDX quote");
    let mrtd: [u8; 48] = quote.raw[184..232].try_into().unwrap();
    let mut both = CompositeVerifier::new();
    both.add_verifier(
        &QuoteType::Tdx,
        Box::new(TdxDcapVerifier::new(TdxPolicy::cloud_host(vec![mrtd]))),
    );
    both.add_verifier(&QuoteType::NvidiaGpu, Box::new(NvidiaRemoteVerifier::new()));
    Arc::new(both)
}

#[tokio::test]
#[ignore = "needs a TDX guest with an NVIDIA GPU"]
async fn gpu_quote_verifies_only_as_signed() {
    let report_data = [0x42; 64];
    let nras = NvidiaRemoteVerifier::new();
    let quote = NvidiaGpuTeeProvider
        .generate_quote(&QuoteRequest { report_data })
        .expect("GPU quote");
    let result = nras.verify(&quote, &report_data).await.expect("genuine");
    println!("{:?} {:?}", result.claims.hwmodel, result.claims.hwversion);

    assert!(nras.verify(&quote, &[0x43; 64]).await.is_err());

    let mut list: NvidiaGpuEvidenceList = serde_json::from_slice(&quote.raw).unwrap();
    let mut report = Base64::decode_vec(&list.evidence_list[0].evidence).unwrap();
    report[500] ^= 1;
    list.evidence_list[0].evidence = Base64::encode_string(&report);
    let mut changed = quote;
    changed.raw = serde_json::to_vec(&list).unwrap().into();
    assert!(nras.verify(&changed, &report_data).await.is_err());
}

async fn echo(
    session: OpenHttpaSession,
    EncryptedJson(value): EncryptedJson<serde_json::Value>,
) -> Response {
    session.seal(&value).unwrap_or_else(|error| error)
}

/// Start a server and return its URL.
async fn serve(tee: Arc<dyn TeeProvider>) -> String {
    let builder = OpenHttpaServerBuilder::new()
        .with_tee_provider(tee)
        .with_verifier(verifier());
    let registry = builder.registry.clone();
    let app = builder.build().route(
        "/echo",
        post(echo)
            .with_state(registry.clone())
            .route_layer(openhttpa_server::middleware::TrRequestLayer::new(registry)),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

async fn client_of(server_tee: Arc<dyn TeeProvider>) -> OpenHttpaClient {
    let uri = serve(server_tee).await;
    OpenHttpaClientBuilder::default()
        .server_uri(uri.parse().unwrap())
        .tee_provider(cpu_and_gpu())
        .verifier(verifier())
        .required_server_quote_types([QuoteType::Tdx, QuoteType::NvidiaGpu])
        .transport(Arc::new(ReqwestTransport::new()))
        .require_preflight(true)
        .build()
}

#[tokio::test]
#[ignore = "needs a TDX guest with an NVIDIA GPU"]
async fn both_sides_attest_cpu_and_gpu() {
    let client = client_of(cpu_and_gpu()).await;
    let session = client.attest_handshake().await.expect("handshake");
    let reply = client
        .trusted_request(&session, "POST", "/echo", b"\"hello gpu\"")
        .await
        .expect("trusted request");
    assert_eq!(reply, b"\"hello gpu\"");
}

#[tokio::test]
#[ignore = "needs a TDX guest with an NVIDIA GPU"]
async fn client_refuses_a_server_that_leaves_out_either_quote() {
    for (tee, reason) in [
        (Arc::new(TdxTeeProvider) as Arc<dyn TeeProvider>, "missing"),
        (Arc::new(NvidiaGpuTeeProvider), "CPU TEE"),
    ] {
        let Err(error) = client_of(tee).await.attest_handshake().await else {
            panic!("must be refused: {reason}");
        };
        let error = error.to_string();
        assert!(error.contains(reason), "{error}");
    }
}

/// AUD-27: the quote names the model, and the client refuses any other. Without
/// a GPU this tests the TDX part alone.
#[tokio::test]
#[ignore = "needs a TDX guest"]
async fn the_client_accepts_only_the_model_it_asked_for() {
    // The same bytes in every run: RTMR3 keeps its value until a restart.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.json"), "{}").unwrap();
    std::fs::write(dir.path().join("model.safetensors"), "weights").unwrap();
    let digest = openhttpa_tee::tdx::measure_model(dir.path()).expect("needs a fresh RTMR3");
    assert_eq!(digest, model_digest(dir.path()).unwrap());
    // A restarted server measures its model again.
    openhttpa_tee::tdx::measure_model(dir.path()).unwrap();

    std::fs::write(dir.path().join("model.safetensors"), "other weights").unwrap();
    let other = model_digest(dir.path()).unwrap();
    assert!(openhttpa_tee::tdx::measure_model(dir.path()).is_err());

    let tee = cpu_and_gpu();
    let request = QuoteRequest {
        report_data: [0; 64],
    };
    let quotes = tee.generate_quotes(&request).unwrap();
    let types: Vec<_> = quotes.iter().map(|q| q.quote_type.clone()).collect();
    println!("quotes: {types:?}");
    let register = |at: usize| -> [u8; 48] { quotes[0].raw[at..at + 48].try_into().unwrap() };
    let (mrtd, rtmr1, rtmr2) = (register(184), register(424), register(472));
    let policy = |rtmr2, model| TdxPolicy::cloud_host(vec![mrtd]).with_model(rtmr1, rtmr2, model);

    let url = serve(tee).await;
    let connect = |policy| {
        let mut verifier = CompositeVerifier::new();
        verifier.add_verifier(&QuoteType::Tdx, Box::new(TdxDcapVerifier::new(policy)));
        verifier.add_verifier(&QuoteType::NvidiaGpu, Box::new(NvidiaRemoteVerifier::new()));
        let client = OpenHttpaClientBuilder::default()
            .server_uri(url.parse().unwrap())
            .verifier(Arc::new(verifier))
            .required_server_quote_types(types.clone())
            .require_preflight(true)
            .transport(Arc::new(ReqwestTransport::new()))
            .build();
        async move { client.attest_handshake().await.map(|_| ()) }
    };
    connect(policy(rtmr2, &digest))
        .await
        .expect("the right model");
    let refused = connect(policy(rtmr2, &other))
        .await
        .unwrap_err()
        .to_string();
    assert!(refused.contains("RTMR3"), "{refused}");
    let refused = connect(policy([0; 48], &digest))
        .await
        .unwrap_err()
        .to_string();
    assert!(refused.contains("RTMR2"), "{refused}");
}
