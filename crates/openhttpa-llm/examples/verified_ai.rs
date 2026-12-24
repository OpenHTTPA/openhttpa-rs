// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

//! A chat with a mock model over an attested session. The answer comes with a
//! provenance proof, which is simulated in debug builds.

use std::sync::Arc;

use axum::routing::post;
use openhttpa_attestation::MockVerifier;
use openhttpa_core::handshake::AtHsExecutor;
use openhttpa_llm::{ChatMessage, ConfidentialLlmClient, Role};
use openhttpa_proto::ProtocolVersion;
use openhttpa_server::{EncryptedJson, OpenHttpaServerBuilder, OpenHttpaSession, TrRequestLayer};
use openhttpa_tee::mock::MockTeeProvider;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    println!("=== `OpenHTTPA` Verified AI (V-AI) Demo ===");

    // 1. An attested server with a mock model
    let model = "llama3-70b-confidential";
    let chat = post(
        |session: OpenHttpaSession, EncryptedJson(req): EncryptedJson<serde_json::Value>| async move {
            println!("[Server] Received request for model: {}", req["model"]);

            let content = "The common side effects of Aspirin include gastrointestinal irritation, increased bleeding risk, and in rare cases, allergic reactions like hives or asthma.";

            // 2. Compute hashes for Provenance Proving
            use sha2::{Digest, Sha256};
            let mut model_hasher = Sha256::new();
            model_hasher.update("llama3-70b-confidential".as_bytes());
            let model_id: [u8; 32] = model_hasher.finalize().into();

            // Match client-side message canonicalization
            let mut input_hasher = Sha256::new();
            if let Some(messages) = req["messages"].as_array() {
                for m in messages {
                    input_hasher.update(m["role"].as_str().unwrap().as_bytes());
                    input_hasher.update(m["content"].as_str().unwrap().as_bytes());
                }
            }
            let input_hash: [u8; 32] = input_hasher.finalize().into();

            let mut output_hasher = Sha256::new();
            output_hasher.update(content.as_bytes());
            let output_hash: [u8; 32] = output_hasher.finalize().into();

            // Generate TEE Quote (Mocked)
            // The report_data must cryptographically bind the output to the query.
            let mut vai_hasher = sha2::Sha512::new();
            vai_hasher.update(b"openhttpa vai v1");
            vai_hasher.update(model_id);
            vai_hasher.update(input_hash);
            vai_hasher.update(output_hash);
            let expected_binding = vai_hasher.finalize();

            let mut report_data = [0u8; 64];
            report_data.copy_from_slice(&expected_binding);

            let zk_input = openhttpa_zk::ZkInput {
                mode: openhttpa_zk::ZkMode::VerifiedAi,
                transcript_hash: session.transcript_hash().unwrap(),
                quote_bytes: vec![0xEE; 64],
                report_data,
                oracle_data: None,
                vai_data: Some(openhttpa_zk::VaiInput {
                    model_id,
                    input_hash,
                    output_hash,
                }),
                dcap_collateral: None,
            };

            let receipt = openhttpa_zk::prover::ZkProver::prove(&zk_input).unwrap();
            let proof_hex = hex::encode(serde_json::to_vec(&receipt).unwrap());

            session.seal(&serde_json::json!({
                "id": "chat-vai-123",
                "object": "chat.completion",
                "created": 1_700_000_000,
                "model": "llama3-70b-confidential",
                "choices": [{
                    "index": 0,
                    "message": { "role": "assistant", "content": content }
                }],
                "provenance_proof": proof_hex
            }))
        },
    );

    // Mock attestation, for demos only.
    let tee = Arc::new(MockTeeProvider::default());
    let verifier = Arc::new(MockVerifier::default());
    let server = OpenHttpaServerBuilder::new()
        .with_executor(Arc::new(AtHsExecutor::with_config(
            vec![],
            vec![ProtocolVersion::V2],
            false,
            true,
        )))
        .with_tee_provider(tee.clone())
        .with_verifier(verifier.clone());
    let registry = server.registry.clone();
    let app = server.build().merge(
        axum::Router::new()
            .route("/v1/chat/completions", chat)
            .route_layer(TrRequestLayer::new(registry.clone()))
            .with_state(registry),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    // 2. The client attests the server before it sends anything
    let llm = ConfidentialLlmClient::builder()
        .server_uri(format!("http://{addr}").parse().unwrap())
        .add_tee_provider(tee)
        .verifier(verifier)
        .model(model)
        .inference_path("/v1/chat/completions")
        .build()
        .await
        .expect("Failed to initialize LLM client");

    // 3. Send a prompt that requires hardware-backed provenance
    let messages = vec![
        ChatMessage {
            role: Role::System,
            content: "You are a verified medical assistant.".into(),
        },
        ChatMessage {
            role: Role::User,
            content: "What are the common side effects of Aspirin?".into(),
        },
    ];

    println!("\n[1] Sending prompt to verified model: {}...", model);
    let reply = llm.chat(&messages).await.expect("V-AI Chat failed");

    println!("\n[2] Response Received and Verified!");
    println!("Assistant Reply: {}", reply);
    println!("\nThe prompt and reply were encrypted end to end to the attested server.");
}
