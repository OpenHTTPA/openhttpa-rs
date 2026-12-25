// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

//! [`ConfidentialLlmClient`] — attested LLM inference client.

use std::sync::Arc;

use http::Uri;
use serde_json;
use thiserror::Error;
use tracing::instrument;

use openhttpa_client::OpenHttpaClient;
use openhttpa_core::session::AttestSession;

use crate::types::{ChatMessage, ChatRequest, ChatResponse};

/// Errors from the confidential LLM client.
// MED-06: non_exhaustive prevents breaking changes when new variants are added.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum LlmError {
    #[error("`OpenHTTPA` handshake failed: {0}")]
    Handshake(String),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("invalid response: {0}")]
    InvalidResponse(String),
    #[error("LLM inference error: {0}")]
    Inference(String),
    #[error("the reply carries no provenance proof")]
    MissingProvenance,
}

/// A confidential LLM client backed by an `OpenHTTPA` session.
///
/// The client establishes a fresh attested session on construction and reuses
/// it across calls until the session expires, at which point it transparently
/// re-attests.
pub struct ConfidentialLlmClient {
    httpa_client: Arc<OpenHttpaClient>,
    session: Arc<tokio::sync::RwLock<Option<AttestSession>>>,
    model: String,
    inference_path: String,
    require_provenance: bool,
}

impl ConfidentialLlmClient {
    /// Create a new confidential LLM client.
    ///
    /// # Errors
    ///
    /// Returns [`Err`](`LlmError::Handshake`) if the initial attestation handshake fails.
    pub async fn new(
        client: OpenHttpaClient,
        model: &str,
        inference_path: &str,
    ) -> Result<Self, LlmError> {
        let httpa_client = Arc::new(client);
        let session = httpa_client
            .attest_handshake()
            .await
            .map_err(|e| LlmError::Handshake(e.to_string()))?;
        Ok(Self {
            httpa_client,
            session: Arc::new(tokio::sync::RwLock::new(Some(session))),
            model: model.to_string(),
            inference_path: inference_path.to_string(),
            require_provenance: false,
        })
    }

    /// Build a client and immediately perform the attestation handshake.
    #[must_use]
    pub fn builder() -> ConfidentialLlmClientBuilder {
        ConfidentialLlmClientBuilder::default()
    }

    /// Send a chat completion request inside the attested session.
    ///
    /// # Errors
    ///
    /// Returns [`Err`](`LlmError`) if the session cannot be established, the
    /// request serialisation fails, or the response cannot be parsed.
    #[instrument(skip_all, name = "llm.chat")]
    pub async fn chat(&self, messages: &[ChatMessage]) -> Result<String, LlmError> {
        let req_body = ChatRequest::new(&self.model, messages.to_vec());
        let body_bytes =
            serde_json::to_vec(&req_body).map_err(|e| LlmError::InvalidResponse(e.to_string()))?;

        let session = self.ensure_session().await?;
        let resp_bytes = self
            .httpa_client
            .trusted_request(&session, "POST", &self.inference_path, &body_bytes)
            .await
            .map_err(|e| LlmError::Transport(e.to_string()))?;

        // Parse OpenAI-compatible response.
        if resp_bytes.is_empty() {
            return Err(LlmError::InvalidResponse(
                "empty response body from inference endpoint".to_owned(),
            ));
        }

        let resp: ChatResponse = serde_json::from_slice(&resp_bytes)
            .map_err(|e| LlmError::InvalidResponse(e.to_string()))?;

        let content = resp
            .choices
            .into_iter()
            .next()
            .map(|c| c.message.content)
            .ok_or_else(|| LlmError::Inference("no choices in response".to_owned()))?;

        // 2. V-AI: Verify Provenance Proof if present
        if let Some(ref proof_hex) = resp.provenance_proof {
            tracing::info!("Verifying AI provenance proof...");
            let proof_bytes = hex::decode(proof_hex)
                .map_err(|e| LlmError::InvalidResponse(format!("invalid proof hex: {e}")))?;

            let (model_id, input_hash, output_hash) =
                Self::compute_vai_hashes(&self.model, messages, &content);

            let receipt: openhttpa_zk::prover::Receipt = serde_json::from_slice(&proof_bytes)
                .map_err(|e| LlmError::InvalidResponse(format!("invalid proof format: {e}")))?;

            let transcript_hash = session
                .peek_keys(|keys| keys.transcript_hash)
                .map_err(|e| LlmError::Inference(format!("session keys unavailable: {e}")))?;

            match openhttpa_zk::verifier::ZkVerifier::verify(&receipt, &transcript_hash) {
                Ok(output) => {
                    let vai = output.vai_output.ok_or_else(|| {
                        LlmError::Inference("proof missing V-AI journal".to_owned())
                    })?;
                    if vai.model_id != model_id {
                        return Err(LlmError::Inference(format!(
                            "model ID mismatch: expected {}, got {}",
                            hex::encode(model_id),
                            hex::encode(vai.model_id)
                        )));
                    }
                    if vai.input_hash != input_hash {
                        return Err(LlmError::Inference("input hash mismatch".to_owned()));
                    }
                    if vai.output_hash != output_hash {
                        return Err(LlmError::Inference("output hash mismatch".to_owned()));
                    }
                    tracing::info!(
                        model = %self.model,
                        "AI provenance proof verified for this model name, input and output"
                    );
                }
                Err(e) => return Err(LlmError::Inference(format!("ZK verification failed: {e}"))),
            }
        } else if self.require_provenance {
            return Err(LlmError::MissingProvenance);
        }

        Ok(content)
    }

    /// What a V-AI proof commits to: hashes of the model name, the messages
    /// and the reply. Servers must use this function too.
    ///
    /// Every role and message is length-prefixed, so two different
    /// conversations never have the same input hash.
    #[must_use]
    pub fn compute_vai_hashes(
        model: &str,
        messages: &[ChatMessage],
        content: &str,
    ) -> ([u8; 32], [u8; 32], [u8; 32]) {
        use sha2::{Digest, Sha256};
        let mut input = Sha256::new();
        for m in messages {
            for field in [m.role.to_string().as_str(), &m.content] {
                input.update((field.len() as u64).to_be_bytes());
                input.update(field);
            }
        }
        (
            Sha256::digest(model).into(),
            input.finalize().into(),
            Sha256::digest(content).into(),
        )
    }

    /// Send a chat completion request and return a stream of tokens.
    ///
    /// # Errors
    /// Returns [`Err`] if session establishment or streaming fails.
    #[instrument(skip_all, name = "llm.chat_stream")]
    pub async fn chat_stream(
        &self,
        messages: &[ChatMessage],
    ) -> Result<impl futures::Stream<Item = Result<String, LlmError>>, LlmError> {
        if self.require_provenance {
            return Err(LlmError::MissingProvenance);
        }
        let session = self.ensure_session().await?;
        let mut req_body = ChatRequest::new(&self.model, messages.to_vec());
        req_body.stream = true;
        let body_bytes =
            serde_json::to_vec(&req_body).map_err(|e| LlmError::InvalidResponse(e.to_string()))?;

        let stream = self
            .httpa_client
            .trusted_request_streaming(
                &session,
                "POST",
                &self.inference_path,
                openhttpa_transport::connection::full_body(body_bytes),
            )
            .await
            .map_err(|e| LlmError::Transport(e.to_string()))?;

        use futures::StreamExt;
        use http_body_util::BodyExt;
        let mut events = StreamEvents::default();
        Ok(stream
            .into_data_stream()
            .map(Some)
            .chain(futures::stream::iter([None]))
            .map(move |chunk| match chunk {
                Some(chunk) => events.push(&chunk.map_err(|e| LlmError::Transport(e.to_string()))?),
                None => events.finish(),
            })
            .filter(|res| futures::future::ready(res.as_ref().map_or(true, |s| !s.is_empty()))))
    }

    async fn ensure_session(&self) -> Result<AttestSession, LlmError> {
        {
            let read = self.session.read().await;
            if let Some(s) = read.as_ref()
                && s.is_alive()
            {
                return Ok(s.clone());
            }
        }
        // Re-attest.
        let new_session = self
            .httpa_client
            .attest_handshake()
            .await
            .map_err(|e| LlmError::Handshake(e.to_string()))?;
        let mut write = self.session.write().await;
        *write = Some(new_session.clone());
        drop(write);
        Ok(new_session)
    }
}

/// Reads the text out of a streamed reply: server-sent events
/// (`data: {...}`), or one JSON object per line. Chunks may cut them anywhere.
#[derive(Default)]
struct StreamEvents(Vec<u8>);

impl StreamEvents {
    fn push(&mut self, chunk: &[u8]) -> Result<String, LlmError> {
        self.0.extend_from_slice(chunk);
        let mut out = String::new();
        while let Some(end) = self.0.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.0.drain(..=end).collect();
            out += &Self::line(&line)?;
        }
        Ok(out)
    }

    fn finish(&mut self) -> Result<String, LlmError> {
        Self::line(&std::mem::take(&mut self.0))
    }

    /// Other fields and comments are allowed by the event stream format.
    fn line(line: &[u8]) -> Result<String, LlmError> {
        let line = line.trim_ascii();
        match line.strip_prefix(b"data:") {
            None if line.starts_with(b"{") => Self::text(line),
            None => Ok(String::new()),
            Some(data) if data.trim_ascii() == b"[DONE]" => Ok(String::new()),
            Some(data) => Self::text(data),
        }
    }

    /// An unreadable event or an error report must not pass for the end of a
    /// complete answer.
    fn text(json: &[u8]) -> Result<String, LlmError> {
        let event: serde_json::Value =
            serde_json::from_slice(json).map_err(|e| LlmError::InvalidResponse(e.to_string()))?;
        if let Some(error) = event.get("error") {
            return Err(LlmError::Inference(error.to_string()));
        }
        let text = event["choices"][0]["delta"]["content"].as_str();
        Ok(text.unwrap_or_default().to_owned())
    }
}

/// Builder for [`ConfidentialLlmClient`].
#[derive(Default)]
pub struct ConfidentialLlmClientBuilder {
    server_uri: Option<Uri>,
    model: Option<String>,
    inference_path: Option<String>,
    tee_providers: Vec<Arc<dyn openhttpa_tee::provider::TeeProvider>>,
    verifier: Option<Arc<dyn openhttpa_attestation::QuoteVerifier>>,
    require_provenance: bool,
}

impl ConfidentialLlmClientBuilder {
    #[must_use]
    pub fn server_uri(mut self, uri: Uri) -> Self {
        self.server_uri = Some(uri);
        self
    }

    /// Verifier for the inference server's attestation quotes. Required
    /// unless this is a debug build with `openhttpa-client/mock`.
    #[must_use]
    pub fn verifier(mut self, verifier: Arc<dyn openhttpa_attestation::QuoteVerifier>) -> Self {
        self.verifier = Some(verifier);
        self
    }

    /// Refuse replies without a valid V-AI proof. Streamed replies carry none,
    /// so [`ConfidentialLlmClient::chat_stream`] then always fails.
    #[must_use]
    pub const fn require_provenance(mut self, required: bool) -> Self {
        self.require_provenance = required;
        self
    }

    #[must_use]
    pub fn model(mut self, model: impl Into<String>) -> Self {
        self.model = Some(model.into());
        self
    }

    #[must_use]
    pub fn inference_path(mut self, path: impl Into<String>) -> Self {
        self.inference_path = Some(path.into());
        self
    }

    #[must_use]
    pub fn tee_provider(mut self, p: Arc<dyn openhttpa_tee::provider::TeeProvider>) -> Self {
        self.tee_providers = vec![p];
        self
    }

    #[must_use]
    pub fn add_tee_provider(mut self, p: Arc<dyn openhttpa_tee::provider::TeeProvider>) -> Self {
        self.tee_providers.push(p);
        self
    }

    /// Build the client.  Performs the initial attestation handshake.
    ///
    /// # Panics
    ///
    /// Panics if the default server URI (`http://127.0.0.1:8080`) fails to parse
    /// (which cannot happen in practice).
    ///
    /// # Errors
    ///
    /// Returns [`Err`](`LlmError::Handshake`) if the attestation handshake fails.
    pub async fn build(self) -> Result<ConfidentialLlmClient, LlmError> {
        let uri = self.server_uri.unwrap_or_else(|| {
            "http://127.0.0.1:8080"
                .parse()
                .expect("Static string is a valid URI")
        });
        let model = self.model.unwrap_or_else(|| "llama3".to_owned());
        let inference_path = self
            .inference_path
            .unwrap_or_else(|| "/v1/chat/completions".to_owned());

        let mut httpa_builder = OpenHttpaClient::builder()
            .server_uri(uri)
            .require_preflight(true);

        for p in self.tee_providers {
            httpa_builder = httpa_builder.add_tee_provider(p);
        }
        if let Some(verifier) = self.verifier {
            httpa_builder = httpa_builder.verifier(verifier);
        }

        let httpa_client = Arc::new(
            httpa_builder
                .try_build()
                .map_err(|e| LlmError::Handshake(e.to_string()))?,
        );

        let session = httpa_client
            .attest_handshake()
            .await
            .map_err(|e| LlmError::Handshake(e.to_string()))?;

        Ok(ConfidentialLlmClient {
            httpa_client,
            session: Arc::new(tokio::sync::RwLock::new(Some(session))),
            model,
            inference_path,
            require_provenance: self.require_provenance,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Role;

    struct DummyTransport {
        sessions: Arc<dashmap::DashMap<String, openhttpa_core::session::AttestSession>>,
    }
    impl openhttpa_transport::connection::AttestTransport for DummyTransport {
        #[allow(clippy::too_many_lines)]
        fn send(
            &self,
            req: openhttpa_transport::connection::TransportRequest,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<
                            openhttpa_transport::connection::TransportResponse,
                            openhttpa_transport::connection::SendError,
                        >,
                    > + Send
                    + '_,
            >,
        > {
            Box::pin(async move {
                if req.method.as_str() == "ATTEST" {
                    let req_hdrs =
                        openhttpa_headers::attest_headers::AtHsRequestHeaders::decode(&req.headers)
                            .unwrap();
                    let client_share: openhttpa_core::handshake::ClientKeyShare =
                        serde_json::from_slice(&req_hdrs.key_shares_json).unwrap();
                    let server_pair =
                        openhttpa_crypto::key_exchange::HybridKemPair::generate().unwrap();
                    let server_pub = server_pair.public_key_share();
                    let client_ks = openhttpa_crypto::key_exchange::KeyShare {
                        ecdhe_public: client_share.ecdhe_public.clone(),

                        mlkem_public: client_share.mlkem_public,
                    };
                    let (ss, ct) = server_pair.server_combine(&client_ks).unwrap();
                    let server_random: [u8; 32] = [0x99u8; 32];
                    let mut client_random = [0u8; 32];
                    client_random.copy_from_slice(&req_hdrs.random);

                    let mut challenge_fixed = [0u8; 48];
                    if let Some(c) = req_hdrs.challenge.as_deref() {
                        let len = c.len().min(48);
                        challenge_fixed[..len].copy_from_slice(&c[..len]);
                    }

                    let transcript_hash = openhttpa_headers::transcript::Transcript {
                        client_random: &client_random,
                        challenge: &challenge_fixed,
                        client_ecdhe: &client_ks.ecdhe_public,
                        client_mlkem: &client_ks.mlkem_public,
                        server_random: &server_random,
                        server_ecdhe: &server_pub.ecdhe_public,
                        mlkem_ciphertext: &ct,
                        server_mlkem: &server_pub.mlkem_public,
                        suite: openhttpa_proto::CipherSuite::X25519MlKem768Aes256GcmSha384,
                        version: openhttpa_proto::ProtocolVersion::V2,
                        offer: &openhttpa_headers::transcript::offer_hash_of_request(&req.headers)
                            .unwrap(),
                    }
                    .hash();

                    let base_id = openhttpa_proto::AtbId::new();
                    let keys = openhttpa_crypto::hkdf::SessionKeys::derive(
                        ss.as_bytes(),
                        &transcript_hash,
                    )
                    .unwrap();
                    self.sessions.insert(
                        base_id.to_string(),
                        openhttpa_core::session::AttestSession::new(
                            base_id.clone(),
                            openhttpa_proto::CipherSuite::X25519MlKem768Aes256GcmSha384,
                            openhttpa_proto::ProtocolVersion::V2,
                            keys,
                            std::time::Instant::now() + std::time::Duration::from_secs(3600),
                            openhttpa_core::session::ReplayStrategy::default(),
                            None,
                        ),
                    );

                    let resp_hdrs = openhttpa_headers::attest_headers::AtHsResponseHeaders {
                        cipher_suite: openhttpa_proto::CipherSuite::X25519MlKem768Aes256GcmSha384,
                        random: server_random.to_vec(),
                        key_share_json: serde_json::to_vec(
                            &openhttpa_core::handshake::ServerKeyShare {
                                ecdhe_public: server_pub.ecdhe_public,
                                mlkem_ciphertext: ct,
                                signature_alg: Some(openhttpa_core::handshake::SIG_ALG_ML_DSA_65),

                                mlkem_public: server_pub.mlkem_public,
                            },
                        )
                        .unwrap(),
                        base_id,
                        version: openhttpa_proto::ProtocolVersion::V2,
                        expires_secs: 3600,
                        quotes: vec![],
                        secrets: vec![],
                        cargo: None,
                        ticket_resumption: None,
                        server_signatures: vec![],
                        zk_proof: None,
                    };
                    return Ok(openhttpa_transport::connection::TransportResponse {
                        status: http::StatusCode::OK,
                        headers: resp_hdrs.encode(),
                        body: openhttpa_transport::connection::empty_body(),
                        trailers: None,
                    });
                }

                let base_id_str = req
                    .headers
                    .get("Attest-Base-ID")
                    .ok_or_else(|| {
                        openhttpa_transport::connection::SendError::Protocol(
                            "missing Attest-Base-ID header".into(),
                        )
                    })?
                    .to_str()
                    .map_err(|e| {
                        openhttpa_transport::connection::SendError::Protocol(format!(
                            "invalid Attest-Base-ID header value: {e}"
                        ))
                    })?;
                let session = self.sessions.get(base_id_str).unwrap().clone();
                let request = openhttpa_headers::decode_attest_ticket(&req.headers)
                    .unwrap()
                    .nonce;
                let res_body = ::serde_json::json!({ "id": "chat-123", "object": "chat.completion", "created": 123_456_789, "model": "mock-model", "choices": [{ "index": 0, "message": { "role": "assistant", "content": "Mock reply" } }] });
                let data = serde_json::to_vec(&res_body).map_err(|e| {
                    openhttpa_transport::connection::SendError::Protocol(e.to_string())
                })?;

                let (nonce, data) = session.seal_response(request, &data).unwrap();
                Ok(openhttpa_transport::connection::TransportResponse {
                    status: http::StatusCode::OK,
                    headers: http::HeaderMap::new(),
                    body: openhttpa_transport::connection::full_body(
                        serde_json::to_vec(&::serde_json::json!({
                            "nonce": nonce,
                        "ciphertext": hex::encode(data)
                        }))
                        .unwrap_or_default(),
                    ),
                    trailers: None,
                })
            })
        }
    }

    #[tokio::test]
    #[cfg_attr(
        not(debug_assertions),
        ignore = "release builds refuse simulated hardware"
    )]
    async fn client_builds_and_chats() {
        let h_client = openhttpa_client::OpenHttpaClient::builder()
            .server_uri("http://127.0.0.1:8080".parse().unwrap())
            .transport(std::sync::Arc::new(DummyTransport {
                sessions: Arc::new(dashmap::DashMap::new()),
            }))
            .verifier(std::sync::Arc::new(
                openhttpa_attestation::MockVerifier::default(),
            ))
            .strict_attestation(false)
            .build();

        let client = ConfidentialLlmClient::new(h_client, "mock-model", "/chat/completions")
            .await
            .unwrap();

        let reply: String = client
            .chat(&[ChatMessage {
                role: Role::User,
                content: "Hello!".to_owned(),
            }])
            .await
            .unwrap();
        assert_ne!(reply, "");
    }

    // ── LlmError display tests ───────────────────────────────────────────────

    #[test]
    fn llm_error_handshake_display() {
        let e = LlmError::Handshake("connection refused".to_owned());
        assert!(e.to_string().contains("connection refused"));
    }

    #[test]
    fn llm_error_transport_display() {
        let e = LlmError::Transport("timeout".to_owned());
        assert!(e.to_string().contains("timeout"));
    }

    #[test]
    fn llm_error_invalid_response_display() {
        let e = LlmError::InvalidResponse("unexpected JSON".to_owned());
        assert!(e.to_string().contains("unexpected JSON"));
    }

    #[test]
    fn llm_error_inference_display() {
        let e = LlmError::Inference("no choices".to_owned());
        assert!(e.to_string().contains("no choices"));
    }

    // ── compute_vai_hashes determinism ───────────────────────────────────────

    #[test]
    fn compute_vai_hashes_is_deterministic() {
        let msgs = vec![ChatMessage {
            role: Role::User,
            content: "test input".to_owned(),
        }];
        let (model_id1, input_hash1, output_hash1) =
            ConfidentialLlmClient::compute_vai_hashes("gpt-4o", &msgs, "test output");
        let (model_id2, input_hash2, output_hash2) =
            ConfidentialLlmClient::compute_vai_hashes("gpt-4o", &msgs, "test output");
        assert_eq!(model_id1, model_id2);
        assert_eq!(input_hash1, input_hash2);
        assert_eq!(output_hash1, output_hash2);
    }

    #[test]
    fn compute_vai_hashes_sensitive_to_model() {
        let msgs = vec![ChatMessage {
            role: Role::User,
            content: "hello".to_owned(),
        }];
        let (h1, _, _) = ConfidentialLlmClient::compute_vai_hashes("gpt-4o", &msgs, "reply");
        let (h2, _, _) = ConfidentialLlmClient::compute_vai_hashes("llama3", &msgs, "reply");
        assert_ne!(h1, h2, "Different models must produce different model IDs");
    }

    #[test]
    fn compute_vai_hashes_sensitive_to_content() {
        let msgs1 = vec![ChatMessage {
            role: Role::User,
            content: "input A".to_owned(),
        }];
        let msgs2 = vec![ChatMessage {
            role: Role::User,
            content: "input B".to_owned(),
        }];
        let (_, h1, _) = ConfidentialLlmClient::compute_vai_hashes("model", &msgs1, "output");
        let (_, h2, _) = ConfidentialLlmClient::compute_vai_hashes("model", &msgs2, "output");
        assert_ne!(h1, h2, "Different inputs must produce different hashes");
    }

    #[test]
    fn compute_vai_hashes_output_hash_differs_on_content_change() {
        let msgs = vec![ChatMessage {
            role: Role::User,
            content: "prompt".to_owned(),
        }];
        let (_, _, h1) = ConfidentialLlmClient::compute_vai_hashes("model", &msgs, "response A");
        let (_, _, h2) = ConfidentialLlmClient::compute_vai_hashes("model", &msgs, "response B");
        assert_ne!(h1, h2);
    }

    #[test]
    fn different_conversations_never_share_an_input_hash() {
        let hash = |messages: &[(Role, &str)]| {
            let messages: Vec<_> = messages
                .iter()
                .map(|(role, content)| ChatMessage {
                    role: role.clone(),
                    content: (*content).to_owned(),
                })
                .collect();
            ConfidentialLlmClient::compute_vai_hashes("m", &messages, "").1
        };
        // Both are "userapproveassistantdone" without the length prefixes.
        assert_ne!(
            hash(&[(Role::User, "approve"), (Role::Assistant, "done")]),
            hash(&[(Role::User, "approveassistantdone")]),
        );
    }

    /// Feed `chunks` to the parser and return the whole text.
    fn read_events(chunks: &[&[u8]]) -> Result<String, LlmError> {
        let mut events = StreamEvents::default();
        let mut text = String::new();
        for chunk in chunks {
            text += &events.push(chunk)?;
        }
        Ok(text + &events.finish()?)
    }

    #[test]
    fn stream_events_survive_any_chunking() {
        let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"Grü\"}}]}\n\n: ping\n\n\
                   data: {\"choices\":[{\"delta\":{\"content\":\"ße\"}}]}\n\ndata: [DONE]\n\n";
        assert_eq!(read_events(&[sse.as_bytes()]).unwrap(), "Grüße");
        let bytes: Vec<&[u8]> = sse.as_bytes().chunks(1).collect();
        assert_eq!(read_events(&bytes).unwrap(), "Grüße");
        // One object per line, as `OpenHttpaSession::seal_stream` sends.
        let lines = b"{\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\n".repeat(2);
        assert_eq!(read_events(&[&lines]).unwrap(), "aa");
        assert_eq!(read_events(&[&lines[..50], &lines[50..]]).unwrap(), "aa");
    }

    #[test]
    fn stream_errors_are_not_swallowed() {
        let failed = read_events(&[b"data: {\"error\":{\"message\":\"overloaded\"}}\n\n"]);
        assert!(matches!(failed, Err(LlmError::Inference(_))));
        let garbled = read_events(&[b"data: {\"choices\":\n\n"]);
        assert!(matches!(garbled, Err(LlmError::InvalidResponse(_))));
    }
}
