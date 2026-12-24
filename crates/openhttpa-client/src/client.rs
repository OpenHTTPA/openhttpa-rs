// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

//! [`OpenHttpaClient`] — the high-level async client.

use std::sync::Arc;

use http::Uri;
use thiserror::Error;
use tracing::instrument;

use openhttpa_attestation::verifier::QuoteVerifier;
use openhttpa_core::handshake::ClientKeyShare;
use openhttpa_core::session::{AttestSession, Side, StreamOpener, StreamSealer};
use openhttpa_crypto::key_exchange::HybridKemPair;
use openhttpa_headers::record::STREAM_CONTENT_TYPE;
use openhttpa_proto::{CipherSuite, ProtocolVersion};
use openhttpa_tee::{QuoteRequest, provider::TeeProvider};
use openhttpa_transport::connection::{AttestTransport, TransportRequest};
use sha2::Digest;

use crate::builder::OpenHttpaClientBuilder;

/// Protocol versions this client offers (and therefore accepts) in `AtHS`.
const OFFERED_VERSIONS: &[ProtocolVersion] = &[ProtocolVersion::V2];

/// VV-06: the server's `AtHS` parameters must be exactly what this client
/// offered; never substitute defaults (a short random used to become zeros).
fn validate_server_params(
    resp_hdrs: &openhttpa_headers::attest_headers::AtHsResponseHeaders,
    offered_suite: CipherSuite,
) -> Result<[u8; 32], ClientError> {
    let server_random: [u8; 32] = resp_hdrs.random.as_slice().try_into().map_err(|_| {
        ClientError::Handshake(format!(
            "server random must be 32 bytes, got {}",
            resp_hdrs.random.len()
        ))
    })?;
    if resp_hdrs.cipher_suite != offered_suite {
        return Err(ClientError::Handshake(format!(
            "server selected cipher suite {} that was not offered",
            resp_hdrs.cipher_suite
        )));
    }
    if !OFFERED_VERSIONS.contains(&resp_hdrs.version) {
        return Err(ClientError::Handshake(
            "server selected a protocol version that was not offered".to_owned(),
        ));
    }

    Ok(server_random)
}

/// Returns the authority component of `uri` with the default port stripped,
/// matching what an HTTP client library sends in the `Host` header (RFC 7230 §5.4).
///
/// Both client (MAC computation) and server (MAC verification via `Host` header)
/// must agree on the authority string.  Default ports must be omitted so that
/// URIs with explicit default ports (`https://host:443`) yield the same string
/// as those without (`https://host`).
fn ahl_authority(uri: &http::Uri) -> &str {
    let auth = match uri.authority() {
        Some(a) => a.as_str(),
        None => return "",
    };
    let default_port = match uri.scheme_str() {
        Some("https") => "443",
        Some("http") => "80",
        _ => return auth,
    };
    if let Some((host, port)) = auth.rsplit_once(':')
        && port == default_port
    {
        return host;
    }
    auth
}

/// Errors from the `OpenHTTPA` client.
// MED-06: non_exhaustive prevents breaking changes when new variants are added.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum ClientError {
    #[error("handshake error: {0}")]
    Handshake(String),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("attestation verification failed: {0}")]
    Attestation(String),
    #[error("session not attested")]
    NotAttested,
    #[error("serialisation error: {0}")]
    Serialisation(String),
    #[error("key exchange error: {0}")]
    KeyExchange(String),
}

/// The `OpenHTTPA` async client.
///
/// # Security defaults
///
/// - `strict_attestation` defaults to `true` (fail-closed production posture).
///   Explicitly call `.strict_attestation(false)` only for local development against
///   unattested servers.
/// - `max_response_size` defaults to [`crate::builder::DEFAULT_MAX_RESPONSE_SIZE`] (16 MiB).
///   Increase only for known bulk-data endpoints.
#[allow(dead_code)]
#[derive(Clone)]
pub struct OpenHttpaClient {
    pub(crate) server_uri: Uri,
    pub(crate) tee_provider: Arc<dyn TeeProvider>,
    pub(crate) verifier: Arc<dyn QuoteVerifier>,
    pub(crate) transport: Option<Arc<dyn AttestTransport>>,
    pub(crate) strict_attestation: bool,
    pub(crate) required_server_quote_types: Vec<openhttpa_proto::QuoteType>,
    pub(crate) require_preflight: bool,
    pub(crate) server_identity_pub: Option<Vec<u8>>,
    pub(crate) cipher_suite: CipherSuite,
    /// Maximum bytes to buffer for non-streaming response bodies.
    pub(crate) max_response_size: usize,
}

impl OpenHttpaClient {
    /// Set attestation strictness.
    #[must_use]
    pub const fn strict_attestation(mut self, s: bool) -> Self {
        self.strict_attestation = s;
        self
    }

    /// Entry point for creating a builder.
    #[must_use]
    pub fn builder() -> OpenHttpaClientBuilder {
        OpenHttpaClientBuilder::default()
    }

    /// Perform the `AtHS` handshake and return a live [`AttestSession`].
    ///
    /// The client:
    /// 1. Generates a hybrid KEM key pair.
    /// 2. (Optionally) generates a TEE quote over the public key share.
    /// 3. Sends the `ATTEST` request with all `Attest-*` headers.
    /// 4. Receives the server's key share + quotes.
    /// 5. (Optionally) verifies the server's quote.
    /// 6. Derives session key material via HKDF.
    ///
    /// # Errors
    ///
    /// Returns [`Err`](`ClientError`) if key generation, the handshake, or
    /// session key derivation fails.
    ///
    /// # Panics
    ///
    /// Panics if internal cryptographic state is corrupted.
    #[instrument(skip_all, name = "client.attest_handshake")]
    pub async fn attest_handshake(&self) -> Result<AttestSession, ClientError> {
        // 1. Optional: Preflight to get fresh server challenge.
        let challenge = if self.require_preflight {
            Some(self.perform_preflight().await?)
        } else {
            None
        };

        // 2. Generate client parameters.
        let client_kem = HybridKemPair::generate_for(self.cipher_suite)
            .map_err(|e| ClientError::Handshake(e.to_string()))?;
        let client_pub_share = client_kem.public_key_share();

        // O-03: Unified entropy generation via aws-lc-rs SystemRandom.
        let mut client_random = [0u8; 32];
        let rng = openhttpa_crypto::rand::SystemRandom::new();
        openhttpa_crypto::rand::SecureRandom::fill(&rng, &mut client_random)
            .map_err(|_| ClientError::Handshake("RNG failure".to_owned()))?;

        let client_share = ClientKeyShare {
            ecdhe_public: client_pub_share.ecdhe_public,
            mlkem_public: client_pub_share.mlkem_public,
            signature_alg: Some(openhttpa_core::handshake::SIG_ALG_ML_DSA_65),
        };
        let client_share_bytes = serde_json::to_vec(&client_share)
            .map_err(|e| ClientError::Serialisation(e.to_string()))?;

        // 3. Optional: generate client quotes (M-HTTPA).
        let client_quotes =
            self.generate_client_quote(&client_random, &client_share, challenge.as_deref())?;

        // 4. Send ATTEST request and get response.
        let response = self
            .send_attest_request(
                &client_random,
                &client_share_bytes,
                client_quotes,
                challenge.clone(),
            )
            .await?;

        if !response.status.is_success() {
            let err_body = openhttpa_transport::connection::to_bytes(response.body, 4096)
                .await
                .unwrap_or_default();
            return Err(ClientError::Handshake(format!(
                "server returned error {}: {}",
                response.status,
                String::from_utf8_lossy(&err_body)
            )));
        }

        // 4. Decode response and extract server parameters.
        let resp_hdrs =
            openhttpa_headers::attest_headers::AtHsResponseHeaders::decode(&response.headers)
                .map_err(|e| ClientError::Handshake(format!("invalid response headers: {e}")))?;

        let server_share: openhttpa_core::handshake::ServerKeyShare =
            serde_json::from_slice(&resp_hdrs.key_share_json)
                .map_err(|e| ClientError::Handshake(format!("invalid server key share: {e}")))?;

        let server_random = validate_server_params(&resp_hdrs, self.cipher_suite)?;

        // 5. Compute transcript hash (M-01).
        // Must match AtHsExecutor::execute_server: canonical length-prefixed fields.
        let mut hasher = sha2::Sha384::new();

        // 1. Client Random
        hasher.update((client_random.len() as u64).to_be_bytes());
        hasher.update(client_random);

        // 2. Client Challenge (Hardened: 48 bytes to match server)
        let mut challenge_bytes = [0u8; 48];
        if let Some(c) = challenge.as_deref() {
            let len = c.len().min(48);
            challenge_bytes[..len].copy_from_slice(&c[..len]);
        }
        hasher.update((challenge_bytes.len() as u64).to_be_bytes());
        hasher.update(challenge_bytes);

        // 3. Client Key Share (ECDHE)
        hasher.update((client_share.ecdhe_public.len() as u64).to_be_bytes());
        hasher.update(&client_share.ecdhe_public);

        // 4. Client Key Share (ML-KEM)
        hasher.update((client_share.mlkem_public.len() as u64).to_be_bytes());
        hasher.update(&client_share.mlkem_public);

        // 5. Server Random
        hasher.update((server_random.len() as u64).to_be_bytes());
        hasher.update(server_random);

        // 6. Server Key Share (ECDHE)
        hasher.update((server_share.ecdhe_public.len() as u64).to_be_bytes());
        hasher.update(&server_share.ecdhe_public);

        // 7. Server Key Share (ML-KEM CT)
        hasher.update((server_share.mlkem_ciphertext.len() as u64).to_be_bytes());
        hasher.update(&server_share.mlkem_ciphertext);

        // 8. Server Key Share (ML-KEM Public)
        hasher.update((server_share.mlkem_public.len() as u64).to_be_bytes());
        hasher.update(&server_share.mlkem_public);

        // 9. Negotiated Cipher Suite (2 bytes)
        hasher.update(resp_hdrs.cipher_suite.numeric_id().to_be_bytes());

        // 10. Negotiated Protocol Version (1 byte)
        hasher.update([resp_hdrs.version.numeric_id()]);

        let transcript_hash = hasher.finalize().to_vec();

        // 5.5 Verify ML-DSA PQC Signature if server_identity_pub is pinned.
        self.verify_pqc_server_sig(&resp_hdrs, &transcript_hash)?;

        // 6. Verify server quotes.
        let attestation_result = self
            .verify_server_quotes(&resp_hdrs, &transcript_hash)
            .await?;

        // 7. Combine KEM shares and derive session keys.
        let server_key_share = openhttpa_crypto::key_exchange::KeyShare {
            ecdhe_public: server_share.ecdhe_public,
            mlkem_public: vec![],
        };
        let hybrid_ss = client_kem
            .client_combine(&server_key_share, &server_share.mlkem_ciphertext)
            .map_err(|e| ClientError::KeyExchange(e.to_string()))?;

        let session_keys =
            openhttpa_core::handshake::SessionKeys::derive(hybrid_ss.as_bytes(), &transcript_hash)
                .map_err(|e| ClientError::Handshake(format!("key derivation failed: {e}")))?;

        let expires_at = std::time::Instant::now()
            .checked_add(std::time::Duration::from_secs(resp_hdrs.expires_secs))
            .ok_or_else(|| ClientError::Handshake("absurd session lifetime".to_owned()))?;

        Ok(AttestSession::new(
            resp_hdrs.base_id,
            self.cipher_suite,
            ProtocolVersion::V2,
            session_keys,
            expires_at,
            openhttpa_core::ReplayStrategy::default(),
            attestation_result,
        ))
    }

    /// Verify the server's ML-DSA signature over the handshake transcript if
    /// a pinned identity key is configured.
    ///
    /// # Errors
    /// Returns [`ClientError::Attestation`] if the key is pinned but no
    /// signature was supplied, or if the signature fails verification.
    fn verify_pqc_server_sig(
        &self,
        resp_hdrs: &openhttpa_headers::attest_headers::AtHsResponseHeaders,
        transcript_hash: &[u8],
    ) -> Result<(), ClientError> {
        let Some(ref pub_key_bytes) = self.server_identity_pub else {
            return Ok(());
        };
        if resp_hdrs.server_signatures.is_empty() {
            return Err(ClientError::Attestation(
                "server did not provide PQC signature but identity key is pinned".to_string(),
            ));
        }
        let sig = &resp_hdrs.server_signatures[0];
        let ctx = openhttpa_core::handshake::verify_server_transcript_signature(
            pub_key_bytes,
            transcript_hash,
            sig,
        )
        .map_err(|e| ClientError::Attestation(format!("PQC signature verification failed: {e}")))?;
        if ctx == openhttpa_core::handshake::TranscriptSigContext::LegacyEmpty {
            tracing::warn!("server signed the transcript with the legacy empty ML-DSA context");
        }
        Ok(())
    }

    /// Perform a preflight `OPTIONS` request to obtain a fresh challenge from the server.
    #[instrument(skip(self), name = "client.preflight")]
    async fn perform_preflight(&self) -> Result<Vec<u8>, ClientError> {
        let transport = self
            .transport
            .as_ref()
            .ok_or_else(|| ClientError::Transport("No transport".to_string()))?;

        let uri = format!(
            "{}/attest",
            self.server_uri.to_string().trim_end_matches('/')
        )
        .parse()
        .expect("Valid URL");

        let req = TransportRequest {
            method: http::Method::OPTIONS,
            uri,
            headers: http::HeaderMap::new(),
            body: openhttpa_transport::connection::empty_body(),
            trailers: None,
        };

        let resp = transport
            .send(req)
            .await
            .map_err(|e| ClientError::Handshake(format!("preflight failed: {e}")))?;

        if !resp.status.is_success() {
            return Err(ClientError::Handshake(format!(
                "preflight returned error {}",
                resp.status
            )));
        }

        let _resp_bytes = openhttpa_transport::connection::to_bytes(resp.body, 1024 * 1024)
            .await
            .map_err(|e| ClientError::Handshake(format!("preflight body error: {e}")))?;

        let preflight_hdrs =
            openhttpa_headers::attest_headers::PreflightResponseHeaders::decode(&resp.headers)
                .map_err(|e| ClientError::Handshake(format!("invalid preflight headers: {e}")))?;

        Ok(preflight_hdrs.challenge)
    }

    fn generate_client_quote(
        &self,
        client_random: &[u8; 32],
        client_share: &ClientKeyShare,
        challenge: Option<&[u8]>,
    ) -> Result<Vec<openhttpa_proto::AttestQuote>, ClientError> {
        let mut hasher = sha2::Sha384::new();

        // 1. Client Random
        hasher.update((client_random.len() as u64).to_be_bytes());
        hasher.update(client_random);

        // 2. Client Challenge (Hardened: 48 bytes to match server)
        let mut challenge_bytes = [0u8; 48];
        if let Some(c) = challenge {
            let len = c.len().min(48);
            challenge_bytes[..len].copy_from_slice(&c[..len]);
        }
        hasher.update((challenge_bytes.len() as u64).to_be_bytes());
        hasher.update(challenge_bytes);

        // 3. Client Key Share (ECDHE)
        hasher.update((client_share.ecdhe_public.len() as u64).to_be_bytes());
        hasher.update(&client_share.ecdhe_public);

        // 4. Client Key Share (ML-KEM)
        hasher.update((client_share.mlkem_public.len() as u64).to_be_bytes());
        hasher.update(&client_share.mlkem_public);

        let client_binding = hasher.finalize().to_vec();
        let mut report_data = [0u8; 64];
        // T-10 Hardening: Prepend "openhttpa hs client" prefix.
        let prefix = b"openhttpa hs client";
        let mut hasher = sha2::Sha512::new();
        sha2::Digest::update(&mut hasher, prefix);
        sha2::Digest::update(&mut hasher, &client_binding);
        report_data.copy_from_slice(&hasher.finalize());

        match self
            .tee_provider
            .generate_quotes(&QuoteRequest { report_data })
        {
            Ok(qs) => Ok(qs),
            Err(e) if self.strict_attestation => Err(ClientError::Attestation(e.to_string())),
            Err(_) => Ok(vec![]),
        }
    }

    async fn send_attest_request(
        &self,
        client_random: &[u8; 32],
        client_share_bytes: &[u8],
        client_quotes: Vec<openhttpa_proto::AttestQuote>,
        challenge: Option<Vec<u8>>,
    ) -> Result<openhttpa_transport::connection::TransportResponse, ClientError> {
        let req_headers = openhttpa_headers::attest_headers::AtHsRequestHeaders {
            // One key share is sent, so only the suite it belongs to is offered.
            cipher_suites: vec![self.cipher_suite],
            random: client_random.to_vec(),
            versions: OFFERED_VERSIONS.to_vec(),
            key_shares_json: client_share_bytes.to_vec(),
            date: chrono::Utc::now().to_rfc3339(),
            base_creation: openhttpa_proto::AtbCreation::New,
            direct_attestation: true,
            allow_untrusted_requests: false,
            client_quotes,
            challenge,
            signatures: vec![],
            ticket: None,
            provenance: None,
        };

        let transport = self
            .transport
            .as_ref()
            .ok_or_else(|| ClientError::Transport("No transport".to_string()))?;

        let uri = format!(
            "{}/attest",
            self.server_uri.to_string().trim_end_matches('/')
        )
        .parse()
        .expect("Valid URL");

        let req = openhttpa_transport::connection::TransportRequest {
            method: http::Method::from_bytes(b"ATTEST")
                .expect("ATTEST is a valid HTTP method name"),
            uri,
            headers: req_headers.encode(),
            body: openhttpa_transport::connection::empty_body(),
            trailers: None,
        };

        transport
            .send(req)
            .await
            .map_err(|e| ClientError::Handshake(e.to_string()))
    }

    async fn verify_server_quotes(
        &self,
        resp_hdrs: &openhttpa_headers::attest_headers::AtHsResponseHeaders,
        transcript_hash: &[u8],
    ) -> Result<Option<openhttpa_proto::VerificationResult>, ClientError> {
        let mut composite_result: Option<openhttpa_proto::VerificationResult> = None;
        if resp_hdrs.quotes.is_empty() {
            if self.strict_attestation || !self.required_server_quote_types.is_empty() {
                return Err(ClientError::Attestation(
                    "server attestation required but missing".to_owned(),
                ));
            }
        } else {
            openhttpa_core::handshake::check_quote_types(
                &resp_hdrs.quotes,
                &self.required_server_quote_types,
            )
            .map_err(|e| ClientError::Attestation(format!("server evidence rejected: {e}")))?;
            for quote in &resp_hdrs.quotes {
                let mut report_data = [0u8; 64];
                // T-10 Hardening: Prepend "openhttpa hs server" prefix.
                let prefix = b"openhttpa hs server";
                let mut hasher = sha2::Sha512::new();
                sha2::Digest::update(&mut hasher, prefix);
                sha2::Digest::update(&mut hasher, transcript_hash);
                report_data.copy_from_slice(&hasher.finalize());

                // QUDD is not serialized in the response header. Reconstruct it
                // from the locally computed transcript instead of trusting wire metadata.
                let mut bound_quote = quote.clone();
                bound_quote.qudd = bytes::Bytes::copy_from_slice(&report_data);
                let res = self
                    .verifier
                    .verify(&bound_quote, &report_data)
                    .await
                    .map_err(|e| ClientError::Attestation(e.to_string()))?;

                if let Some(ref mut primary) = composite_result {
                    primary.secondary.push(res);
                } else {
                    composite_result = Some(res);
                }
            }
        }
        Ok(composite_result)
    }

    /// Send a trusted request on an attested session.
    ///
    /// AEAD-encrypts the body with the session's `client_write_key` and sends
    /// the `Attest-Base-ID` and `Attest-Ticket` headers.
    ///
    /// # Errors
    /// Returns [`Err`] if encryption, transmission, or decryption fails.
    ///
    /// # Panics
    /// Panics if nonce counter overflows (extremely unlikely).
    #[instrument(skip(self, session, body))]
    pub async fn trusted_request(
        &self,
        session: &AttestSession,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<Vec<u8>, ClientError> {
        self.trusted_request_ext(session, method, path, body, None)
            .await
    }

    /// Send a trusted request on an attested session with streaming body.
    ///
    /// Encrypts each chunk of the input stream and returns the decrypted response
    /// stream. The returned stream yields an error if the response is not
    /// authentic or was cut short, so read it to the end before acting on it as
    /// a whole.
    ///
    /// # Errors
    /// Returns [`Err`] if encryption or transmission fails.
    #[instrument(skip(self, session, body_stream))]
    pub async fn trusted_request_streaming(
        &self,
        session: &AttestSession,
        method: &str,
        path: &str,
        body_stream: openhttpa_transport::connection::TransportBody,
    ) -> Result<openhttpa_transport::connection::TransportBody, ClientError> {
        if !session.is_alive() {
            return Err(ClientError::NotAttested);
        }

        let transport = self
            .transport
            .as_ref()
            .ok_or_else(|| ClientError::Transport("No transport configured".to_string()))?;

        let mut base_uri_str = self.server_uri.to_string();
        if base_uri_str.ends_with('/') && path.starts_with('/') {
            base_uri_str.pop();
        }
        let full_uri_str = format!("{base_uri_str}{path}");
        let full_uri: http::Uri = full_uri_str.parse().map_err(|e| {
            ClientError::Handshake(format!("Invalid request URI '{full_uri_str}': {e}"))
        })?;
        let final_path = full_uri.path();

        // The ticket authenticates the request line and headers. It takes a
        // request number of its own; the frames are bound to that number.
        let mut headers = http::HeaderMap::new();
        let (request, _) = session
            .seal_request(
                method,
                final_path,
                full_uri.query(),
                ahl_authority(&full_uri),
                &mut headers,
                b"",
                None,
            )
            .map_err(|e| ClientError::Handshake(e.to_string()))?;
        headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static(STREAM_CONTENT_TYPE),
        );
        let sealed = StreamSealer::new(session.clone(), Side::Client, request)
            .seal_all(http_body_util::BodyExt::into_data_stream(body_stream));

        let req = TransportRequest {
            method: http::Method::from_bytes(method.as_bytes()).map_err(|e| {
                ClientError::Transport(format!("invalid HTTP method '{method}': {e}"))
            })?,
            uri: full_uri,
            headers,
            body: openhttpa_transport::connection::full_body_from_stream(sealed),
            trailers: None,
        };

        let resp = transport
            .send(req)
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))?;

        if !resp.status.is_success() {
            return Err(ClientError::Transport(format!(
                "Server returned error: {}",
                resp.status
            )));
        }

        let opened = StreamOpener::new(session.clone(), Side::Client, request)
            .open_all(http_body_util::BodyExt::into_data_stream(resp.body));
        Ok(openhttpa_transport::connection::full_body_from_stream(
            opened,
        ))
    }

    /// Send a trusted request on an attested session with optional extra headers.
    ///
    /// # Errors
    /// Returns [`Err`](`ClientError`) if encryption, transmission, or decryption fails.
    ///
    /// # Panics
    /// Panics if nonce counter overflows (extremely unlikely).
    #[instrument(skip(self, session, body, extra_headers))]
    pub async fn trusted_request_ext(
        &self,
        session: &AttestSession,
        method: &str,
        path: &str,
        body: &[u8],
        extra_headers: Option<http::HeaderMap>,
    ) -> Result<Vec<u8>, ClientError> {
        self.send_trusted(session, method, path, body, extra_headers, None)
            .await
    }

    /// Seal, send and unseal one trusted request. `rtt0_salt` is `Some` for a
    /// 0-RTT flight and is carried in the `Attest-Ticket` header (ADR-006).
    async fn send_trusted(
        &self,
        session: &AttestSession,
        method: &str,
        path: &str,
        body: &[u8],
        extra_headers: Option<http::HeaderMap>,
        rtt0_salt: Option<[u8; 16]>,
    ) -> Result<Vec<u8>, ClientError> {
        if !session.is_alive() {
            return Err(ClientError::NotAttested);
        }

        let transport = self
            .transport
            .as_ref()
            .ok_or_else(|| ClientError::Transport("No transport configured".to_string()))?;

        // Construct full URI for transport and extract the path for AHL binding.
        // This ensures that even if the route is nested (e.g. under /api),
        // the client binds to the full path as seen by the server's OriginalUri.
        let mut base_uri_str = self.server_uri.to_string();
        if base_uri_str.ends_with('/') && path.starts_with('/') {
            base_uri_str.pop();
        }
        let full_uri_str = format!("{base_uri_str}{path}");
        let full_uri: http::Uri = full_uri_str.parse().map_err(|e| {
            ClientError::Handshake(format!("Invalid request URI '{full_uri_str}': {e}"))
        })?;
        let final_path = full_uri.path();

        // 1. Seal body with session keys.
        let mut headers = extra_headers.unwrap_or_default();
        let (request, encrypted_body) = session
            .seal_request(
                method,
                final_path,
                full_uri.query(),
                ahl_authority(&full_uri),
                &mut headers,
                body,
                rtt0_salt,
            )
            .map_err(|e| ClientError::Handshake(e.to_string()))?;
        headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/json"),
        );

        let req = TransportRequest {
            method: http::Method::from_bytes(method.as_bytes()).map_err(|e| {
                ClientError::Transport(format!("invalid HTTP method '{method}': {e}"))
            })?,
            uri: full_uri,
            headers,
            body: openhttpa_transport::connection::full_body(
                serde_json::to_vec(&serde_json::json!({
                    "ciphertext": hex::encode(encrypted_body)
                }))
                .map_err(|e| ClientError::Transport(e.to_string()))?,
            ),
            trailers: None,
        };

        let resp = transport
            .send(req)
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))?;

        if !resp.status.is_success() {
            return Err(ClientError::Transport(format!(
                "Server returned error: {}",
                resp.status
            )));
        }

        // 3. Unseal response body (bounded by max_response_size to prevent DoS).
        let resp_bytes =
            openhttpa_transport::connection::to_bytes(resp.body, self.max_response_size)
                .await
                .map_err(|e| ClientError::Transport(e.to_string()))?;

        Self::unseal_response_body(session, request, &resp_bytes)
    }

    /// Send a 0-RTT trusted request using a resumption ticket.
    ///
    /// ## 0-RTT Key Schedule (SA-05, ADR-006)
    ///
    /// `resumed` is the session during which `ticket` was issued. The flight's
    /// keys are `derive_0rtt(resumption_master_secret, salt)` for a fresh random
    /// 16-byte salt sent in the `Attest-Ticket` header; the resumption master
    /// secret never leaves the two endpoints (the ticket is opaque to the
    /// client and travels in clear). Counters restart at 1 under the fresh keys.
    ///
    /// 0-RTT data is replayable at the transport level, so only safe methods
    /// are allowed (the server answers others with `425 Too Early`), and each
    /// ticket is single-use.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Handshake`] if the ticket is not 0-RTT eligible,
    /// the method is not safe, or key derivation fails, and any error of
    /// [`Self::trusted_request_ext`].
    #[instrument(skip(self, resumed, ticket, body))]
    pub async fn trusted_request_0rtt(
        &self,
        resumed: &AttestSession,
        ticket: &openhttpa_proto::types::SessionTicket,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<Vec<u8>, ClientError> {
        if !ticket.rtt0_eligible {
            return Err(ClientError::Handshake(
                "ticket is not eligible for 0-RTT".to_owned(),
            ));
        }
        let m = http::Method::from_bytes(method.as_bytes())
            .map_err(|e| ClientError::Handshake(format!("invalid HTTP method '{method}': {e}")))?;
        if !m.is_safe() {
            // Refuse before anything is sealed or sent: replayable 0-RTT data
            // must not carry state-changing requests.
            return Err(ClientError::Handshake(format!(
                "0-RTT is only permitted for safe methods, not {method}"
            )));
        }

        let mut rtt0_salt = [0u8; 16];
        let rng = openhttpa_crypto::rand::SystemRandom::new();
        openhttpa_crypto::rand::SecureRandom::fill(&rng, &mut rtt0_salt)
            .map_err(|_| ClientError::Handshake("RNG failure".to_owned()))?;

        let mut state = resumed.export_durable();
        state
            .begin_rtt0(&rtt0_salt)
            .map_err(|e| ClientError::Handshake(format!("key derivation failed: {e}")))?;
        let session = AttestSession::from_durable(&state);

        let mut extra = http::HeaderMap::new();
        extra.insert(
            &*openhttpa_headers::HDR_ATTEST_TICKET_RESUMPTION,
            http::HeaderValue::from_str(&hex::encode(&ticket.ticket))
                .map_err(|e| ClientError::Handshake(format!("invalid ticket header: {e}")))?,
        );
        self.send_trusted(&session, method, path, body, Some(extra), Some(rtt0_salt))
            .await
    }

    fn unseal_response_body(
        session: &AttestSession,
        request: u64,
        resp_body: &[u8],
    ) -> Result<Vec<u8>, ClientError> {
        #[derive(serde::Deserialize)]
        struct Sealed {
            nonce: u64,
            ciphertext: String,
        }
        let sealed: Sealed = serde_json::from_slice(resp_body)
            .map_err(|e| ClientError::Serialisation(e.to_string()))?;
        let ciphertext = hex::decode(&sealed.ciphertext)
            .map_err(|e| ClientError::Serialisation(e.to_string()))?;
        session
            .open_response(request, sealed.nonce, ciphertext)
            .map_err(|e| ClientError::Handshake(format!("response: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// VV-06 regression: only offered parameters and a full 32-byte random.
    #[test]
    #[allow(deprecated)]
    fn server_params_must_match_the_offer() {
        let offered = CipherSuite::X25519MlKem768Aes256GcmSha384;
        let ok = openhttpa_headers::attest_headers::AtHsResponseHeaders {
            cipher_suite: CipherSuite::X25519MlKem768Aes256GcmSha384,
            random: vec![0xcd; 32],
            key_share_json: b"{}".to_vec(),
            base_id: openhttpa_proto::AtbId::new(),
            version: ProtocolVersion::V2,
            expires_secs: 60,
            quotes: vec![],
            secrets: vec![],
            cargo: None,
            ticket_resumption: None,
            server_signatures: vec![],
            zk_proof: None,
        };
        assert_eq!(validate_server_params(&ok, offered).unwrap(), [0xcd; 32]);
        for bad_random in [vec![], vec![1; 31], vec![1; 33]] {
            let mut r = ok.clone();
            r.random = bad_random;
            assert!(validate_server_params(&r, offered).is_err());
        }
        let mut r = ok.clone();
        for other in [
            CipherSuite::X25519Aes256GcmSha384,
            CipherSuite::P384MlKem1024Aes256GcmSha384,
        ] {
            r.cipher_suite = other;
            assert!(validate_server_params(&r, offered).is_err());
        }
        let mut r = ok;
        r.version = ProtocolVersion::V1;
        assert!(validate_server_params(&r, offered).is_err());
    }

    struct DummyTransport;
    impl openhttpa_transport::connection::AttestTransport for DummyTransport {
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
                if req.method == http::Method::OPTIONS {
                    let resp_hdrs = openhttpa_headers::attest_headers::PreflightResponseHeaders {
                        cipher_suites: vec![
                            openhttpa_proto::CipherSuite::X25519MlKem768Aes256GcmSha384,
                        ],
                        versions: vec![openhttpa_proto::ProtocolVersion::V2],
                        challenge: vec![0x42u8; 32],
                        oblivious_supported: false,
                    };
                    return Ok(openhttpa_transport::connection::TransportResponse {
                        status: http::StatusCode::OK,
                        headers: resp_hdrs.encode(),
                        body: openhttpa_transport::connection::empty_body(),
                        trailers: None,
                    });
                }

                let req_hdrs =
                    openhttpa_headers::attest_headers::AtHsRequestHeaders::decode(&req.headers)
                        .unwrap();
                let client_share: openhttpa_core::handshake::ClientKeyShare =
                    serde_json::from_slice(&req_hdrs.key_shares_json).unwrap();

                // Perform a real "server" side of the KEM to get valid ciphertext
                let server_pair =
                    openhttpa_crypto::key_exchange::HybridKemPair::generate().unwrap();
                let server_pub = server_pair.public_key_share();
                let client_ks = openhttpa_crypto::key_exchange::KeyShare {
                    ecdhe_public: client_share.ecdhe_public,
                    mlkem_public: client_share.mlkem_public,
                };
                let (_, ct) = server_pair.server_combine(&client_ks).unwrap();

                let resp_hdrs = openhttpa_headers::attest_headers::AtHsResponseHeaders {
                    cipher_suite: openhttpa_proto::CipherSuite::X25519MlKem768Aes256GcmSha384,
                    random: vec![0u8; 32],
                    key_share_json: serde_json::to_vec(
                        &openhttpa_core::handshake::ServerKeyShare {
                            ecdhe_public: server_pub.ecdhe_public,
                            mlkem_ciphertext: ct,
                            mlkem_public: server_pub.mlkem_public,
                            signature_alg: Some(openhttpa_core::handshake::SIG_ALG_ML_DSA_65),
                        },
                    )
                    .unwrap(),
                    base_id: openhttpa_proto::AtbId::new(),
                    version: openhttpa_proto::ProtocolVersion::V2,
                    expires_secs: 3600,
                    quotes: vec![],
                    secrets: vec![],
                    cargo: None,
                    ticket_resumption: None,
                    server_signatures: vec![],
                    zk_proof: None,
                };
                Ok(openhttpa_transport::connection::TransportResponse {
                    status: http::StatusCode::OK,
                    headers: resp_hdrs.encode(),
                    body: openhttpa_transport::connection::empty_body(),
                    trailers: None,
                })
            })
        }
    }

    #[tokio::test]
    async fn client_handshake_produces_live_session() {
        let client = OpenHttpaClient::builder()
            .server_uri("http://127.0.0.1:8080".parse().unwrap())
            .transport(Arc::new(DummyTransport))
            .verifier(Arc::new(openhttpa_attestation::MockVerifier::default()))
            .strict_attestation(false)
            .build();
        let session = client.attest_handshake().await.unwrap();
        assert!(session.is_alive());
    }

    #[tokio::test]
    async fn default_client_rejects_unattested_server() {
        let client = OpenHttpaClient::builder()
            .server_uri("http://127.0.0.1:8080".parse().unwrap())
            .transport(Arc::new(DummyTransport))
            .verifier(Arc::new(openhttpa_attestation::MockVerifier::default()))
            .build();
        let err = client.attest_handshake().await.unwrap_err();
        assert!(
            matches!(err, ClientError::Attestation(_)),
            "expected fail-closed Attestation error by default, got {err:?}"
        );
    }

    struct QuddCheckingVerifier;
    impl openhttpa_attestation::QuoteVerifier for QuddCheckingVerifier {
        fn verify<'a>(
            &'a self,
            quote: &'a openhttpa_proto::AttestQuote,
            report_data: &'a [u8; 64],
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<
                            openhttpa_proto::VerificationResult,
                            openhttpa_attestation::verifier::VerificationError,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async move {
                assert_eq!(quote.qudd.as_ref(), report_data);
                Ok(openhttpa_proto::VerificationResult::default())
            })
        }
    }

    #[tokio::test]
    async fn server_quote_qudd_is_reconstructed_from_transcript() {
        let client = OpenHttpaClient::builder()
            .server_uri("http://127.0.0.1:8080".parse().unwrap())
            .verifier(Arc::new(QuddCheckingVerifier))
            .strict_attestation(true)
            .build();
        let response = openhttpa_headers::attest_headers::AtHsResponseHeaders {
            cipher_suite: openhttpa_proto::CipherSuite::X25519MlKem768Aes256GcmSha384,
            random: vec![0u8; 32],
            key_share_json: vec![],
            base_id: openhttpa_proto::AtbId::new(),
            version: openhttpa_proto::ProtocolVersion::V2,
            expires_secs: 3600,
            quotes: vec![openhttpa_proto::AttestQuote {
                quote_type: openhttpa_proto::QuoteType::SevSnp,
                format: openhttpa_proto::QuoteFormat::SevSnpBundleV1,
                raw: bytes::Bytes::new(),
                qudd: bytes::Bytes::new(),
                collateral_uris: vec![],
            }],
            secrets: vec![],
            cargo: None,
            ticket_resumption: None,
            server_signatures: vec![],
            zk_proof: None,
        };

        assert!(
            client
                .verify_server_quotes(&response, &[0x42; 48])
                .await
                .is_ok()
        );
    }
}
