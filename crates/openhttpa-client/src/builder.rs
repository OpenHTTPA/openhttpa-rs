// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

//! Builder for [`OpenHttpaClient`].

use std::sync::Arc;

use http::Uri;

use openhttpa_attestation::verifier::QuoteVerifier;
use openhttpa_tee::{TeeConfig, detect_best_provider, provider::TeeProvider};
use openhttpa_transport::connection::AttestTransport;

use crate::client::OpenHttpaClient;

/// Builder for [`OpenHttpaClient`].  All fields optional; fail-closed defaults apply
/// (`strict_attestation` defaults to `true`).
pub struct OpenHttpaClientBuilder {
    server_uri: Option<Uri>,
    tee_providers: Vec<Arc<dyn TeeProvider>>,
    verifier: Option<Arc<dyn QuoteVerifier>>,
    transport: Option<Arc<dyn AttestTransport>>,
    tee_config: Option<TeeConfig>,
    strict_attestation: bool,
    required_server_quote_types: Vec<openhttpa_proto::QuoteType>,
    require_preflight: bool,
    oblivious_config: Option<ObliviousConfig>,
    server_identity_pub: Option<Vec<u8>>,
    cipher_suite: openhttpa_proto::CipherSuite,
    /// Maximum bytes to buffer for a non-streaming response body.
    /// Defaults to [`DEFAULT_MAX_RESPONSE_SIZE`].
    max_response_size: Option<usize>,
}

impl Default for OpenHttpaClientBuilder {
    fn default() -> Self {
        Self {
            server_uri: None,
            tee_providers: Vec::new(),
            verifier: None,
            transport: None,
            tee_config: None,
            // Fail closed by default: refuse unattested servers unless the
            // caller explicitly opts out via `.strict_attestation(false)`.
            strict_attestation: true,
            required_server_quote_types: Vec::new(),
            require_preflight: false,
            oblivious_config: None,
            server_identity_pub: None,
            cipher_suite: openhttpa_proto::CipherSuite::X25519MlKem768Aes256GcmSha384,
            max_response_size: None,
        }
    }
}

/// Default maximum response size for non-streaming trusted requests (16 MiB).
/// Override with [`OpenHttpaClientBuilder::max_response_size`].
pub const DEFAULT_MAX_RESPONSE_SIZE: usize = 16 * 1024 * 1024;

/// Configuration for Oblivious `OpenHTTPA` (O-HTTPA).
///
/// Enables HPKE-encapsulation of all requests through an oblivious gateway,
/// so the gateway cannot correlate requests to clients.
#[derive(Clone, Debug)]
pub struct ObliviousConfig {
    /// URI of the oblivious gateway/relay.
    pub gateway_uri: Uri,
    /// Raw X25519 public key of the target TEE server for HPKE encapsulation,
    /// encoded as 32 raw bytes (RFC 9180 §5.1 encapsulation key format).
    ///
    /// # Key format
    ///
    /// This MUST be the server's Diffie-Hellman public key in the X25519
    /// representation: 32 bytes in the format described by RFC 7748 §6.1
    /// (little-endian Montgomery-form u-coordinate). This is the format
    /// produced by `x25519_dalek::PublicKey::to_bytes()` and
    /// `openssl pkey -outform DER -pubout | tail -c 32`.
    ///
    /// Do NOT use SPKI DER or any other wrapped format here.
    pub server_public_key: Vec<u8>,
    /// Key ID for the HPKE public key (for server-side key rotation).
    pub key_id: u8,
}

impl OpenHttpaClientBuilder {
    #[must_use]
    pub fn server_uri(mut self, uri: Uri) -> Self {
        self.server_uri = Some(uri);
        self
    }

    #[must_use]
    pub fn tee_provider(mut self, p: Arc<dyn TeeProvider>) -> Self {
        self.tee_providers = vec![p];
        self
    }

    #[must_use]
    pub fn add_tee_provider(mut self, p: Arc<dyn TeeProvider>) -> Self {
        self.tee_providers.push(p);
        self
    }

    #[must_use]
    pub fn tee_config(mut self, config: TeeConfig) -> Self {
        self.tee_config = Some(config);
        self
    }

    #[must_use]
    pub fn verifier(mut self, v: Arc<dyn QuoteVerifier>) -> Self {
        self.verifier = Some(v);
        self
    }

    #[must_use]
    pub fn transport(mut self, t: Arc<dyn AttestTransport>) -> Self {
        self.transport = Some(t);
        self
    }

    /// Require exactly one server quote of each of these types, and no others.
    ///
    /// Set this whenever the server attests with more than one TEE, for example
    /// `[QuoteType::Tdx, QuoteType::NvidiaGpu]`. Without it, a server that leaves
    /// out its GPU quote is still accepted on its CPU quote.
    #[must_use]
    pub fn required_server_quote_types(
        mut self,
        types: impl IntoIterator<Item = openhttpa_proto::QuoteType>,
    ) -> Self {
        self.required_server_quote_types = types.into_iter().collect();
        self
    }

    #[must_use]
    pub const fn strict_attestation(mut self, s: bool) -> Self {
        self.strict_attestation = s;
        self
    }

    #[must_use]
    pub const fn require_preflight(mut self, r: bool) -> Self {
        self.require_preflight = r;
        self
    }

    /// Configure the client to use an Oblivious Gateway (O-HTTPA).
    ///
    /// When configured, all requests will be encapsulated using HPKE and sent to the
    /// specified gateway instead of directly to the target server.
    #[must_use]
    pub fn oblivious_gateway(
        mut self,
        gateway_uri: Uri,
        server_public_key: Vec<u8>,
        key_id: u8,
    ) -> Self {
        self.oblivious_config = Some(ObliviousConfig {
            gateway_uri,
            server_public_key,
            key_id,
        });
        self
    }

    /// Cipher suite to offer in `AtHS`; the handshake fails if the server does
    /// not support it. Defaults to `X25519_ML_KEM768_AES256GCM_SHA384`; choose
    /// `P384_ML_KEM1024_AES256GCM_SHA384` for the larger parameter sets.
    ///
    /// A suite outside [`CipherSuite::preferred_list`] makes every handshake
    /// fail before anything is sent.
    ///
    /// [`CipherSuite::preferred_list`]: openhttpa_proto::CipherSuite::preferred_list
    #[must_use]
    pub const fn cipher_suite(mut self, suite: openhttpa_proto::CipherSuite) -> Self {
        self.cipher_suite = suite;
        self
    }

    /// Pin a server ML-DSA public key for post-quantum signature verification.
    #[must_use]
    pub fn server_identity_pub(mut self, pk: Vec<u8>) -> Self {
        self.server_identity_pub = Some(pk);
        self
    }

    /// Override the maximum response body size for non-streaming trusted requests.
    ///
    /// The default is [`DEFAULT_MAX_RESPONSE_SIZE`] (16 MiB).  Set a smaller
    /// value for latency-sensitive APIs or a larger value for bulk-data
    /// endpoints.  For arbitrarily large responses use
    /// [`OpenHttpaClient::trusted_request_streaming`] instead.
    ///
    /// # Panics
    ///
    /// Panics if `bytes` is zero.
    #[must_use]
    pub fn max_response_size(mut self, bytes: usize) -> Self {
        assert!(bytes > 0, "max_response_size must be > 0");
        self.max_response_size = Some(bytes);
        self
    }

    /// Build the client, panicking on a configuration error.
    ///
    /// Prefer [`Self::try_build`] in production code.
    ///
    /// # Panics
    ///
    /// Panics with the [`ClientBuildError`] message if `server_uri` was not
    /// set, no TEE provider could be detected, or no verifier was configured
    /// (see [`Self::try_build`]).
    #[must_use]
    pub fn build(self) -> OpenHttpaClient {
        match self.try_build() {
            Ok(client) => client,
            Err(e) => panic!("OpenHttpaClientBuilder::build: {e}"),
        }
    }

    /// Build the client, returning an error instead of panicking.
    ///
    /// A server-quote verifier is **mandatory**. Only a debug build with the
    /// crate's `mock` feature falls back to
    /// [`openhttpa_attestation::MockVerifier`] (with a loud warning); every
    /// other build fails closed, so a client never silently trusts a server.
    ///
    /// # Errors
    ///
    /// [`ClientBuildError`] for a missing server URI, a missing verifier, or
    /// a failed TEE provider auto-detection.
    pub fn try_build(self) -> Result<OpenHttpaClient, ClientBuildError> {
        let uri = self.server_uri.ok_or(ClientBuildError::MissingServerUri)?;

        let tee_provider: Arc<dyn TeeProvider> = if self.tee_providers.is_empty() {
            let config = self.tee_config.unwrap_or_default();
            detect_best_provider(&config)
                .map_err(|e| ClientBuildError::NoTeeProvider(e.to_string()))?
        } else if self.tee_providers.len() == 1 {
            self.tee_providers[0].clone()
        } else {
            Arc::new(openhttpa_tee::provider::CompositeTeeProvider::new(
                self.tee_providers,
            ))
        };

        #[cfg(all(feature = "mock", debug_assertions))]
        let verifier: Arc<dyn QuoteVerifier> = self.verifier.unwrap_or_else(|| {
            tracing::warn!(
                "SECURITY: OpenHTTPA client has no quote verifier; using MockVerifier \
                 because the `mock` feature is enabled. Server attestation is NOT checked."
            );
            Arc::new(openhttpa_attestation::MockVerifier::default())
        });
        #[cfg(not(all(feature = "mock", debug_assertions)))]
        let verifier: Arc<dyn QuoteVerifier> =
            self.verifier.ok_or(ClientBuildError::MissingVerifier)?;

        let transport = self.transport.unwrap_or_else(|| {
            Arc::new(openhttpa_transport::reqwest_adapter::ReqwestTransport::new())
        });

        // Wrap in ObliviousClient if configured, routing encapsulated traffic
        // through `conf.gateway_uri` so the target TEE server cannot observe client IP.
        let transport: Arc<dyn AttestTransport> = if let Some(conf) = self.oblivious_config {
            Arc::new(
                openhttpa_transport::oblivious::ObliviousClient::new(
                    transport,
                    conf.server_public_key,
                    conf.key_id,
                )
                .with_gateway(conf.gateway_uri),
            )
        } else {
            transport
        };

        Ok(OpenHttpaClient {
            server_uri: uri,
            tee_provider,
            verifier,
            transport: Some(transport),
            strict_attestation: self.strict_attestation,
            required_server_quote_types: self.required_server_quote_types,
            require_preflight: self.require_preflight,
            server_identity_pub: self.server_identity_pub,
            cipher_suite: self.cipher_suite,
            max_response_size: self.max_response_size.unwrap_or(DEFAULT_MAX_RESPONSE_SIZE),
        })
    }
}

/// Configuration error from [`OpenHttpaClientBuilder::try_build`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ClientBuildError {
    /// `server_uri` was not set.
    #[error("server_uri is required")]
    MissingServerUri,
    /// No server-quote verifier was configured (and this is not a debug `mock` build).
    #[error("a quote verifier must be configured (enable the `mock` feature only for tests)")]
    MissingVerifier,
    /// TEE provider auto-detection failed.
    #[error("failed to detect a valid TEE provider: {0}")]
    NoTeeProvider(String),
}

#[cfg(test)]
mod build_tests {
    use super::*;

    fn builder() -> OpenHttpaClientBuilder {
        OpenHttpaClientBuilder::default()
            .server_uri("http://127.0.0.1:1".parse().unwrap())
            .tee_provider(Arc::new(openhttpa_tee::mock::MockTeeProvider::default()))
    }

    #[test]
    fn missing_server_uri_is_an_error() {
        let err = OpenHttpaClientBuilder::default().try_build().err();
        assert_eq!(err, Some(ClientBuildError::MissingServerUri));
    }

    #[cfg(not(all(feature = "mock", debug_assertions)))]
    #[test]
    fn missing_verifier_is_an_error_without_mock_feature() {
        assert_eq!(
            builder().try_build().err(),
            Some(ClientBuildError::MissingVerifier)
        );
    }

    #[cfg(all(feature = "mock", debug_assertions))]
    #[test]
    fn missing_verifier_falls_back_to_mock_only_with_mock_feature() {
        assert!(builder().try_build().is_ok());
    }

    #[test]
    fn explicit_verifier_builds() {
        let built = builder()
            .verifier(Arc::new(openhttpa_attestation::MockVerifier::default()))
            .try_build();
        assert!(built.is_ok());
    }
}
