// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

//! `AtHS` (Attest Handshake) executor — SIGMA-I model.
//!
//! ## SIGMA-I flow
//!
//! ```text
//! Client                           TService
//! ──────                           ────────
//! ← OPTIONS (preflight)
//!                                  → preflight response
//! ← ATTEST (AtHS request)
//!   Attest-Cipher-Suites, Attest-Key-Shares,
//!   Attest-Versions, Attest-Random, ...
//!                                  → 200 OK (AtHS response)
//!                                    Attest-Cipher-Suite, Attest-Key-Share,
//!                                    Attest-Base-ID, Attest-Quotes, ...
//! (both sides derive session keys from hybrid shared secret + transcript)
//! ```

use openhttpa_attestation::{PolicyEngine, QuoteVerifier, RevocationProvider};
pub use openhttpa_crypto::{hkdf::SessionKeys, key_exchange::HybridKemPair};
use openhttpa_headers::transcript::Transcript;
use openhttpa_proto::{
    AtbId, AttestQuote, CipherSuite, OpenHttpaError, ProtocolVersion, ProvenanceChain,
};
use openhttpa_tee::provider::{QuoteRequest, TeeProvider};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::sync::Arc;
use thiserror::Error;
use tracing::{debug, instrument};

pub const SIG_ALG_ML_DSA_65: SigAlg = SigAlg::MlDsa65;

/// Check which kinds of quote a peer sent, before verifying any of them.
///
/// A GPU quote proves that some genuine GPU signed the transcript. It says
/// nothing about the software that holds the session key, so a set with only
/// GPU quotes is always refused. If `required` is not empty, `quotes` must hold
/// exactly one quote of each of those types and nothing else.
///
/// # Errors
/// Returns a description of the first violation.
pub fn check_quote_types(
    quotes: &[AttestQuote],
    required: &[openhttpa_proto::QuoteType],
) -> Result<(), String> {
    if !quotes.is_empty()
        && quotes
            .iter()
            .all(|q| q.quote_type == openhttpa_proto::QuoteType::NvidiaGpu)
    {
        return Err("a GPU quote needs a CPU TEE quote next to it".to_owned());
    }
    if required.is_empty() {
        return Ok(());
    }
    for (i, quote) in quotes.iter().enumerate() {
        let kind = &quote.quote_type;
        if !required.contains(kind) {
            return Err(format!("unexpected quote type {kind:?}"));
        }
        if quotes[..i].iter().any(|q| q.quote_type == *kind) {
            return Err(format!("duplicate quote type {kind:?}"));
        }
    }
    required
        .iter()
        .find(|t| !quotes.iter().any(|q| q.quote_type == **t))
        .map_or(Ok(()), |t| {
            Err(format!("missing required quote type {t:?}"))
        })
}

/// Domain separation prefix for server TEE quotes.
pub const HS_SERVER_PREFIX: &[u8] = b"openhttpa hs server";
/// Domain separation prefix for client TEE quotes.
pub const HS_CLIENT_PREFIX: &[u8] = b"openhttpa hs client";
/// FIPS 204 context string of the server's ML-DSA-65 signature over the transcript hash
/// (ADR-005). The signed message is the 48-byte SHA-384 transcript hash itself.
pub const HS_SERVER_SIG_CONTEXT: &[u8] = b"openhttpa/v1/hs-server-transcript";

/// How a server transcript signature verified (ADR-005).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TranscriptSigContext {
    /// Signed under [`HS_SERVER_SIG_CONTEXT`] (current servers).
    Context,
    /// Signed with the empty FIPS 204 context (servers before ADR-005); accepted so recorded
    /// sessions and deployed servers keep verifying.
    LegacyEmpty,
}

impl TranscriptSigContext {
    /// Human-readable label used in logs and audit output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Context => "FIPS 204 context \"openhttpa/v1/hs-server-transcript\"",
            Self::LegacyEmpty => "legacy empty FIPS 204 context (pre-ADR-005 server)",
        }
    }
}

/// Verify the server's ML-DSA-65 signature over `transcript_hash` under `identity_pub`.
///
/// The signature must verify under [`HS_SERVER_SIG_CONTEXT`]; failing that, under the empty
/// context of servers built before ADR-005. Accepting both is safe because a key used by current
/// software never signs with the empty context, so no signature from another role of the same key
/// can be replayed here.
///
/// # Errors
/// Returns [`openhttpa_crypto::pqc::PqcError::Verify`] if neither form verifies.
pub fn verify_server_transcript_signature(
    identity_pub: &[u8],
    transcript_hash: &[u8],
    signature: &[u8],
) -> Result<TranscriptSigContext, openhttpa_crypto::pqc::PqcError> {
    use openhttpa_crypto::pqc::MlDsaKeyPair;
    if MlDsaKeyPair::verify_with_context(
        identity_pub,
        transcript_hash,
        signature,
        HS_SERVER_SIG_CONTEXT,
    )
    .is_ok()
    {
        return Ok(TranscriptSigContext::Context);
    }
    MlDsaKeyPair::verify(identity_pub, transcript_hash, signature)
        .map(|()| TranscriptSigContext::LegacyEmpty)
}

/// The post-quantum digital signature algorithm negotiated during `AtHS`.
///
/// Using an enum (rather than `Option<String>`) means that any unrecognised
/// algorithm identifier in the JSON wire format is rejected at deserialisation
/// time, preventing algorithm-downgrade attacks (INFO-01).
///
/// # Wire format
/// Typed algorithm identifier for the signature algorithm used in `Attest-Key-Share`.
///
/// Using an enum instead of `Option<String>` prevents unknown algorithm identifiers
/// from reaching protocol logic (INFO-01).  Each variant carries an explicit
/// `#[serde(rename = ...)]` because `rename_all = "kebab-case"` maps `MlDsa65`
/// to `"ml-dsa65"` (no hyphen before the digit), whereas the NIST/IANA wire-format
/// is `"ml-dsa-65"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SigAlg {
    /// ML-DSA Level 3 (CRYSTALS-Dilithium-3), NIST FIPS 204 §5.
    ///
    /// This is the only algorithm currently defined by the `OpenHTTPA` v2
    /// specification.  New variants MUST be added here before they can be
    /// advertised or accepted by any endpoint.
    #[serde(rename = "ml-dsa-65")]
    MlDsa65,
}

impl SigAlg {
    /// Returns the IANA / NIST wire-format identifier string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ml-dsa-65",
        }
    }
}

/// Errors that can occur during the `AtHS` phase.
// MED-06: non_exhaustive prevents breaking changes when new variants are added.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum HandshakeError {
    #[error("no mutually supported cipher suite")]
    NoCipherSuiteOverlap,
    #[error("no mutually supported protocol version")]
    NoVersionOverlap,
    #[error("key exchange error: {0}")]
    KeyExchange(String),
    #[error("key derivation error: {0}")]
    KeyDerivation(String),
    #[error("serialisation error: {0}")]
    Serialisation(String),
    #[error("attestation required but not provided")]
    AttestationRequired,
    /// Client evidence was rejected, or the server could not produce its own evidence; the
    /// message says which.
    #[error("attestation failed: {0}")]
    Attestation(String),
    #[error("revocation check failed: {0}")]
    Revoked(String),
    #[error("policy violation: {0}")]
    Policy(String),
    #[error("internal protocol error: {0}")]
    Internal(String),
}

impl From<HandshakeError> for OpenHttpaError {
    fn from(e: HandshakeError) -> Self {
        match e {
            HandshakeError::NoCipherSuiteOverlap => Self::NegotiationFailed,
            HandshakeError::NoVersionOverlap => Self::UnsupportedVersion {
                version: String::new(),
            },
            HandshakeError::KeyDerivation(_) => Self::KeyDerivationFailed,
            _ => Self::HandshakeIntegrityFailed,
        }
    }
}

use zeroize::{Zeroize, ZeroizeOnDrop};

/// Key material that survives a successful `AtHS`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct AtHsResult {
    #[zeroize(skip)]
    pub atb_id: AtbId,
    pub session_keys: SessionKeys,
    #[zeroize(skip)]
    pub expires_at: std::time::Instant,
    /// TEE attestation quotes binding the transcript hash, if a provider was
    /// supplied.
    #[zeroize(skip)]
    pub server_quotes: Vec<AttestQuote>,
    /// Server random used in the transcript hash.
    pub server_random: [u8; 32],
    /// The computed transcript hash (SHA-384).
    pub transcript_hash: [u8; 48],
    /// Optional ML-DSA signatures.
    #[zeroize(skip)]
    pub server_signatures: Vec<Vec<u8>>,
    /// Verified attestation result from the client, if quotes were provided.
    #[zeroize(skip)]
    pub client_attestation_result: Option<openhttpa_proto::VerificationResult>,
    /// Optional ZK proof (succinct receipt).
    #[cfg(feature = "zk")]
    pub server_zk_proof: Option<Vec<u8>>,
}

/// JSON-serialisable client key share sent in `Attest-Key-Shares`.
#[derive(Debug, Serialize, Deserialize)]
pub struct ClientKeyShare {
    pub ecdhe_public: Vec<u8>,
    pub mlkem_public: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_alg: Option<SigAlg>,
}

/// JSON-serialisable server key share returned in `Attest-Key-Share`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerKeyShare {
    pub ecdhe_public: Vec<u8>,
    /// ML-KEM public key bytes (encapsulation key).
    pub mlkem_public: Vec<u8>,
    /// ML-KEM ciphertext (encapsulation result targeting client's public key).
    pub mlkem_ciphertext: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_alg: Option<SigAlg>,
}

// AttestationPolicy is now replaced by PolicyEngine

/// Request parameters for the server-side `AtHS` execution.
pub struct AtHsRequest<'a> {
    pub client_suites: &'a [CipherSuite],
    pub client_versions: &'a [ProtocolVersion],
    /// What the client offered, as it sent it:
    /// [`openhttpa_headers::transcript::offer_hash_of_request`], or
    /// [`openhttpa_headers::transcript::offer_hash`] over other transports.
    /// Hash the received tokens, not `client_suites` and `client_versions`,
    /// which leave out what this server does not know.
    pub client_offer: &'a [u8; 48],
    pub client_random: &'a [u8; 32],
    pub client_challenge: &'a [u8; 48], // Hardened: full 48-byte challenge
    pub client_share: &'a ClientKeyShare,
    pub client_quotes: &'a [AttestQuote],
    pub atb_ttl_secs: u64,
    /// Optional provenance chain (Phase 4).
    pub provenance: Option<&'a ProvenanceChain>,
}

/// Server-side `AtHS` executor.
pub struct AtHsExecutor {
    supported_suites: Vec<CipherSuite>,
    supported_versions: Vec<ProtocolVersion>,
    strict_attestation: bool,
    allow_debug: bool,
    policy_engine: Option<Arc<dyn PolicyEngine>>,
    revocation_provider: Option<Arc<dyn RevocationProvider>>,
    /// Exact set of client quote types that must be presented (each exactly
    /// once). Empty means client attestation is optional.
    required_client_quote_types: Vec<openhttpa_proto::QuoteType>,
    #[cfg(feature = "zk")]
    zk_config: Option<openhttpa_zk::ZkConfig>,
}

impl AtHsExecutor {
    /// Create a new executor.  If `supported_suites` is empty, every suite in
    /// [`CipherSuite::preferred_list`] is accepted.
    ///
    /// Suites this implementation cannot execute are dropped with an error log;
    /// if none remain, every handshake fails with
    /// [`HandshakeError::NoCipherSuiteOverlap`].
    #[must_use]
    pub fn new(
        supported_suites: Vec<CipherSuite>,
        supported_versions: Vec<ProtocolVersion>,
    ) -> Self {
        Self::with_config(supported_suites, supported_versions, false, false)
    }

    /// Create a new executor with explicit control over attestation strictness.
    #[must_use]
    pub fn with_strict_mode(
        supported_suites: Vec<CipherSuite>,
        supported_versions: Vec<ProtocolVersion>,
        strict_attestation: bool,
    ) -> Self {
        Self::with_config(
            supported_suites,
            supported_versions,
            strict_attestation,
            false,
        )
    }

    /// Create a new executor with full configuration.
    #[must_use]
    pub fn with_config(
        supported_suites: Vec<CipherSuite>,
        supported_versions: Vec<ProtocolVersion>,
        strict_attestation: bool,
        allow_debug: bool,
    ) -> Self {
        Self::with_all(
            supported_suites,
            supported_versions,
            strict_attestation,
            allow_debug,
            None,
            None,
        )
    }

    /// Create a new executor with full configuration including policy and revocation.
    #[must_use]
    pub fn with_all(
        supported_suites: Vec<CipherSuite>,
        supported_versions: Vec<ProtocolVersion>,
        strict_attestation: bool,
        allow_debug: bool,
        policy_engine: Option<Arc<dyn PolicyEngine>>,
        revocation_provider: Option<Arc<dyn RevocationProvider>>,
    ) -> Self {
        let suites = if supported_suites.is_empty() {
            CipherSuite::preferred_list().to_vec()
        } else {
            let (executable, rejected): (Vec<_>, Vec<_>) = supported_suites
                .into_iter()
                .partition(|suite| CipherSuite::preferred_list().contains(suite));
            for suite in rejected {
                tracing::error!(%suite, "ignoring configured cipher suite: not implemented by this key exchange");
            }
            executable
        };
        let versions = if supported_versions.is_empty() {
            vec![ProtocolVersion::V2, ProtocolVersion::V1]
        } else {
            supported_versions
        };
        Self {
            supported_suites: suites,
            supported_versions: versions,
            strict_attestation,
            allow_debug,
            policy_engine,
            revocation_provider,
            required_client_quote_types: Vec::new(),
            #[cfg(feature = "zk")]
            zk_config: None,
        }
    }

    /// Suites this executor negotiates, in priority order.
    #[must_use]
    pub fn supported_suites(&self) -> &[CipherSuite] {
        &self.supported_suites
    }

    /// Protocol versions this executor negotiates, in priority order.
    #[must_use]
    pub fn supported_versions(&self) -> &[ProtocolVersion] {
        &self.supported_versions
    }

    /// Require the client to present exactly these quote types, each once.
    ///
    /// With a non-empty requirement the handshake fails closed with
    /// [`HandshakeError::AttestationRequired`] when the client sends no quotes,
    /// and with [`HandshakeError::Attestation`] when a required type is
    /// missing, a type is duplicated, or an unexpected type is present. The
    /// check runs **before** any quote is verified, so a verifier is never
    /// asked to appraise an incomplete bundle. Duplicates in `types` are
    /// collapsed.
    #[must_use]
    pub fn with_required_client_quote_types(
        mut self,
        types: impl IntoIterator<Item = openhttpa_proto::QuoteType>,
    ) -> Self {
        let mut required: Vec<_> = types.into_iter().collect();
        required.sort_by_key(|t| format!("{t:?}"));
        required.dedup();
        self.required_client_quote_types = required;
        self
    }

    /// The configured client quote-type requirement (empty = optional).
    #[must_use]
    pub fn required_client_quote_types(&self) -> &[openhttpa_proto::QuoteType] {
        &self.required_client_quote_types
    }

    #[cfg(feature = "zk")]
    #[must_use]
    pub const fn with_zk(mut self, config: openhttpa_zk::ZkConfig) -> Self {
        self.zk_config = Some(config);
        self
    }

    /// Execute the server side of `AtHS`.
    ///
    /// This function orchestrates the Server-side `AtHS` phase of the SIGMA-I handshake.
    /// It performs the following steps:
    /// 1. **Negotiation**: Picks the first mutually-supported cipher suite and
    ///    protocol version from the client's preferences.
    /// 2. **Key Generation**: Generates a fresh [`HybridKemPair`] (X25519 + ML-KEM).
    /// 3. **Encapsulation**: Encapsulates a shared secret targeting the client's
    ///    provided ML-KEM public key.
    /// 4. **Transcript Binding**: Computes a SHA-384 hash over all public
    ///    parameters of the handshake to ensure integrity.
    /// 5. **Attestation**: If a [`TeeProvider`] is present, generates a quote
    ///    binding the transcript hash (C-TEE-1).
    /// 6. **Key Derivation**: Derives session keys from the hybrid secret and
    ///    the transcript hash.
    ///
    /// # Errors
    /// Returns [`HandshakeError`] if cipher suite negotiation fails, cryptographic
    /// operations fail, or attestation verification rejects the client.
    ///
    /// # Normal Cases
    /// - **Valid Client Preferences**: The client provides valid `Attest-Cipher-Suites` and
    ///   `Attest-Versions`, allowing the server to find a secure overlap.
    /// - **Valid Attestation**: The client's quotes (if provided) are verified against the policy engine
    ///   and revocation lists successfully. The server generates its own quote and returns it.
    /// - **Successful Execution**: The handshake completes, returning the negotiated suite, version,
    ///   the server's key share, and the derived `AtHsResult` containing session keys.
    ///
    /// # Edge Cases
    /// - **No Client Quotes Provided**: If `req.client_quotes` is empty, verification is skipped unless
    ///   [`Self::with_required_client_quote_types`] is set, in which case the handshake fails with
    ///   [`HandshakeError::AttestationRequired`].
    /// - **Strict Attestation Enabled without Provider**: If `strict_attestation` is true but no
    ///   `TeeProvider` is available on the server, the handshake aborts early.
    /// - **Unsupported Cipher Suites**: The client provides strong suites, but the server only supports
    ///   older or mismatched suites, resulting in a negotiation failure.
    ///
    /// # Failure Cases
    /// - **Cryptographic Failures (`KeyExchange`, `KeyDerivation`)**: Errors from `aws-lc-rs` or
    ///   ML-KEM during pair generation or encapsulation will fail the handshake immediately.
    /// - **Attestation Failures (`Attestation`, `Revoked`, `Policy`)**: If the client quote fails verification
    ///   (e.g., unauthorized hardware model, revoked AK, signature mismatch), the connection is rejected.
    /// - **No Overlap (`NoCipherSuiteOverlap`, `NoVersionOverlap`)**: Fails when the client and server
    ///   cannot agree on protocol parameters.
    ///
    /// # Global Impact Cases
    /// - **Session Security Root**: A successful execution establishes the master `SessionKeys` which provide
    ///   confidentiality, integrity, and authenticity for the remainder of the session.
    /// - **Mesh Integrity**: A single bypassed attestation check or leaked transcript hash here could allow
    ///   a rogue node to enter the Attested Agent Mesh, compromising the entire swarm. This function serves
    ///   as the primary ingress firewall for the TEE application.
    ///
    /// # Panics
    ///
    /// Panics if the internal transcript hash does not match the expected SHA-384
    /// output size (48 bytes).
    #[instrument(skip_all)]
    #[allow(clippy::too_many_lines)]
    pub async fn execute_server(
        &self,
        req: &AtHsRequest<'_>,
        tee_provider: Option<&dyn TeeProvider>,
        verifier: Option<&dyn QuoteVerifier>,
        identity_key: Option<&openhttpa_crypto::pqc::MlDsaKeyPair>,
    ) -> Result<(CipherSuite, ProtocolVersion, ServerKeyShare, AtHsResult), HandshakeError> {
        // PROTO-H01: Server-preference ordering for downgrade resistance.
        // Iterate server's supported suites (configured in priority order)
        // and pick the first one the client also supports. This ensures the
        // server controls suite selection, preventing a malicious client from
        // forcing a weaker suite that the server would otherwise deprioritize.
        let suite = self
            .supported_suites
            .iter()
            .find(|cs| req.client_suites.contains(cs))
            .copied()
            .ok_or(HandshakeError::NoCipherSuiteOverlap)?;

        // INFO-01: Warn when a deprecated (legacy) cipher suite is negotiated.
        // `P256Aes256GcmSha256` has a symmetric/asymmetric security-level mismatch
        // (128-bit classical vs 256-bit AES) and should not be used in new sessions.
        if suite.is_legacy() {
            tracing::warn!(
                suite = %suite,
                "Deprecated cipher suite negotiated — this suite (P-256 / AES-256-GCM) has a \
                 128-bit / 256-bit security-level mismatch. Upgrade to X25519_AES256GCM_SHA384 \
                 or a hybrid PQC suite."
            );
        }

        // Negotiate version, in the server's order of preference like the suite.
        let version = self
            .supported_versions
            .iter()
            .find(|v| req.client_versions.contains(v))
            .copied()
            .ok_or(HandshakeError::NoVersionOverlap)?;

        debug!(suite = ?suite, version = ?version, "negotiated parameters");

        // Generate server KEM pair.
        let server_pair = HybridKemPair::generate_for(suite)
            .map_err(|e| HandshakeError::KeyExchange(e.to_string()))?;
        let server_pub_share = server_pair.public_key_share();

        // Encapsulate against client's ML-KEM public key.
        let client_key_share = openhttpa_crypto::key_exchange::KeyShare {
            ecdhe_public: req.client_share.ecdhe_public.clone(),
            mlkem_public: req.client_share.mlkem_public.clone(),
        };
        let (hybrid_ss, ct_bytes) = server_pair
            .server_combine(&client_key_share)
            .map_err(|e| HandshakeError::KeyExchange(e.to_string()))?;

        // Generate server random (O-03: unified to aws_lc_rs::rand::SystemRandom).
        let mut server_random = [0u8; 32];
        let rng = openhttpa_crypto::rand::SystemRandom::new();
        openhttpa_crypto::rand::SecureRandom::fill(&rng, &mut server_random)
            .map_err(|_| HandshakeError::Internal("entropy source failure".to_string()))?;

        let transcript_bytes = Self::compute_transcript_hash(
            req,
            suite,
            version,
            server_random,
            &server_pub_share,
            &ct_bytes,
        );
        // If client quotes are provided, verify all of them.
        let client_attestation_result = self.verify_client_quotes(req, verifier).await?;

        // Derive session keys.
        let session_keys = SessionKeys::derive(hybrid_ss.as_bytes(), &transcript_bytes)
            .map_err(|e| HandshakeError::KeyDerivation(e.to_string()))?;

        let atb_id = AtbId::new();
        let expires_at = std::time::Instant::now()
            .checked_add(std::time::Duration::from_secs(req.atb_ttl_secs))
            .ok_or_else(|| {
                HandshakeError::KeyDerivation("atb_ttl_secs overflows Instant".to_owned())
            })?;

        // Bind the transcript hash into TEE quotes so the client can verify
        // the server's attestation covers this specific session (C-TEE-1).
        // T-10 Hardening: Prepend a domain-separated prefix to the report_data
        // to prevent cross-role quote re-use.
        //
        // HS-01 SECURITY NOTE — report_data transcript hash
        //
        // The 64-byte `report_data` field is computed as:
        //   SHA-512(prefix || transcript_hash)
        //
        // This yields exactly 64 bytes, avoiding truncation and ensuring full
        // 256-bit collision resistance against quantum adversaries.
        let server_quotes = if let Some(tee) = tee_provider {
            let mut report_data = [0u8; 64];
            let mut hasher = sha2::Sha512::new();
            sha2::Digest::update(&mut hasher, HS_SERVER_PREFIX);
            sha2::Digest::update(&mut hasher, transcript_bytes);
            report_data.copy_from_slice(&hasher.finalize());
            let req = QuoteRequest { report_data };

            // `TeeProvider` is synchronous and real TEEs block (device I/O, locks, collateral
            // downloads). Keep that off the async workers so one slow quote cannot stall every
            // other connection; `block_in_place` needs a multi-thread runtime, so fall back to a
            // direct call elsewhere (e.g. current-thread test runtimes).
            let generated = match tokio::runtime::Handle::try_current().map(|h| h.runtime_flavor())
            {
                Ok(tokio::runtime::RuntimeFlavor::MultiThread) => {
                    tokio::task::block_in_place(|| tee.generate_quotes(&req))
                }
                _ => tee.generate_quotes(&req),
            };
            match generated {
                Ok(qs) => qs,
                Err(e) if self.strict_attestation => {
                    return Err(HandshakeError::Attestation(format!(
                        "server evidence generation failed: {e}"
                    )));
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "server evidence generation failed in non-strict mode; proceeding without server quotes"
                    );
                    vec![]
                }
            }
        } else {
            if self.strict_attestation {
                return Err(HandshakeError::AttestationRequired);
            }
            vec![]
        };

        let mut server_signatures = Vec::new();
        if let Some(key) = identity_key {
            let sig = key
                .sign_with_context(&transcript_bytes, HS_SERVER_SIG_CONTEXT)
                .map_err(|e| HandshakeError::Internal(format!("ML-DSA sign failed: {e}")))?;
            server_signatures.push(sig);
        }

        #[cfg(feature = "zk")]
        let server_zk_proof =
            if let (Some(ref cfg), Some(quote)) = (&self.zk_config, server_quotes.first()) {
                if cfg.enabled {
                    let input = openhttpa_zk::ZkInput {
                        mode: openhttpa_zk::ZkMode::Handshake,
                        transcript_hash: transcript_bytes,
                        quote_bytes: quote.raw.to_vec(),
                        report_data: {
                            let mut rd = [0u8; 64];
                            let mut hasher = sha2::Sha512::new();
                            sha2::Digest::update(&mut hasher, HS_SERVER_PREFIX);
                            sha2::Digest::update(&mut hasher, transcript_bytes);
                            rd.copy_from_slice(&hasher.finalize());
                            rd
                        },
                        oracle_data: None,
                        vai_data: None,
                        dcap_collateral: None,
                    };
                    match openhttpa_zk::prover::ZkProver::prove(&input) {
                        Ok(receipt) => Some(
                            serde_json::to_vec(&receipt)
                                .map_err(|e| HandshakeError::Serialisation(e.to_string()))?,
                        ),
                        Err(e) => {
                            tracing::error!("ZK-proving failed: {e}");
                            None
                        }
                    }
                } else {
                    None
                }
            } else {
                None
            };

        let result = AtHsResult {
            atb_id,
            session_keys,
            expires_at,
            server_quotes,
            server_random,
            transcript_hash: transcript_bytes,
            server_signatures,
            client_attestation_result,
            #[cfg(feature = "zk")]
            server_zk_proof,
        };
        let server_share = ServerKeyShare {
            ecdhe_public: server_pub_share.ecdhe_public,
            mlkem_public: server_pub_share.mlkem_public,
            mlkem_ciphertext: ct_bytes,
            // Only advertise the signature algorithm when an identity key was
            // actually provided and signatures were produced.  Advertising
            // "ml-dsa-65" with an empty server_signatures would mislead clients
            // that validate the signature_alg field.
            signature_alg: identity_key.is_some().then_some(SIG_ALG_ML_DSA_65),
        };

        Ok((suite, version, server_share, result))
    }

    fn compute_transcript_hash(
        req: &AtHsRequest<'_>,
        suite: CipherSuite,
        version: ProtocolVersion,
        server_random: [u8; 32],
        server_pub_share: &openhttpa_crypto::key_exchange::KeyShare,
        ct_bytes: &[u8],
    ) -> [u8; 48] {
        Transcript {
            client_random: req.client_random,
            challenge: req.client_challenge,
            client_ecdhe: &req.client_share.ecdhe_public,
            client_mlkem: &req.client_share.mlkem_public,
            server_random: &server_random,
            server_ecdhe: &server_pub_share.ecdhe_public,
            mlkem_ciphertext: ct_bytes,
            server_mlkem: &server_pub_share.mlkem_public,
            suite,
            version,
            offer: req.client_offer,
        }
        .hash()
    }

    async fn verify_client_quotes(
        &self,
        req: &AtHsRequest<'_>,
        verifier: Option<&dyn QuoteVerifier>,
    ) -> Result<Option<openhttpa_proto::VerificationResult>, HandshakeError> {
        let mut composite_result: Option<openhttpa_proto::VerificationResult> = None;
        // Fail closed on an empty or incomplete bundle when a quote-type
        // policy is configured (before any verifier runs).
        if req.client_quotes.is_empty() && !self.required_client_quote_types.is_empty() {
            return Err(HandshakeError::AttestationRequired);
        }
        check_quote_types(req.client_quotes, &self.required_client_quote_types)
            .map_err(|e| HandshakeError::Attestation(format!("client evidence rejected: {e}")))?;
        // Early-exit when no quotes were submitted.
        if req.client_quotes.is_empty() {
            return Ok(None);
        }

        // SA-03: a client that submits attestation quotes MUST have a verifier
        // available on the server side.  Silently skipping verification when
        // `verifier` is `None` would accept any unauthenticated quote, defeating
        // the mutual-attestation guarantee entirely.  This is an unconditional
        // error regardless of `strict_attestation`.
        let v = verifier.ok_or(HandshakeError::AttestationRequired)?;

        for quote in req.client_quotes {
            // Compute the client-side binding hash that the client was expected
            // to embed in its TEE report_data field.  The binding covers all
            // client-contributed public material from the handshake.
            let mut hasher = Sha384::new();
            hasher.update((req.client_random.len() as u64).to_be_bytes());
            hasher.update(req.client_random);
            hasher.update((req.client_challenge.len() as u64).to_be_bytes());
            hasher.update(req.client_challenge);
            hasher.update((req.client_share.ecdhe_public.len() as u64).to_be_bytes());
            hasher.update(&req.client_share.ecdhe_public);
            hasher.update((req.client_share.mlkem_public.len() as u64).to_be_bytes());
            hasher.update(&req.client_share.mlkem_public);

            let client_binding = hasher.finalize();
            let mut report_data = [0u8; 64];
            // T-10 Hardening: Prepend domain separation prefix.
            let mut hasher = sha2::Sha512::new();
            sha2::Digest::update(&mut hasher, HS_CLIENT_PREFIX);
            sha2::Digest::update(&mut hasher, client_binding);
            report_data.copy_from_slice(&hasher.finalize());

            // QUDD is not sent on the wire. Fill it from our own transcript, as
            // the client does; the verifier checks it against the signed data.
            let mut bound_quote = quote.clone();
            bound_quote.qudd = bytes::Bytes::copy_from_slice(&report_data);
            let res = v.verify(&bound_quote, &report_data).await.map_err(|e| {
                HandshakeError::Attestation(format!("client evidence rejected: {e}"))
            })?;

            if let Some(ref mut primary) = composite_result {
                primary.secondary.push(res.clone());
            } else {
                composite_result = Some(res.clone());
            }

            // T-09 Hardening: Verify Freshness (ARL Rollback protection).
            // Reject quotes older than 24 hours to ensure the ARLs used during
            // verification were reasonably current.
            if let Some(iat) = res.claims.iat {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                if now > iat && now - iat > 86400 {
                    return Err(HandshakeError::Attestation(
                        "client evidence rejected: quote has expired (older than 24h)".to_owned(),
                    ));
                }
            }

            res.reject_debug_builds(self.allow_debug).map_err(|e| {
                HandshakeError::Attestation(format!("client evidence rejected: {e}"))
            })?;

            if let Some(ref pe) = self.policy_engine {
                pe.evaluate(&res)
                    .await
                    .map_err(|e| HandshakeError::Policy(e.to_string()))?;
            }

            if let Some(ref provider) = self.revocation_provider {
                provider
                    .check_revocation(&res)
                    .await
                    .map_err(|e| HandshakeError::Revoked(e.to_string()))?;
            }
        }
        Ok(composite_result)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use openhttpa_attestation::VerificationResult;

    fn setup_client() -> (ClientKeyShare, [u8; 32], [u8; 48]) {
        let client_random = [1u8; 32];
        let client_challenge = [2u8; 48];
        let client_pair = HybridKemPair::generate().unwrap();
        let client_pub = client_pair.public_key_share();
        let share = ClientKeyShare {
            ecdhe_public: client_pub.ecdhe_public,
            mlkem_public: client_pub.mlkem_public,
            signature_alg: Some(SIG_ALG_ML_DSA_65),
        };
        (share, client_random, client_challenge)
    }

    #[tokio::test]
    async fn executor_derives_session_keys() {
        let executor = AtHsExecutor::new(vec![], vec![]);
        let (client_share, client_random, client_challenge) = setup_client();
        let (suite, ver, _server_share, result) = executor
            .execute_server(
                &AtHsRequest {
                    client_suites: &[CipherSuite::X25519MlKem768Aes256GcmSha384],
                    client_versions: &[ProtocolVersion::V2],
                    client_offer: &[0; 48],
                    client_random: &client_random,
                    client_challenge: &client_challenge,
                    client_share: &client_share,
                    client_quotes: &[],
                    atb_ttl_secs: 3600,
                    provenance: None,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(suite, CipherSuite::X25519MlKem768Aes256GcmSha384);
        assert_eq!(ver, ProtocolVersion::V2);
        assert_eq!(result.session_keys.client_write_key.len(), 32);
    }

    /// ADR-005: the server signs the transcript under `HS_SERVER_SIG_CONTEXT`; the bytes differ
    /// from the pre-ADR-005 empty-context signature, which still verifies as `LegacyEmpty`.
    #[tokio::test]
    async fn transcript_signature_uses_the_fips204_context() {
        use openhttpa_crypto::pqc::MlDsaKeyPair;
        let executor = AtHsExecutor::new(vec![], vec![]);
        let identity = MlDsaKeyPair::generate().unwrap();
        let (client_share, client_random, client_challenge) = setup_client();
        let (_, _, _, result) = executor
            .execute_server(
                &AtHsRequest {
                    client_suites: &[CipherSuite::X25519MlKem768Aes256GcmSha384],
                    client_versions: &[ProtocolVersion::V2],
                    client_offer: &[0; 48],
                    client_random: &client_random,
                    client_challenge: &client_challenge,
                    client_share: &client_share,
                    client_quotes: &[],
                    atb_ttl_secs: 3600,
                    provenance: None,
                },
                None,
                None,
                Some(&identity),
            )
            .await
            .unwrap();
        let t = result.transcript_hash;
        let sig = &result.server_signatures[0];
        let pk = &identity.public_key;
        // New output: verifies only under the context, never as an empty-context signature.
        MlDsaKeyPair::verify_with_context(pk, &t, sig, HS_SERVER_SIG_CONTEXT).unwrap();
        assert!(MlDsaKeyPair::verify(pk, &t, sig).is_err());
        assert_eq!(
            verify_server_transcript_signature(pk, &t, sig).unwrap(),
            TranscriptSigContext::Context
        );
        // Old output still verifies, and is reported as legacy.
        let legacy = identity.sign(&t).unwrap();
        assert_eq!(
            verify_server_transcript_signature(pk, &t, &legacy).unwrap(),
            TranscriptSigContext::LegacyEmpty
        );
        // A signature under another context, or over another transcript, is refused.
        let other = identity
            .sign_with_context(&t, b"openhttpa/v1/epoch-session-binding")
            .unwrap();
        assert!(verify_server_transcript_signature(pk, &t, &other).is_err());
        let mut t2 = t;
        t2[0] ^= 1;
        assert!(verify_server_transcript_signature(pk, &t2, sig).is_err());
    }

    /// A suite the key exchange cannot run must never be negotiated, even when
    /// both peers ask for it: the session would claim cryptography it lacks.
    #[tokio::test]
    #[allow(deprecated)] // S-04: the deprecated suite must be refused too
    async fn unimplemented_suites_are_never_negotiated() {
        let (client_share, client_random, client_challenge) = setup_client();
        for suite in [
            CipherSuite::X25519Aes256GcmSha384,
            CipherSuite::P256Aes256GcmSha256,
            CipherSuite::X25519ChaCha20Poly1305Sha256,
        ] {
            for configured in [vec![], vec![suite]] {
                let executor = AtHsExecutor::new(configured, vec![]);
                let result = executor
                    .execute_server(
                        &AtHsRequest {
                            client_suites: &[suite],
                            client_versions: &[ProtocolVersion::V2],
                            client_offer: &[0; 48],
                            client_random: &client_random,
                            client_challenge: &client_challenge,
                            client_share: &client_share,
                            client_quotes: &[],
                            atb_ttl_secs: 3600,
                            provenance: None,
                        },
                        None,
                        None,
                        None,
                    )
                    .await;
                assert!(
                    matches!(result, Err(HandshakeError::NoCipherSuiteOverlap)),
                    "{suite} must not be negotiable"
                );
            }
        }
    }

    #[tokio::test]
    #[allow(deprecated)] // S-04: test verifies no-overlap error path; P256 suite intentional
    async fn no_suite_overlap_errors() {
        let executor = AtHsExecutor::new(vec![CipherSuite::P256Aes256GcmSha256], vec![]);
        let (client_share, client_random, client_challenge) = setup_client();
        let result = executor
            .execute_server(
                &AtHsRequest {
                    client_suites: &[CipherSuite::X25519MlKem768Aes256GcmSha384],
                    client_versions: &[ProtocolVersion::V2],
                    client_offer: &[0; 48],
                    client_random: &client_random,
                    client_challenge: &client_challenge,
                    client_share: &client_share,
                    client_quotes: &[],
                    atb_ttl_secs: 3600,
                    provenance: None,
                },
                None,
                None,
                None,
            )
            .await;
        assert!(matches!(result, Err(HandshakeError::NoCipherSuiteOverlap)));
    }

    #[tokio::test]
    async fn the_server_chooses_the_version() {
        let executor = AtHsExecutor::new(vec![], vec![ProtocolVersion::V2, ProtocolVersion::V1]);
        let (client_share, client_random, client_challenge) = setup_client();
        let result = executor
            .execute_server(
                &AtHsRequest {
                    client_suites: &[CipherSuite::X25519MlKem768Aes256GcmSha384],
                    client_versions: &[ProtocolVersion::V1, ProtocolVersion::V2],
                    client_offer: &[0; 48],
                    client_random: &client_random,
                    client_challenge: &client_challenge,
                    client_share: &client_share,
                    client_quotes: &[],
                    atb_ttl_secs: 3600,
                    provenance: None,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(result.1, ProtocolVersion::V2);
    }

    #[tokio::test]
    async fn no_version_overlap_errors() {
        let executor = AtHsExecutor::new(vec![], vec![ProtocolVersion::V2]);
        let (client_share, client_random, client_challenge) = setup_client();
        let result = executor
            .execute_server(
                &AtHsRequest {
                    client_suites: &[CipherSuite::X25519MlKem768Aes256GcmSha384],
                    client_versions: &[ProtocolVersion::V1],
                    client_offer: &[0; 48],
                    client_random: &client_random,
                    client_challenge: &client_challenge,
                    client_share: &client_share,
                    client_quotes: &[],
                    atb_ttl_secs: 3600,
                    provenance: None,
                },
                None,
                None,
                None,
            )
            .await;
        assert!(matches!(result, Err(HandshakeError::NoVersionOverlap)));
    }

    #[tokio::test]
    async fn strict_attestation_fails_without_provider() {
        let executor = AtHsExecutor::with_strict_mode(vec![], vec![], true);
        let (client_share, client_random, client_challenge) = setup_client();
        let result = executor
            .execute_server(
                &AtHsRequest {
                    client_suites: &[CipherSuite::X25519MlKem768Aes256GcmSha384],
                    client_versions: &[ProtocolVersion::V2],
                    client_offer: &[0; 48],
                    client_random: &client_random,
                    client_challenge: &client_challenge,
                    client_share: &client_share,
                    client_quotes: &[],
                    atb_ttl_secs: 3600,
                    provenance: None,
                },
                None,
                None,
                None,
            )
            .await;
        assert!(matches!(result, Err(HandshakeError::AttestationRequired)));
    }

    #[tokio::test]
    async fn execute_with_mock_tee_produces_quote() {
        use openhttpa_tee::mock::MockTeeProvider;

        let executor = AtHsExecutor::new(vec![], vec![]);
        let (client_share, client_random, client_challenge) = setup_client();
        let tee = MockTeeProvider::default();
        let (_, _, _, result) = executor
            .execute_server(
                &AtHsRequest {
                    client_suites: &[CipherSuite::X25519MlKem768Aes256GcmSha384],
                    client_versions: &[ProtocolVersion::V2],
                    client_offer: &[0; 48],
                    client_random: &client_random,
                    client_challenge: &client_challenge,
                    client_share: &client_share,
                    client_quotes: &[],
                    atb_ttl_secs: 3600,
                    provenance: None,
                },
                Some(&tee),
                None,
                None,
            )
            .await
            .unwrap();
        // A mock TEE provider should return a quote.
        assert_ne!(
            result.server_quotes,
            [] as [openhttpa_proto::AttestQuote; 0]
        );
    }

    /// A blocking TEE (real vTPM / SEV firmware) must not starve the runtime's other tasks.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn slow_tee_does_not_block_other_tasks() {
        use openhttpa_tee::mock::MockTeeProvider;
        use openhttpa_tee::provider::{QuoteRequest, TeeProvider, TeeProviderError};

        struct SlowTee(MockTeeProvider);
        impl TeeProvider for SlowTee {
            fn quote_type(&self) -> openhttpa_proto::QuoteType {
                self.0.quote_type()
            }
            fn generate_quote(
                &self,
                r: &QuoteRequest,
            ) -> Result<openhttpa_proto::AttestQuote, TeeProviderError> {
                std::thread::sleep(std::time::Duration::from_millis(400));
                self.0.generate_quote(r)
            }
            fn is_available(&self) -> bool {
                true
            }
        }

        let ticker = tokio::spawn(async {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            std::time::Instant::now()
        });
        let executor = AtHsExecutor::new(vec![], vec![]);
        let (client_share, client_random, client_challenge) = setup_client();
        let tee = SlowTee(MockTeeProvider::default());
        executor
            .execute_server(
                &AtHsRequest {
                    client_suites: &[CipherSuite::X25519MlKem768Aes256GcmSha384],
                    client_versions: &[ProtocolVersion::V2],
                    client_offer: &[0; 48],
                    client_random: &client_random,
                    client_challenge: &client_challenge,
                    client_share: &client_share,
                    client_quotes: &[],
                    atb_ttl_secs: 3600,
                    provenance: None,
                },
                Some(&tee),
                None,
                None,
            )
            .await
            .unwrap();
        let done = std::time::Instant::now();
        // With the single worker blocked inside the quote, the ticker could only run afterwards.
        assert!(ticker.await.unwrap() + std::time::Duration::from_millis(200) < done);
    }

    // Release builds have no `MockVerifier::new`.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn policy_measurement_mismatch_fails() {
        use openhttpa_attestation::{EatClaims, MockVerifier, SimplePolicy};
        use openhttpa_tee::mock::MockTeeProvider;
        use openhttpa_tee::provider::{QuoteRequest, TeeProvider};
        use sha2::{Digest, Sha384};

        let policy = Arc::new(SimplePolicy {
            allowed_hwmodels: vec!["correct-measurement".to_owned()],
            ..Default::default()
        });
        let executor = AtHsExecutor::with_all(vec![], vec![], false, false, Some(policy), None);

        let (client_share, client_random, client_challenge) = setup_client();

        // Compute report data as the executor expects (H-01/M-01 length-prefixed).
        let mut hasher = Sha384::new();
        hasher.update((client_random.len() as u64).to_be_bytes());
        hasher.update(client_random);
        hasher.update((client_challenge.len() as u64).to_be_bytes());
        hasher.update(client_challenge);
        hasher.update((client_share.ecdhe_public.len() as u64).to_be_bytes());
        hasher.update(&client_share.ecdhe_public);
        hasher.update((client_share.mlkem_public.len() as u64).to_be_bytes());
        hasher.update(&client_share.mlkem_public);
        let client_binding = hasher.finalize();
        let mut report_data = [0u8; 64];
        let prefix = b"openhttpa hs client";
        let mut hasher = sha2::Sha512::new();
        sha2::Digest::update(&mut hasher, prefix);
        sha2::Digest::update(&mut hasher, client_binding);
        report_data.copy_from_slice(&hasher.finalize());

        let tee = MockTeeProvider::default();
        let quote = tee.generate_quote(&QuoteRequest { report_data }).unwrap();

        let verifier = MockVerifier::new(VerificationResult {
            claims: EatClaims {
                hwmodel: Some("wrong-measurement".to_owned()),
                ..Default::default()
            },
            ..Default::default()
        });

        let result = executor
            .execute_server(
                &AtHsRequest {
                    client_suites: &[CipherSuite::X25519MlKem768Aes256GcmSha384],
                    client_versions: &[ProtocolVersion::V2],
                    client_offer: &[0; 48],
                    client_random: &client_random,
                    client_challenge: &client_challenge,
                    client_share: &client_share,
                    client_quotes: &[quote],
                    atb_ttl_secs: 3600,
                    provenance: None,
                },
                None,
                Some(&verifier),
                None,
            )
            .await;

        assert!(
            matches!(result, Err(HandshakeError::Policy(m)) if m.contains("unauthorized hardware model"))
        );
    }

    /// Quotes lose their QUDD on the wire, and hardware verifiers insist on it.
    /// Mock verifiers don't, which hid that no real client quote could pass.
    #[tokio::test]
    async fn client_quote_is_bound_to_the_transcript_before_verification() {
        struct NeedsQudd;
        impl QuoteVerifier for NeedsQudd {
            fn verify<'a>(
                &'a self,
                quote: &'a AttestQuote,
                report_data: &'a [u8; 64],
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = Result<
                                VerificationResult,
                                openhttpa_attestation::verifier::VerificationError,
                            >,
                        > + Send
                        + 'a,
                >,
            > {
                assert_eq!(quote.qudd.as_ref(), report_data);
                assert_ne!(report_data, &[0u8; 64]);
                Box::pin(async { Ok(VerificationResult::default()) })
            }
        }

        let (client_share, client_random, client_challenge) = setup_client();
        let from_wire = AttestQuote {
            quote_type: openhttpa_proto::QuoteType::Tdx,
            format: openhttpa_proto::QuoteFormat::default(),
            raw: bytes::Bytes::from_static(b"quote"),
            qudd: bytes::Bytes::new(),
            collateral_uris: vec![],
        };
        AtHsExecutor::with_config(vec![], vec![], false, true)
            .execute_server(
                &AtHsRequest {
                    client_suites: &[CipherSuite::X25519MlKem768Aes256GcmSha384],
                    client_versions: &[ProtocolVersion::V2],
                    client_offer: &[0; 48],
                    client_random: &client_random,
                    client_challenge: &client_challenge,
                    client_share: &client_share,
                    client_quotes: &[from_wire],
                    atb_ttl_secs: 3600,
                    provenance: None,
                },
                None,
                Some(&NeedsQudd),
                None,
            )
            .await
            .expect("wire quote must reach the verifier bound");
    }

    /// SA-03 regression: submitting a client TEE quote without providing a
    /// `QuoteVerifier` must be rejected, not silently accepted.
    ///
    /// Previously the inner `if let Some(v) = verifier` guard skipped all
    /// verification, meaning ANY client-supplied quote would pass when no
    /// verifier was configured — a silent mutual-attestation bypass.
    #[tokio::test]
    async fn client_quotes_without_verifier_rejected() {
        use openhttpa_tee::mock::MockTeeProvider;
        use openhttpa_tee::provider::{QuoteRequest, TeeProvider};

        let executor = AtHsExecutor::new(vec![], vec![]);
        let (client_share, client_random, client_challenge) = setup_client();

        // Build a realistic mock quote bound to this client's public material.
        let mut hasher = Sha384::new();
        hasher.update((client_random.len() as u64).to_be_bytes());
        hasher.update(client_random);
        hasher.update((client_challenge.len() as u64).to_be_bytes());
        hasher.update(client_challenge);
        hasher.update((client_share.ecdhe_public.len() as u64).to_be_bytes());
        hasher.update(&client_share.ecdhe_public);
        hasher.update((client_share.mlkem_public.len() as u64).to_be_bytes());
        hasher.update(&client_share.mlkem_public);
        let client_binding = hasher.finalize();
        let mut report_data = [0u8; 64];
        let prefix = b"openhttpa hs client";
        let mut hasher = sha2::Sha512::new();
        sha2::Digest::update(&mut hasher, prefix);
        sha2::Digest::update(&mut hasher, client_binding);
        report_data.copy_from_slice(&hasher.finalize());

        let tee = MockTeeProvider::default();
        let quote = tee.generate_quote(&QuoteRequest { report_data }).unwrap();

        // Execute with a non-empty quote slice but verifier = None.
        // Must return AttestationRequired, NOT Ok(…).
        let result = executor
            .execute_server(
                &AtHsRequest {
                    client_suites: &[CipherSuite::X25519MlKem768Aes256GcmSha384],
                    client_versions: &[ProtocolVersion::V2],
                    client_offer: &[0; 48],
                    client_random: &client_random,
                    client_challenge: &client_challenge,
                    client_share: &client_share,
                    client_quotes: &[quote],
                    atb_ttl_secs: 3600,
                    provenance: None,
                },
                None,
                None, // ← no verifier: must be rejected
                None,
            )
            .await;

        assert!(
            matches!(result, Err(HandshakeError::AttestationRequired)),
            "expected AttestationRequired when quotes submitted but no verifier provided"
        );
    }

    fn mock_quote(quote_type: openhttpa_proto::QuoteType) -> AttestQuote {
        AttestQuote {
            quote_type,
            format: openhttpa_proto::QuoteFormat::Raw,
            raw: bytes::Bytes::from_static(b"q"),
            qudd: bytes::Bytes::new(),
            collateral_uris: vec![],
        }
    }

    async fn run_with_quotes(
        executor: &AtHsExecutor,
        quotes: &[AttestQuote],
    ) -> Result<(), HandshakeError> {
        use openhttpa_attestation::MockVerifier;
        let (client_share, client_random, client_challenge) = setup_client();
        let verifier = MockVerifier::default();
        executor
            .execute_server(
                &AtHsRequest {
                    client_suites: &[CipherSuite::X25519MlKem768Aes256GcmSha384],
                    client_versions: &[ProtocolVersion::V2],
                    client_offer: &[0; 48],
                    client_random: &client_random,
                    client_challenge: &client_challenge,
                    client_share: &client_share,
                    client_quotes: quotes,
                    atb_ttl_secs: 3600,
                    provenance: None,
                },
                None,
                Some(&verifier),
                None,
            )
            .await
            .map(|_| ())
    }

    /// Mutual-attestation policy: omission, duplicates, wrong and missing
    /// types are all denied before any verifier runs.
    #[test]
    fn quote_set_must_match_and_never_be_gpu_only() {
        use openhttpa_proto::QuoteType;
        let q = |t: &QuoteType| AttestQuote {
            quote_type: t.clone(),
            format: openhttpa_proto::QuoteFormat::default(),
            raw: bytes::Bytes::new(),
            qudd: bytes::Bytes::new(),
            collateral_uris: vec![],
        };
        let (cpu, gpu) = (QuoteType::Tdx, QuoteType::NvidiaGpu);
        let both = [cpu.clone(), gpu.clone()];

        assert!(check_quote_types(&[q(&cpu)], &[]).is_ok());
        assert!(check_quote_types(&[q(&gpu), q(&cpu)], &both).is_ok());

        assert!(check_quote_types(&[q(&gpu)], &[]).is_err());
        assert!(check_quote_types(&[q(&gpu), q(&gpu)], &[]).is_err());
        assert!(check_quote_types(&[q(&gpu)], std::slice::from_ref(&gpu)).is_err());
        assert!(check_quote_types(&[q(&cpu)], &both).is_err());
        assert!(check_quote_types(&[], &both).is_err());
        assert!(check_quote_types(&[q(&cpu), q(&gpu), q(&gpu)], &both).is_err());
        assert!(check_quote_types(&[q(&cpu), q(&gpu)], &[cpu]).is_err());
    }

    #[tokio::test]
    async fn required_client_quote_types_fail_closed() {
        use openhttpa_proto::QuoteType;
        let executor = AtHsExecutor::new(vec![], vec![])
            .with_required_client_quote_types([QuoteType::SevSnp, QuoteType::NvidiaGpu]);
        assert_eq!(executor.required_client_quote_types().len(), 2);

        assert!(matches!(
            run_with_quotes(&executor, &[]).await,
            Err(HandshakeError::AttestationRequired)
        ));
        let missing = run_with_quotes(&executor, &[mock_quote(QuoteType::SevSnp)]).await;
        assert!(matches!(missing, Err(HandshakeError::Attestation(m)) if m.contains("missing")));
        let dup = run_with_quotes(
            &executor,
            &[mock_quote(QuoteType::SevSnp), mock_quote(QuoteType::SevSnp)],
        )
        .await;
        assert!(matches!(dup, Err(HandshakeError::Attestation(m)) if m.contains("duplicate")));
        let wrong = run_with_quotes(
            &executor,
            &[mock_quote(QuoteType::SevSnp), mock_quote(QuoteType::Tdx)],
        )
        .await;
        assert!(matches!(wrong, Err(HandshakeError::Attestation(m)) if m.contains("unexpected")));
    }

    #[tokio::test]
    async fn required_client_quote_types_unset_keeps_attestation_optional() {
        let executor = AtHsExecutor::new(vec![], vec![]);
        assert_eq!(executor.required_client_quote_types().len(), 0);
        run_with_quotes(&executor, &[]).await.unwrap();
    }

    #[tokio::test]
    async fn handshake_rejects_junk_fast_before_cpu_exhaustion() {
        let executor = AtHsExecutor::new(vec![], vec![]);
        let (mut client_share, client_random, client_challenge) = setup_client();

        // Feed an impossibly large key share to attempt memory exhaustion or force ring to crash
        client_share.ecdhe_public = vec![0x42; 10 * 1024 * 1024]; // 10MB
        client_share.mlkem_public = vec![0x42; 10 * 1024 * 1024]; // 10MB

        let result = executor
            .execute_server(
                &AtHsRequest {
                    client_suites: &[CipherSuite::X25519MlKem768Aes256GcmSha384],
                    client_versions: &[ProtocolVersion::V2],
                    client_offer: &[0; 48],
                    client_random: &client_random,
                    client_challenge: &client_challenge,
                    client_share: &client_share,
                    client_quotes: &[],
                    atb_ttl_secs: 3600,
                    provenance: None,
                },
                None,
                None,
                None,
            )
            .await;

        // The exact error depends on where the validation happens, but it MUST be an error.
        // It should be HandshakeError::Protocol("invalid X25519 public key length...").
        assert!(result.is_err(), "Junk/massive key shares must be rejected");
        let Err(err) = result else {
            panic!("Expected error, got Ok");
        };
        assert!(
            matches!(err, HandshakeError::KeyExchange(_)),
            "Should fail cleanly at protocol validation with KeyExchange error"
        );
    }

    // ─── INFO-01: SigAlg enum validation tests ─────────────────────────────

    /// INFO-01: Known algorithm "ml-dsa-65" deserialises successfully.
    #[test]
    fn sig_alg_known_value_deserialises() {
        let json = r#"{"ecdhe_public":[],"mlkem_public":[],"mlkem_ciphertext":[],"signature_alg":"ml-dsa-65"}"#;
        let share: ServerKeyShare = serde_json::from_str(json).unwrap();
        assert_eq!(share.signature_alg, Some(SigAlg::MlDsa65));
    }

    /// INFO-01: Unknown algorithm identifier is rejected at deserialisation time,
    /// preventing algorithm-downgrade attacks.
    #[test]
    fn sig_alg_unknown_value_rejected() {
        let json = r#"{"ecdhe_public":[],"mlkem_public":[],"mlkem_ciphertext":[],"signature_alg":"ecdsa-p256"}"#;
        let result: Result<ServerKeyShare, _> = serde_json::from_str(json);
        assert!(
            result.is_err(),
            "unknown algorithm identifier must be rejected at deserialisation"
        );
    }

    /// INFO-01: `SigAlg::as_str` returns the IANA wire-format string.
    #[test]
    fn sig_alg_as_str() {
        assert_eq!(SigAlg::MlDsa65.as_str(), "ml-dsa-65");
    }

    /// INFO-01: `SIG_ALG_ML_DSA_65` constant equals `SigAlg::MlDsa65`.
    #[test]
    fn sig_alg_constant_equals_variant() {
        assert_eq!(SIG_ALG_ML_DSA_65, SigAlg::MlDsa65);
    }

    /// INFO-01: Serialises back to the same wire-format string as the old `&str`.
    #[test]
    fn sig_alg_serialises_as_kebab_case_string() {
        let share = ClientKeyShare {
            ecdhe_public: vec![],
            mlkem_public: vec![],
            signature_alg: Some(SigAlg::MlDsa65),
        };
        let json = serde_json::to_value(&share).unwrap();
        assert_eq!(json["signature_alg"], "ml-dsa-65");
    }
}
