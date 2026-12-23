// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

//! Axum handlers for `OpenHTTPA` protocol phases.
//!
//! ## Exposed handlers
//!
//! | Function          | Phase | HTTP method | Notes                                          |
//! |-------------------|-------|-------------|------------------------------------------------|
//! | [`aths_handler`]  | `AtHS`  | `ATTEST`    | Performs attestation handshake + key exchange  |
//!
//! ## Wiring example
//!
//! ```rust,no_run
//! use std::{sync::Arc, time::Duration};
//! use axum::{Router, routing::any};
//! use openhttpa_server::handlers::{AtHsHandlerState, aths_handler};
//! use openhttpa_server::AtbRegistry;
//! use openhttpa_core::handshake::AtHsExecutor;
//! use openhttpa_tee::mock::MockTeeProvider;
//!
//! let state = Arc::new(AtHsHandlerState {
//!     executor:     Arc::new(AtHsExecutor::new(vec![], vec![])),
//!     registry:     AtbRegistry::new(),
//!     tee_provider: Arc::new(MockTeeProvider::default()),
//!     verifier:     None,
//!     # #[cfg(feature = "mesh")]
//!     # policy_engine: None,
//!     atb_ttl:      Duration::from_secs(3600),
//!     challenge_key: [0u8; 32].into(),
//!     identity_key: None,
//!     hpke_key: None,
//! });
//!
//! let app: Router = Router::new()
//!     .route("/attest", any(aths_handler))
//!     .with_state(state);
//! ```

use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::{
    body::Body,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use tracing::{debug, error, instrument};

use openhttpa_attestation::verifier::QuoteVerifier;
use openhttpa_core::handshake::{AtHsExecutor, ClientKeyShare};
use openhttpa_headers::attest_headers::{
    AtHsRequestHeaders, AtHsResponseHeaders, PreflightResponseHeaders,
};
use openhttpa_proto::{CipherSuite, ProtocolVersion};
use openhttpa_tee::provider::TeeProvider;

#[cfg(feature = "mesh")]
use openhttpa_mesh::policy::PolicyEngine;

use crate::atb_registry::AtbRegistry;

/// A runtime-rotatable HMAC key for freshness challenges.
///
/// Wraps a 32-byte key behind an `Arc<RwLock>` so the key can be swapped
/// atomically without restarting the server (ARCH-01).  `From<[u8; 32]>`
/// provides a zero-cost upgrade path for callers that supply a plain array.
///
/// ## Rotation
/// ```rust,no_run
/// use openhttpa_server::handlers::ChallengeKey;
/// let key = ChallengeKey::generate().expect("OS CSPRNG");
/// // … later, at operator command:
/// let mut new_key = [0u8; 32];
/// getrandom::fill(&mut new_key).unwrap();
/// key.rotate(new_key);
/// ```
#[derive(Clone, Debug)]
pub struct ChallengeKey(Arc<RwLock<[u8; 32]>>);

impl ChallengeKey {
    /// Generate a fresh 32-byte `ChallengeKey` from the OS CSPRNG.
    ///
    /// # Errors
    /// Returns [`Err`] if the OS RNG fails or produces an all-zero buffer.
    pub fn generate() -> Result<Self, &'static str> {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).map_err(|_| "OS CSPRNG failure generating ChallengeKey")?;
        Self::try_new(key)
    }

    /// Create a new `ChallengeKey`, rejecting an all-zero key in all builds.
    ///
    /// # Errors
    /// Returns [`Err`] if `key` is all zeros.
    pub fn try_new(key: [u8; 32]) -> Result<Self, &'static str> {
        if key == [0u8; 32] {
            return Err("DOC-01: all-zero ChallengeKey is forbidden");
        }
        Ok(Self(Arc::new(RwLock::new(key))))
    }

    /// Create a new `ChallengeKey` from a 32-byte secret.
    ///
    /// # Panics
    /// Panics in release builds if `key` is all zeros (DOC-01).
    #[must_use]
    pub fn new(key: [u8; 32]) -> Self {
        #[cfg(not(debug_assertions))]
        assert!(
            key != [0u8; 32],
            "DOC-01: all-zero ChallengeKey is forbidden in release builds; use ChallengeKey::generate()"
        );
        Self(Arc::new(RwLock::new(key)))
    }

    /// Atomically replace the current key, rejecting an all-zero key in all builds.
    ///
    /// # Errors
    /// Returns [`Err`] if `new_key` is all zeros.
    ///
    /// # Panics
    /// Panics if the internal `RwLock` has been poisoned by a previous panic.
    pub fn try_rotate(&self, new_key: [u8; 32]) -> Result<(), &'static str> {
        if new_key == [0u8; 32] {
            return Err("DOC-01: rotating to an all-zero ChallengeKey is forbidden");
        }
        *self.0.write().expect("challenge key RwLock poisoned") = new_key;
        Ok(())
    }

    /// Atomically replace the current key.  All subsequent challenge
    /// verifications will use the new key; in-flight challenges signed with
    /// the old key will be rejected after their 5-minute window expires.
    ///
    /// # Panics
    /// Panics in release builds if `new_key` is all zeros (DOC-01), or if the
    /// internal `RwLock` has been poisoned by a previous panic.
    pub fn rotate(&self, new_key: [u8; 32]) {
        #[cfg(not(debug_assertions))]
        assert!(
            new_key != [0u8; 32],
            "DOC-01: rotating to an all-zero ChallengeKey is forbidden in release builds"
        );
        *self.0.write().expect("challenge key RwLock poisoned") = new_key;
    }

    /// Read the current key value.
    ///
    /// # Panics
    /// Panics if the internal `RwLock` has been poisoned by a previous panic.
    #[must_use]
    pub fn read(&self) -> [u8; 32] {
        *self.0.read().expect("challenge key RwLock poisoned")
    }
}

impl From<[u8; 32]> for ChallengeKey {
    fn from(key: [u8; 32]) -> Self {
        Self::new(key)
    }
}

/// Server-side `AtHS` handler state.
pub struct AtHsHandlerState {
    pub executor: Arc<AtHsExecutor>,
    pub registry: AtbRegistry,
    pub tee_provider: Arc<dyn TeeProvider>,
    pub verifier: Option<Arc<dyn QuoteVerifier>>,
    #[cfg(feature = "mesh")]
    pub policy_engine: Option<Arc<dyn PolicyEngine>>,
    pub atb_ttl: Duration,
    /// HMAC key for signing and verifying freshness challenges.
    ///
    /// Use [`ChallengeKey::rotate`] to replace the key without restarting
    /// the server (ARCH-01).
    pub challenge_key: ChallengeKey,
    /// Optional ML-DSA identity key for PQC signatures.
    pub identity_key: Option<Arc<openhttpa_crypto::pqc::MlDsaKeyPair>>,
    /// Optional ML-KEM key pair for decapsulating Encrypted Client Hello.
    pub hpke_key: Option<Arc<openhttpa_crypto::pqc::MlKemPair>>,
}

impl AtHsHandlerState {
    fn verify_challenge(c: &[u8], key: &[u8; 32]) -> Result<[u8; 48], &'static str> {
        use hmac::{Hmac, KeyInit, Mac};
        use sha2::Sha256;
        type HmacSha256 = Hmac<Sha256>;

        // SEC-01: Require exactly 48 bytes before splitting so callers cannot
        // panic on short slices and the HMAC-covered input is identical to the
        // transcript-bound value.
        if c.len() != 48 {
            return Err("Attest-Challenge must be exactly 48 bytes");
        }

        // Challenge format: [timestamp: u64 (8)] [random: [u8; 8]] [hmac: [u8; 32]]
        let (ts_bytes, rest) = c.split_at(8);
        let (rand_bytes, sig) = rest.split_at(8);

        // 1. Verify HMAC
        let mut hmac = HmacSha256::new_from_slice(key).map_err(|_| "HMAC init failed")?;
        hmac.update(ts_bytes);
        hmac.update(rand_bytes);
        if hmac.verify_slice(sig).is_err() {
            return Err("Attest-Challenge signature invalid");
        }

        // 2. Verify timestamp freshness (max 5 minutes)
        let ts = u64::from_be_bytes(
            ts_bytes
                .try_into()
                .map_err(|_| "invalid timestamp length")?,
        );
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| "system time error")?
            .as_secs();

        if now < ts || now - ts > 300 {
            return Err("Attest-Challenge expired. Please refresh preflight.");
        }

        let mut arr = [0u8; 48];
        arr.copy_from_slice(c);
        Ok(arr)
    }
}

/// The `AtHS` Axum handler function.
///
/// Mount at `ATTEST /attest` (or any path) on the Axum router.
/// State parameter is not fully parsed by `FromRequest` to avoid unnecessary copies.
#[allow(clippy::too_many_lines)]
#[instrument(skip_all, name = "handler.aths")]
pub async fn aths_handler(
    State(state): State<Arc<AtHsHandlerState>>,
    req: axum::extract::Request,
) -> Response {
    // 1. Decode request headers.
    let req_headers = match AtHsRequestHeaders::decode(req.headers()) {
        Ok(h) => h,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, format!("bad AtHS headers: {e}")).into_response();
        }
    };

    // 1.5 Process Encrypted Client Hello if present
    let mut is_cover_traffic = false;
    if let Some(ref eh_payload) = req_headers.encrypted_hello {
        if let Some(hpke_key) = state.hpke_key.as_ref() {
            // ML-KEM-768 ciphertext is 1088 bytes. Tag is 16 bytes.
            if eh_payload.len() < 1088 + 16 {
                return (StatusCode::BAD_REQUEST, "Encrypted hello payload too short")
                    .into_response();
            }
            let (mlkem_ct, rest) = eh_payload.split_at(1088);
            let payload_ct = &rest[..rest.len() - 16];
            let tag = &rest[rest.len() - 16..];

            match openhttpa_crypto::hpke::HpkeServer::open(hpke_key, mlkem_ct, payload_ct, tag) {
                Ok(decrypted) => {
                    // Fail closed: continuing on the outer headers would
                    // silently discard what the client meant to protect.
                    match serde_json::from_slice::<openhttpa_proto::EncryptedHelloPayload>(
                        &decrypted,
                    ) {
                        Ok(payload) if payload.is_cover_traffic => is_cover_traffic = true,
                        Ok(_) => {
                            return (
                                StatusCode::BAD_REQUEST,
                                "Encrypted Hello inner headers are not supported by this server",
                            )
                                .into_response();
                        }
                        Err(_) => {
                            return (StatusCode::BAD_REQUEST, "Malformed Encrypted Hello payload")
                                .into_response();
                        }
                    }
                }
                Err(_) => {
                    return (StatusCode::BAD_REQUEST, "Failed to decrypt Encrypted Hello")
                        .into_response();
                }
            }
        } else {
            return (
                StatusCode::BAD_REQUEST,
                "Encrypted Hello not supported by this server",
            )
                .into_response();
        }
    }

    if is_cover_traffic {
        // Placeholder response; an observer can tell it from a real handshake.
        let dummy_resp = AtHsResponseHeaders {
            cipher_suite: CipherSuite::X25519MlKem768Aes256GcmSha384,
            random: vec![0u8; 32],
            key_share_json: vec![0u8; 256], // Dummy size
            base_id: openhttpa_proto::AtbId::new(),
            version: ProtocolVersion::V2,
            expires_secs: 0,
            quotes: vec![],
            secrets: vec![],
            cargo: None,
            ticket_resumption: None,
            server_signatures: vec![],
            #[cfg(feature = "zk")]
            zk_proof: None,
            #[cfg(not(feature = "zk"))]
            zk_proof: None,
        };
        let header_map = dummy_resp.encode();
        let mut response = (StatusCode::OK, Body::empty()).into_response();
        response.headers_mut().extend(header_map);
        return response;
    }

    // 2. Deserialise the client key share from JSON.
    let client_share: ClientKeyShare = match serde_json::from_slice(&req_headers.key_shares_json) {
        Ok(ks) => ks,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, format!("bad key-share JSON: {e}")).into_response();
        }
    };

    // 3. Validate client random and challenge length.
    let client_random: [u8; 32] = match req_headers.random.as_slice().try_into() {
        Ok(r) => r,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                "Attest-Random must be exactly 32 bytes",
            )
                .into_response();
        }
    };

    let client_challenge: [u8; 48] = match req_headers.challenge.as_ref() {
        Some(c) if c.len() >= 48 => {
            match AtHsHandlerState::verify_challenge(c, &state.challenge_key.read()) {
                Ok(arr) => arr,
                Err(e) => return (StatusCode::UNAUTHORIZED, e).into_response(),
            }
        }
        _ => {
            return (
                StatusCode::UNAUTHORIZED,
                "Attest-Challenge missing, too short, or invalid. Please perform preflight.",
            )
                .into_response();
        }
    };

    // 4. Execute the server-side AtHS.
    let ttl = state.atb_ttl.as_secs();
    let (suite, version, server_share, result) = match state
        .executor
        .execute_server(
            &openhttpa_core::handshake::AtHsRequest {
                client_suites: &req_headers.cipher_suites,
                client_versions: &req_headers.versions,
                client_random: &client_random,
                client_challenge: &client_challenge,
                client_share: &client_share,
                client_quotes: &req_headers.client_quotes,
                atb_ttl_secs: ttl,
                provenance: req_headers.provenance.as_ref(),
            },
            Some(state.tee_provider.as_ref()),
            state.verifier.as_ref().map(AsRef::as_ref),
            state.identity_key.as_deref(),
        )
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, format!("AtHS failed: {e}")).into_response();
        }
    };

    // 4.1 Evaluate Dynamic Policy (if configured)
    #[cfg(feature = "mesh")]
    if let Some(engine) = &state.policy_engine {
        // Construct the policy evaluation context
        let claims_json = result
            .client_attestation_result
            .as_ref()
            .and_then(|res| serde_json::to_value(&res.claims).ok())
            .unwrap_or_default();
        let prov_json = req_headers
            .provenance
            .as_ref()
            .and_then(|prov| serde_json::to_value(prov).ok())
            .unwrap_or_default();

        let tcb_status = result
            .client_attestation_result
            .as_ref()
            .map_or("Unknown", |r| r.tcb_status.as_str());
        let pqc_bound = suite.is_post_quantum();

        let input = serde_json::json!({
            "claims": claims_json,
            "provenance": prov_json,
            "tcb_status": tcb_status,
            "pqc_bound": pqc_bound,
            "cipher_suite": suite.to_string(),
        });

        match engine.evaluate("default", input).await {
            Ok(true) => {
                debug!("Dynamic policy evaluation passed");
            }
            Ok(false) => {
                return (StatusCode::FORBIDDEN, "Attestation Policy Denied").into_response();
            }
            Err(e) => {
                error!("Policy evaluation error: {e}");
                return (StatusCode::INTERNAL_SERVER_ERROR, "Policy Evaluation Error")
                    .into_response();
            }
        }
    }

    // 4.5 Create and register the session.
    let session = openhttpa_core::session::AttestSession::new(
        result.atb_id.clone(),
        suite,
        version,
        result.session_keys.clone(),
        result.expires_at,
        openhttpa_core::ReplayStrategy::StrictMonotonic,
        result.client_attestation_result.clone(),
    );
    if let Err(e) = state.registry.insert(session) {
        return (StatusCode::SERVICE_UNAVAILABLE, e).into_response();
    }

    // 5. Encode the response.
    let Ok(key_share_json) = serde_json::to_vec(&server_share) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "serialisation error").into_response();
    };

    let resp_hdrs = AtHsResponseHeaders {
        cipher_suite: suite,
        random: result.server_random.to_vec(),
        key_share_json,
        base_id: result.atb_id.clone(),
        version,
        expires_secs: ttl,
        quotes: result.server_quotes.clone(),
        secrets: vec![],
        cargo: None,
        ticket_resumption: None,
        server_signatures: result.server_signatures.clone(),
        #[cfg(feature = "zk")]
        zk_proof: result.server_zk_proof.clone(),
        #[cfg(not(feature = "zk"))]
        zk_proof: None,
    };

    let header_map = resp_hdrs.encode();
    let mut response = (StatusCode::OK, Body::empty()).into_response();
    response.headers_mut().extend(header_map);
    response
}

/// State for the `Preflight` handler.
pub struct PreflightHandlerState {
    pub cipher_suites: Vec<CipherSuite>,
    pub versions: Vec<ProtocolVersion>,
    /// HMAC key for signing freshness challenges.
    ///
    /// Use [`ChallengeKey::rotate`] to replace the key at runtime (ARCH-01).
    pub challenge_key: ChallengeKey,
    /// Whether this server supports Oblivious `OpenHTTPA`.
    pub oblivious_supported: bool,
}

/// The `Preflight` Axum handler function.
///
/// Handles `OPTIONS` requests by returning supported suites and a fresh challenge.
///
/// Returns `500 Internal Server Error` if the system clock is before the Unix
/// epoch or if the OS entropy source fails.
///
/// # Panics
/// Panics if the internal challenge-key `RwLock` has been poisoned by a previous
/// panic in another thread (same invariant as `ChallengeKey::read`).
#[instrument(skip_all, name = "handler.preflight")]
pub async fn preflight_handler(State(state): State<Arc<PreflightHandlerState>>) -> Response {
    // Format: [timestamp: u64 (8)] [random: [u8; 8]] [hmac: [u8; 32]]
    // LOW-02: return 500 rather than panic if the system clock is misconfigured.
    let now = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_secs(),
        Err(e) => {
            error!(%e, "system clock is before Unix epoch — cannot issue challenge");
            return (StatusCode::INTERNAL_SERVER_ERROR, "system clock error").into_response();
        }
    };
    let ts_bytes = now.to_be_bytes();

    let mut rand_bytes = [0u8; 8];
    // HIGH-02: treat RNG failure as fatal rather than silently using zeroed bytes,
    // which would collapse challenge entropy to the timestamp alone.
    if let Err(e) = getrandom::fill(&mut rand_bytes) {
        error!(%e, "entropy source unavailable — cannot issue challenge");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "entropy source unavailable",
        )
            .into_response();
    }

    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;

    let current_key = state.challenge_key.read();
    // HIGH-05: new_from_slice only fails on zero-length keys; [u8; 32] is always valid.
    let mut hmac = HmacSha256::new_from_slice(&current_key)
        .expect("HMAC-SHA256 key length invariant: [u8; 32] is always a valid HMAC key");
    hmac.update(&ts_bytes);
    hmac.update(&rand_bytes);
    let sig = hmac.finalize().into_bytes();

    let mut challenge = Vec::with_capacity(48);
    challenge.extend_from_slice(&ts_bytes);
    challenge.extend_from_slice(&rand_bytes);
    challenge.extend_from_slice(&sig);

    let resp_hdrs = PreflightResponseHeaders {
        cipher_suites: state.cipher_suites.clone(),
        versions: state.versions.clone(),
        challenge: challenge.clone(),
        oblivious_supported: state.oblivious_supported,
    };

    let encoded = resp_hdrs.encode();
    // HIGH-01: challenge bytes must not appear in info-level logs (log aggregators
    // outside the TEE boundary may capture them). Use debug for local development only.
    debug!("Preflight response headers encoded");

    let mut response = (StatusCode::OK, Body::empty()).into_response();
    response.headers_mut().extend(encoded);
    response
}

/// Public handler type alias so consumers can reference it.
pub type AtHsHandler = fn(
    State<Arc<AtHsHandlerState>>,
    axum::extract::Request,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Response> + Send>>;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;

    /// Build a well-formed 48-byte challenge: [ts:8][rand:8][hmac:32]
    fn make_challenge(key: &[u8; 32], ts: u64, rand: [u8; 8]) -> Vec<u8> {
        let ts_bytes = ts.to_be_bytes();
        let mut hmac = HmacSha256::new_from_slice(key).unwrap();
        hmac.update(&ts_bytes);
        hmac.update(&rand);
        let sig = hmac.finalize().into_bytes();
        let mut out = Vec::with_capacity(48);
        out.extend_from_slice(&ts_bytes);
        out.extend_from_slice(&rand);
        out.extend_from_slice(&sig);
        out
    }

    fn now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    // ── verify_challenge: happy path ──────────────────────────────────────

    #[test]
    fn valid_challenge_accepted() {
        let key = [0x42u8; 32];
        let challenge = make_challenge(&key, now_secs(), [1u8; 8]);
        let result = AtHsHandlerState::verify_challenge(&challenge, &key);
        assert!(result.is_ok(), "valid challenge rejected: {result:?}");
    }

    // ── verify_challenge: SEC-01 — exact 48-byte enforcement ─────────────

    #[test]
    fn challenge_too_short_rejected() {
        let key = [0x42u8; 32];
        let mut challenge = make_challenge(&key, now_secs(), [1u8; 8]);
        challenge.truncate(47);
        let result = AtHsHandlerState::verify_challenge(&challenge, &key);
        assert!(result.is_err(), "truncated challenge must be rejected");
    }

    #[test]
    fn challenge_too_long_rejected() {
        let key = [0x42u8; 32];
        let mut challenge = make_challenge(&key, now_secs(), [1u8; 8]);
        challenge.push(0xff); // 49 bytes
        let result = AtHsHandlerState::verify_challenge(&challenge, &key);
        assert!(result.is_err(), "over-length challenge must be rejected");
    }

    // ── verify_challenge: wrong HMAC ──────────────────────────────────────

    #[test]
    fn wrong_hmac_rejected() {
        let key = [0x42u8; 32];
        let wrong_key = [0x00u8; 32];
        // Build challenge with correct key, verify with wrong key.
        let challenge = make_challenge(&key, now_secs(), [1u8; 8]);
        let result = AtHsHandlerState::verify_challenge(&challenge, &wrong_key);
        assert!(result.is_err(), "wrong HMAC must be rejected");
    }

    #[test]
    fn tampered_hmac_rejected() {
        let key = [0x42u8; 32];
        let mut challenge = make_challenge(&key, now_secs(), [1u8; 8]);
        // Flip the last byte of the HMAC (bytes 16–47).
        let last = challenge.len() - 1;
        challenge[last] ^= 0xff;
        let result = AtHsHandlerState::verify_challenge(&challenge, &key);
        assert!(result.is_err(), "tampered HMAC must be rejected");
    }

    // ── verify_challenge: timestamp expiry ───────────────────────────────

    #[test]
    fn expired_timestamp_rejected() {
        let key = [0x42u8; 32];
        // Timestamp 10 minutes in the past (> 5-minute window).
        let old_ts = now_secs().saturating_sub(601);
        let challenge = make_challenge(&key, old_ts, [1u8; 8]);
        let result = AtHsHandlerState::verify_challenge(&challenge, &key);
        assert!(result.is_err(), "expired timestamp must be rejected");
    }

    #[test]
    fn future_timestamp_rejected() {
        let key = [0x42u8; 32];
        // Timestamp far in the future (clocks skew guard).
        let future_ts = now_secs() + 3600;
        let challenge = make_challenge(&key, future_ts, [1u8; 8]);
        let result = AtHsHandlerState::verify_challenge(&challenge, &key);
        assert!(result.is_err(), "future timestamp must be rejected");
    }

    #[test]
    fn just_within_freshness_window_accepted() {
        let key = [0x42u8; 32];
        // 4 minutes 59 seconds ago — within the 5-minute window.
        let ts = now_secs().saturating_sub(299);
        let challenge = make_challenge(&key, ts, [1u8; 8]);
        let result = AtHsHandlerState::verify_challenge(&challenge, &key);
        assert!(
            result.is_ok(),
            "challenge within window rejected: {result:?}"
        );
    }

    // ── Encrypted Hello handling ─────────────────────────────────────────

    /// Send one Encrypted Hello whose decrypted plaintext is `plaintext`.
    async fn send_encrypted_hello(plaintext: &[u8]) -> (axum::http::StatusCode, String) {
        use openhttpa_crypto::pqc::MlKemPair;

        let hpke_key = Arc::new(MlKemPair::generate().unwrap());
        let state = Arc::new(AtHsHandlerState {
            executor: Arc::new(openhttpa_core::handshake::AtHsExecutor::new(vec![], vec![])),
            registry: crate::atb_registry::AtbRegistry::new(),
            tee_provider: Arc::new(openhttpa_tee::mock::MockTeeProvider::default()),
            verifier: None,
            #[cfg(feature = "mesh")]
            policy_engine: None,
            atb_ttl: std::time::Duration::from_secs(3600),
            challenge_key: [0u8; 32].into(),
            identity_key: None,
            hpke_key: Some(hpke_key.clone()),
        });

        let hpke_ct =
            openhttpa_crypto::hpke::HpkeClient::seal(hpke_key.public_encap_key(), plaintext)
                .unwrap();
        let mut eh = hpke_ct.mlkem_ct;
        eh.extend_from_slice(&hpke_ct.payload_ct);
        eh.extend_from_slice(&hpke_ct.tag);

        let req_hdrs = openhttpa_headers::attest_headers::AtHsRequestHeaders {
            cipher_suites: vec![openhttpa_proto::CipherSuite::X25519MlKem768Aes256GcmSha384],
            random: vec![0u8; 32],
            versions: vec![openhttpa_proto::ProtocolVersion::V2],
            key_shares_json: b"{}".to_vec(),
            date: "2026-04-27T00:00:00Z".to_owned(),
            base_creation: openhttpa_proto::AtbCreation::New,
            direct_attestation: true,
            allow_untrusted_requests: true,
            client_quotes: vec![],
            challenge: None,
            signatures: vec![],
            ticket: None,
            provenance: None,
            encrypted_hello: Some(eh),
        };

        let mut req = axum::extract::Request::builder()
            .uri("/attest")
            .body(axum::body::Body::empty())
            .unwrap();
        *req.headers_mut() = req_hdrs.encode();

        let response = aths_handler(axum::extract::State(state), req).await;
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    fn hello_payload(inner_headers: Vec<u8>, is_cover_traffic: bool) -> Vec<u8> {
        serde_json::to_vec(&openhttpa_proto::EncryptedHelloPayload {
            inner_headers,
            is_cover_traffic,
        })
        .unwrap()
    }

    #[tokio::test]
    async fn test_encrypted_hello_cover_traffic() {
        let (status, _) = send_encrypted_hello(&hello_payload(vec![], true)).await;
        assert_eq!(status, axum::http::StatusCode::OK);
    }

    /// The server must refuse what it cannot honour rather than fall back to
    /// the plaintext outer headers. The bodies differ from the later
    /// "bad key-share JSON" rejection, so check them, not only the status.
    #[tokio::test]
    async fn test_encrypted_hello_fails_closed() {
        for plaintext in [
            hello_payload(b"inner".to_vec(), false),
            b"not json".to_vec(),
        ] {
            let (status, body) = send_encrypted_hello(&plaintext).await;
            assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
            assert!(body.contains("Encrypted Hello"), "{body}");
        }
    }

    /// Run a complete, valid `AtHS` request from a client that sends no quotes
    /// against a server gated by `engine`.
    #[cfg(feature = "mesh")]
    async fn handshake_under_policy(engine: Arc<dyn PolicyEngine>) -> axum::http::StatusCode {
        use hmac::{Hmac, KeyInit, Mac};

        let key = [7u8; 32];
        let state = Arc::new(AtHsHandlerState {
            executor: Arc::new(AtHsExecutor::new(vec![], vec![])),
            registry: AtbRegistry::new(),
            tee_provider: Arc::new(openhttpa_tee::mock::MockTeeProvider::default()),
            verifier: None,
            policy_engine: Some(engine),
            atb_ttl: Duration::from_secs(3600),
            challenge_key: key.into(),
            identity_key: None,
            hpke_key: None,
        });

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut challenge = now.to_be_bytes().to_vec();
        challenge.extend_from_slice(&[1u8; 8]);
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&key).unwrap();
        mac.update(&challenge);
        challenge.extend_from_slice(&mac.finalize().into_bytes());

        let share = openhttpa_core::handshake::HybridKemPair::generate()
            .unwrap()
            .public_key_share();
        let client_share = ClientKeyShare {
            ecdhe_public: share.ecdhe_public,
            mlkem_public: share.mlkem_public,
            signature_alg: Some(openhttpa_core::handshake::SIG_ALG_ML_DSA_65),
        };
        let headers = AtHsRequestHeaders {
            cipher_suites: CipherSuite::preferred_list().to_vec(),
            random: vec![2u8; 32],
            versions: vec![ProtocolVersion::V2],
            key_shares_json: serde_json::to_vec(&client_share).unwrap(),
            date: "2026-12-22T00:00:00Z".to_owned(),
            base_creation: openhttpa_proto::AtbCreation::New,
            direct_attestation: true,
            allow_untrusted_requests: false,
            client_quotes: vec![],
            challenge: Some(challenge),
            signatures: vec![],
            ticket: None,
            provenance: None,
            encrypted_hello: None,
        };

        let mut req = axum::extract::Request::builder()
            .uri("/attest")
            .body(Body::empty())
            .unwrap();
        *req.headers_mut() = headers.encode();
        aths_handler(State(state), req).await.status()
    }

    #[cfg(feature = "mesh")]
    #[tokio::test]
    async fn policy_engine_gates_the_handshake() {
        use openhttpa_mesh::policy::RegoPolicyEngine;

        assert_eq!(
            handshake_under_policy(Arc::new(RegoPolicyEngine::permissive())).await,
            StatusCode::OK
        );
        assert_eq!(
            handshake_under_policy(Arc::new(RegoPolicyEngine::default())).await,
            StatusCode::FORBIDDEN,
            "the strict default policy must refuse a client without evidence"
        );
    }
}
