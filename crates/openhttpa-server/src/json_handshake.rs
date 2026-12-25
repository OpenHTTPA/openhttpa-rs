// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

//! The `AtHS` handshake with JSON bodies instead of `Attest-*` headers.
//!
//! Browsers can't read all response headers across origins, so the wasm client
//! posts its key share as JSON. The Caddy and Nginx modules and the C library
//! answer in the same format.

use std::time::Duration;

use base64ct::{Base64, Encoding as _};
use openhttpa_attestation::QuoteVerifier;
use openhttpa_core::handshake::{
    AtHsExecutor, AtHsRequest, ClientKeyShare, HandshakeError, SIG_ALG_ML_DSA_65,
};
use openhttpa_core::session::{AttestSession, ReplayStrategy};
use openhttpa_crypto::pqc::MlDsaKeyPair;
use openhttpa_headers::transcript::offer_hash;
use openhttpa_proto::{CipherSuite, ProtocolVersion};
use openhttpa_tee::TeeProvider;
use serde::{Deserialize, Serialize};

use crate::AtbRegistry;

/// This form has nothing to negotiate: every client offers exactly this.
const SUITES: [CipherSuite; 1] = [CipherSuite::X25519MlKem768Aes256GcmSha384];
const VERSIONS: [ProtocolVersion; 1] = [ProtocolVersion::V2];

/// The client's half. Binary fields are hex.
#[derive(Debug, Deserialize)]
pub struct JsonHandshakeRequest {
    pub client_random: String,
    pub client_challenge: String,
    pub ecdhe_public: String,
    pub mlkem_public: String,
}

/// The server's half. Binary fields are hex, quotes are base64.
#[derive(Debug, Serialize)]
pub struct JsonHandshakeResponse {
    pub base_id: String,
    pub server_ecdhe_public: String,
    pub mlkem_ciphertext: String,
    pub server_mlkem_ek: String,
    pub server_random: String,
    pub transcript_hash: String,
    /// Evidence for `transcript_hash`. The client has to verify it: until then
    /// the session could be with anyone.
    pub quotes: Vec<String>,
    /// TEE type of the first quote, or empty.
    pub quote_type: String,
    pub expires_in: u64,
    pub cipher_suite: String,
    pub version: String,
}

/// Why a JSON handshake failed.
#[derive(Debug, thiserror::Error)]
pub enum JsonHandshakeError {
    /// A field of the request is not valid.
    #[error("invalid {0}")]
    Invalid(&'static str),
    #[error(transparent)]
    Handshake(#[from] HandshakeError),
    /// The session registry is full.
    #[error("too many sessions")]
    Busy,
}

/// What the server brings to a handshake.
pub struct JsonHandshake<'a> {
    pub executor: &'a AtHsExecutor,
    pub registry: &'a AtbRegistry,
    pub tee: &'a dyn TeeProvider,
    pub verifier: Option<&'a dyn QuoteVerifier>,
    pub identity_key: Option<&'a MlDsaKeyPair>,
    pub ttl: Duration,
}

fn bytes(s: &str, name: &'static str) -> Result<Vec<u8>, JsonHandshakeError> {
    hex::decode(s).map_err(|_| JsonHandshakeError::Invalid(name))
}

fn array<const N: usize>(s: &str, name: &'static str) -> Result<[u8; N], JsonHandshakeError> {
    bytes(s, name)?
        .try_into()
        .map_err(|_| JsonHandshakeError::Invalid(name))
}

impl JsonHandshake<'_> {
    /// Answer `request` and register the new session.
    ///
    /// # Errors
    /// See [`JsonHandshakeError`].
    pub async fn answer(
        &self,
        request: &JsonHandshakeRequest,
    ) -> Result<JsonHandshakeResponse, JsonHandshakeError> {
        let client_random = array(&request.client_random, "client_random")?;
        let client_challenge = array(&request.client_challenge, "client_challenge")?;
        let share = ClientKeyShare {
            ecdhe_public: array::<32>(&request.ecdhe_public, "ecdhe_public")?.to_vec(),
            mlkem_public: array::<1184>(&request.mlkem_public, "mlkem_public")?.to_vec(),
            signature_alg: Some(SIG_ALG_ML_DSA_65),
        };
        let (suite, version, server_share, result) = self
            .executor
            .execute_server(
                &AtHsRequest {
                    client_suites: &SUITES,
                    client_versions: &VERSIONS,
                    client_offer: &offer_hash(&SUITES, &VERSIONS),
                    client_random: &client_random,
                    client_challenge: &client_challenge,
                    client_share: &share,
                    client_quotes: &[],
                    atb_ttl_secs: self.ttl.as_secs(),
                    provenance: None,
                },
                Some(self.tee),
                self.verifier,
                self.identity_key,
            )
            .await?;
        let quotes = result.server_quotes.iter();
        let first = result.server_quotes.first();
        let response = JsonHandshakeResponse {
            base_id: result.atb_id.to_string(),
            server_ecdhe_public: hex::encode(server_share.ecdhe_public),
            mlkem_ciphertext: hex::encode(server_share.mlkem_ciphertext),
            server_mlkem_ek: hex::encode(server_share.mlkem_public),
            server_random: hex::encode(result.server_random),
            transcript_hash: hex::encode(result.transcript_hash),
            quotes: quotes.map(|q| Base64::encode_string(&q.raw)).collect(),
            quote_type: first.map_or_else(String::new, |q| q.quote_type.to_string()),
            expires_in: self.ttl.as_secs(),
            cipher_suite: suite.to_string(),
            version: version.to_string(),
        };
        self.registry
            .insert(AttestSession::new(
                result.atb_id.clone(),
                suite,
                version,
                result.session_keys.clone(),
                result.expires_at,
                ReplayStrategy::default(),
                result.client_attestation_result.clone(),
            ))
            .map_err(|_| JsonHandshakeError::Busy)?;
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openhttpa_tee::mock::MockTeeProvider;

    fn request() -> JsonHandshakeRequest {
        let pair = openhttpa_crypto::key_exchange::HybridKemPair::generate().unwrap();
        let share = pair.public_key_share();
        JsonHandshakeRequest {
            client_random: hex::encode([1; 32]),
            client_challenge: hex::encode([2; 48]),
            ecdhe_public: hex::encode(share.ecdhe_public),
            mlkem_public: hex::encode(share.mlkem_public),
        }
    }

    type Change = fn(&mut JsonHandshakeRequest);

    #[tokio::test]
    async fn answers_with_evidence_and_registers_the_session() {
        let executor = AtHsExecutor::with_config(vec![], vec![], false, true);
        let registry = AtbRegistry::new();
        let tee = MockTeeProvider::default();
        let server = JsonHandshake {
            executor: &executor,
            registry: &registry,
            tee: &tee,
            verifier: None,
            identity_key: None,
            ttl: Duration::from_secs(60),
        };
        let r = server.answer(&request()).await.unwrap();
        assert_eq!(r.quotes.len(), 1);
        assert!(registry.get(&r.base_id.parse().unwrap()).is_some());

        let damage: [(&str, Change); 4] = [
            ("client_random", |r| r.client_random.truncate(62)),
            ("client_challenge", |r| r.client_challenge.clear()),
            ("ecdhe_public", |r| r.ecdhe_public.push('x')),
            ("mlkem_public", |r| r.mlkem_public.truncate(8)),
        ];
        for (name, change) in damage {
            let mut bad = request();
            change(&mut bad);
            let e = server.answer(&bad).await.unwrap_err();
            assert_eq!(e.to_string(), format!("invalid {name}"));
        }
    }
}
