// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

//! The `AtHS` transcript hash (ADR-009).
//!
//! The server, the client and the Wasm binding all compute it here, so the two
//! ends cannot drift apart.

use std::fmt::Display;

use http::HeaderMap;
use openhttpa_proto::{CipherSuite, ProtocolVersion};
use sha2::{Digest as _, Sha384};

use crate::{HDR_ATTEST_CIPHER_SUITES, HDR_ATTEST_VERSIONS, HeaderError};

/// Everything both ends have to agree on before they derive keys.
#[derive(Debug, Clone, Copy)]
pub struct Transcript<'a> {
    pub client_random: &'a [u8; 32],
    /// The server's preflight challenge, zeros if there was none.
    pub challenge: &'a [u8; 48],
    pub client_ecdhe: &'a [u8],
    pub client_mlkem: &'a [u8],
    pub server_random: &'a [u8; 32],
    pub server_ecdhe: &'a [u8],
    pub mlkem_ciphertext: &'a [u8],
    pub server_mlkem: &'a [u8],
    pub suite: CipherSuite,
    pub version: ProtocolVersion,
    /// [`offer_hash`] of what the client offered.
    pub offer: &'a [u8; 48],
}

impl Transcript<'_> {
    #[must_use]
    pub fn hash(&self) -> [u8; 48] {
        let mut hasher = Sha384::new();
        for field in [
            self.client_random.as_slice(),
            self.challenge,
            self.client_ecdhe,
            self.client_mlkem,
            self.server_random,
            self.server_ecdhe,
            self.mlkem_ciphertext,
            self.server_mlkem,
        ] {
            update_prefixed(&mut hasher, field);
        }
        hasher.update(self.suite.numeric_id().to_be_bytes());
        hasher.update([self.version.numeric_id()]);
        hasher.update(self.offer);
        hasher.finalize().into()
    }
}

/// Hash of the cipher suites and versions a client offers, in its order.
///
/// It covers the tokens as sent, including those the server does not know.
/// Without it, someone on the path could remove the strong suites from an offer
/// and both ends would agree on a weak one.
#[must_use]
pub fn offer_hash<S: Display, V: Display>(suites: &[S], versions: &[V]) -> [u8; 48] {
    fn list<T: Display>(tokens: &[T]) -> String {
        let tokens: Vec<String> = tokens.iter().map(ToString::to_string).collect();
        tokens.join(",")
    }
    let mut hasher = Sha384::new();
    update_prefixed(&mut hasher, list(suites).as_bytes());
    update_prefixed(&mut hasher, list(versions).as_bytes());
    hasher.finalize().into()
}

/// [`offer_hash`] of a received `AtHS` request.
///
/// # Errors
/// [`HeaderError`] if either list is missing or malformed.
pub fn offer_hash_of_request(headers: &HeaderMap) -> Result<[u8; 48], HeaderError> {
    let tokens = |name| crate::attest_headers::decode_token_list_strings(headers, name);
    Ok(offer_hash(
        &tokens(&HDR_ATTEST_CIPHER_SUITES)?,
        &tokens(&HDR_ATTEST_VERSIONS)?,
    ))
}

fn update_prefixed(hasher: &mut Sha384, field: &[u8]) {
    hasher.update((field.len() as u64).to_be_bytes());
    hasher.update(field);
}

#[cfg(test)]
mod tests {
    use super::*;

    const HYBRID: CipherSuite = CipherSuite::X25519MlKem768Aes256GcmSha384;
    const CLASSICAL: CipherSuite = CipherSuite::X25519Aes256GcmSha384;

    fn transcript(offer: &[u8; 48]) -> Transcript<'_> {
        Transcript {
            client_random: &[1; 32],
            challenge: &[2; 48],
            client_ecdhe: &[3; 32],
            client_mlkem: &[4; 1184],
            server_random: &[5; 32],
            server_ecdhe: &[6; 32],
            mlkem_ciphertext: &[7; 1088],
            server_mlkem: &[8; 1184],
            suite: CLASSICAL,
            version: ProtocolVersion::V2,
            offer,
        }
    }

    /// The transcript before ADR-009, which stopped at the version.
    fn old_hash(t: &Transcript<'_>) -> [u8; 48] {
        let mut hasher = Sha384::new();
        for field in [
            t.client_random.as_slice(),
            t.challenge,
            t.client_ecdhe,
            t.client_mlkem,
            t.server_random,
            t.server_ecdhe,
            t.mlkem_ciphertext,
            t.server_mlkem,
        ] {
            update_prefixed(&mut hasher, field);
        }
        hasher.update(t.suite.numeric_id().to_be_bytes());
        hasher.update([t.version.numeric_id()]);
        hasher.finalize().into()
    }

    #[test]
    fn removing_a_suite_from_the_offer_changes_the_transcript() {
        let sent = offer_hash(&[HYBRID, CLASSICAL], &[ProtocolVersion::V2]);
        let stripped = offer_hash(&[CLASSICAL], &[ProtocolVersion::V2]);
        // Both ends used to agree here, on the classical suite.
        assert_eq!(
            old_hash(&transcript(&sent)),
            old_hash(&transcript(&stripped))
        );
        assert_ne!(transcript(&sent).hash(), transcript(&stripped).hash());
        assert_ne!(transcript(&sent).hash(), old_hash(&transcript(&sent)));
    }

    #[test]
    fn offer_hash_depends_on_order_and_on_which_list_a_token_is_in() {
        let base = offer_hash(&["a", "b"], &["c"]);
        assert_ne!(base, offer_hash(&["b", "a"], &["c"]));
        assert_ne!(base, offer_hash(&["a"], &["b", "c"]));
    }

    #[test]
    fn received_offers_keep_tokens_this_version_does_not_know() {
        let mut headers = HeaderMap::new();
        let suites = format!("FUTURE_SUITE, {HYBRID}");
        headers.insert(&*HDR_ATTEST_CIPHER_SUITES, suites.parse().unwrap());
        headers.insert(&*HDR_ATTEST_VERSIONS, "openhttpa".parse().unwrap());
        assert_eq!(
            offer_hash_of_request(&headers).unwrap(),
            offer_hash(
                &["FUTURE_SUITE".to_owned(), HYBRID.to_string()],
                &["openhttpa"]
            ),
        );
    }
}
