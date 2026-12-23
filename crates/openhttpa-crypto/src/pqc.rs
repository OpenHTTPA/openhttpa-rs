// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

//! Post-quantum KEM and signature primitives via `oqs` (liboqs).
//!
//! # Security note
//! The `oqs` crate wraps liboqs, which the Open Quantum Safe project
//! documents as "intended for prototyping and evaluation" rather than
//! production deployment. Monitor upstream liboqs releases for hardened
//! versions. Hybrid classical + PQC use (the default `OpenHTTPA` cipher suites)
//! ensures that security degrades to classical levels if the PQC primitive is
//! ever broken rather than failing completely.
//!
//! # NIST-01: ML-DSA (`MlDsaKeyPair`) migration note
//! `MlDsaKeyPair` is currently backed by `oqs` (liboqs ML-DSA-65).
//! Once `aws-lc-rs` ships stable ML-DSA support (tracked at
//! <https://github.com/aws/aws-lc-rs/issues/532>), migrate to the
//! `aws-lc-rs` provider to benefit from FIPS boundary validation and the
//! same hardware-accelerated code path as the classical primitives.
//! Changing only this module (swapping the `oqs::sig` call for the
//! `aws_lc_rs::signature` equivalent) is sufficient; the rest of the
//! codebase is decoupled through `MlDsaKeyPair`.

use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Errors from PQC operations.
// MED-06: non_exhaustive prevents breaking changes when new variants are added.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum PqcError {
    /// KEM key generation failed.
    #[error("KEM key generation failed: {0}")]
    KemKeyGen(String),
    /// KEM encapsulation failed.
    #[error("KEM encapsulation failed: {0}")]
    KemEncap(String),
    /// KEM decapsulation failed.
    #[error("KEM decapsulation failed: {0}")]
    KemDecap(String),
    /// Signature key generation failed.
    #[error("signature key generation failed: {0}")]
    SigKeyGen(String),
    /// Signature generation failed.
    #[error("signature operation failed: {0}")]
    Sign(String),
    /// Signature verification failed.
    #[error("signature verification failed")]
    Verify,
}

// ─── ML-KEM (CRYSTALS-Kyber) ─────────────────────────────────────────────────

/// An ML-KEM key pair for key encapsulation: ML-KEM-768 unless generated with
/// [`MlKemPair::generate_1024`].
///
/// The encapsulation key is the "public key" sent to the peer. The
/// decapsulation key is secret and zeroized on drop.
///
/// RUST-03: `oqs::kem::SecretKey` does not implement `ZeroizeOnDrop`.
/// The `Drop` impl below explicitly overwrites the key bytes via
/// `oqs::kem::SecretKey::into_vec()` and then zeroizes the resulting
/// `Vec<u8>` so the secret is cleared from memory when this struct is
/// dropped, providing defense-in-depth beyond what `oqs` guarantees.
pub struct MlKemPair {
    kem: oqs::kem::Kem,
    decap_key: Option<oqs::kem::SecretKey>,
    encap_key: oqs::kem::PublicKey,
}

impl Drop for MlKemPair {
    // `raw` is intentionally written-to (zeroized) but never read back.
    // clippy::collection_is_never_read does not understand security-motivated writes.
    #[allow(clippy::collection_is_never_read)]
    fn drop(&mut self) {
        if let Some(key) = self.decap_key.take() {
            // Consume the SecretKey and zeroize the underlying bytes so the
            // secret material does not linger in memory after this value is
            // dropped (RUST-03 defense-in-depth; oqs does not guarantee this).
            let mut raw = key.into_vec();
            Zeroize::zeroize(&mut raw);
        }
    }
}

impl MlKemPair {
    /// Generate a new ML-KEM-768 ephemeral key pair.
    ///
    /// # Errors
    /// Returns [`Err`] if the KEM algorithm is unavailable or key generation fails.
    pub fn generate() -> Result<Self, PqcError> {
        Self::generate_with(oqs::kem::Algorithm::MlKem768)
    }

    /// Generate a new ML-KEM-1024 ephemeral key pair.
    ///
    /// # Errors
    /// Returns [`Err`] if the KEM algorithm is unavailable or key generation fails.
    pub fn generate_1024() -> Result<Self, PqcError> {
        Self::generate_with(oqs::kem::Algorithm::MlKem1024)
    }

    fn generate_with(algorithm: oqs::kem::Algorithm) -> Result<Self, PqcError> {
        let kem = oqs::kem::Kem::new(algorithm).map_err(|e| PqcError::KemKeyGen(e.to_string()))?;
        let (encap_key, decap_key) = kem
            .keypair()
            .map_err(|e| PqcError::KemKeyGen(e.to_string()))?;
        Ok(Self {
            kem,
            decap_key: Some(decap_key),
            encap_key,
        })
    }

    /// Return the encapsulation (public) key bytes.
    #[must_use]
    pub fn public_encap_key(&self) -> &[u8] {
        self.encap_key.as_ref()
    }

    /// Encapsulate against a peer's encapsulation key.
    ///
    /// Returns `(shared_secret_bytes, ciphertext_bytes)`.
    ///
    /// # Errors
    /// Returns [`Err`] if the peer key is malformed or encapsulation fails.
    pub fn encapsulate(&self, peer_encap_key: &[u8]) -> Result<(Vec<u8>, Vec<u8>), PqcError> {
        let peer_key = self
            .kem
            .public_key_from_bytes(peer_encap_key)
            .ok_or_else(|| PqcError::KemEncap("invalid peer encap key".to_owned()))?;
        let (ciphertext, shared_secret) = self
            .kem
            .encapsulate(peer_key)
            .map_err(|e| PqcError::KemEncap(e.to_string()))?;
        Ok((shared_secret.into_vec(), ciphertext.into_vec()))
    }

    /// Decapsulate a ciphertext using this pair's decapsulation key.
    ///
    /// Returns the shared secret bytes.
    ///
    /// # Errors
    /// Returns [`Err`] if the ciphertext is malformed or decapsulation fails.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<Vec<u8>, PqcError> {
        let ct = self
            .kem
            .ciphertext_from_bytes(ciphertext)
            .ok_or_else(|| PqcError::KemDecap("invalid ciphertext".to_owned()))?;
        let decap_key = self
            .decap_key
            .as_ref()
            .ok_or_else(|| PqcError::KemDecap("decap key already dropped".to_owned()))?;
        let ss = self
            .kem
            .decapsulate(decap_key, ct)
            .map_err(|e| PqcError::KemDecap(e.to_string()))?;
        Ok(ss.into_vec())
    }
}

// ─── ML-DSA (CRYSTALS-Dilithium) ─────────────────────────────────────────────

/// An ML-DSA-65 key pair for post-quantum digital signatures.
///
/// SEC-DSA-01: `oqs::sig::SecretKey` does not implement `ZeroizeOnDrop`.
/// The `Drop` impl below explicitly overwrites the key bytes via
/// `oqs::sig::SecretKey::into_vec()` and then zeroizes the resulting
/// `Vec<u8>` so the secret is cleared from memory when this struct is
/// dropped, mirroring the defense-in-depth pattern of `MlKemPair`.
pub struct MlDsaKeyPair {
    sig: oqs::sig::Sig,
    secret_key: Option<oqs::sig::SecretKey>,
    /// Serialised public key bytes.
    pub public_key: Vec<u8>,
}

impl Drop for MlDsaKeyPair {
    // `raw` is intentionally written-to (zeroized) but never read back.
    // clippy::collection_is_never_read does not understand security-motivated writes.
    #[allow(clippy::collection_is_never_read)]
    fn drop(&mut self) {
        if let Some(key) = self.secret_key.take() {
            // Consume the SecretKey and zeroize the underlying bytes so the
            // secret material does not linger in memory after this value is
            // dropped (SEC-DSA-01 defense-in-depth; oqs does not guarantee this).
            let mut raw = key.into_vec();
            Zeroize::zeroize(&mut raw);
        }
    }
}

impl MlDsaKeyPair {
    /// Generate a new ML-DSA-65 key pair.
    ///
    /// # Errors
    /// Returns [`Err`] if the signature algorithm is unavailable or key generation fails.
    pub fn generate() -> Result<Self, PqcError> {
        let sig = oqs::sig::Sig::new(oqs::sig::Algorithm::MlDsa65)
            .map_err(|e| PqcError::SigKeyGen(e.to_string()))?;
        let (public_key, secret_key) = sig
            .keypair()
            .map_err(|e| PqcError::SigKeyGen(e.to_string()))?;
        Ok(Self {
            sig,
            secret_key: Some(secret_key),
            public_key: public_key.into_vec(),
        })
    }

    /// Rebuild a key pair from previously exported key bytes.
    ///
    /// # Errors
    /// Returns [`Err`] if either key is malformed for ML-DSA-65.
    pub fn from_bytes(public_key: &[u8], secret_key: &[u8]) -> Result<Self, PqcError> {
        let sig = oqs::sig::Sig::new(oqs::sig::Algorithm::MlDsa65)
            .map_err(|e| PqcError::SigKeyGen(e.to_string()))?;
        sig.public_key_from_bytes(public_key)
            .ok_or_else(|| PqcError::SigKeyGen("malformed ML-DSA public key".to_owned()))?;
        let secret = sig
            .secret_key_from_bytes(secret_key)
            .ok_or_else(|| PqcError::SigKeyGen("malformed ML-DSA secret key".to_owned()))?
            .to_owned();
        Ok(Self {
            sig,
            secret_key: Some(secret),
            public_key: public_key.to_vec(),
        })
    }

    /// Export the secret key bytes; the returned buffer is zeroized on drop.
    ///
    /// # Errors
    /// Returns [`Err`] if the secret key was already dropped.
    pub fn secret_key_bytes(&self) -> Result<zeroize::Zeroizing<Vec<u8>>, PqcError> {
        let secret_key = self
            .secret_key
            .as_ref()
            .ok_or_else(|| PqcError::Sign("secret key already dropped".to_owned()))?;
        Ok(zeroize::Zeroizing::new(secret_key.as_ref().to_vec()))
    }

    /// Sign `message` and return the signature bytes.
    ///
    /// # Errors
    /// Returns [`Err`] if the signing operation fails.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, PqcError> {
        let secret_key = self
            .secret_key
            .as_ref()
            .ok_or_else(|| PqcError::Sign("secret key already dropped".to_owned()))?;
        let sig = self
            .sig
            .sign(message, secret_key)
            .map_err(|e| PqcError::Sign(e.to_string()))?;
        Ok(sig.into_vec())
    }

    /// Verify a signature against `public_key_bytes`.
    ///
    /// # Errors
    /// Returns [`Err`] if the signature is invalid or key bytes are malformed.
    pub fn verify(
        public_key_bytes: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), PqcError> {
        let algorithm = oqs::sig::Algorithm::MlDsa65;
        let sig = oqs::sig::Sig::new(algorithm).map_err(|e| PqcError::SigKeyGen(e.to_string()))?;
        let pk = sig
            .public_key_from_bytes(public_key_bytes)
            .ok_or(PqcError::Verify)?;
        let s = sig
            .signature_from_bytes(signature)
            .ok_or(PqcError::Verify)?;
        sig.verify(message, s, pk).map_err(|_| PqcError::Verify)
    }

    /// Sign `message` under the FIPS 204 context string `context` (pure ML-DSA,
    /// `M' = 0x00 || len(ctx) || ctx || M`, FIPS 204 Algorithm 2).
    ///
    /// A non-empty context separates signatures made by one key for different
    /// purposes: a signature never verifies under another context, nor under
    /// the empty context that [`Self::sign`] uses.
    ///
    /// # Errors
    /// Returns [`Err`] if `context` is empty or longer than 255 bytes, or if signing fails.
    pub fn sign_with_context(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>, PqcError> {
        check_context(context).map_err(PqcError::Sign)?;
        let secret_key = self
            .secret_key
            .as_ref()
            .ok_or_else(|| PqcError::Sign("secret key already dropped".to_owned()))?;
        if !self.sig.has_ctx_str_support() {
            return Err(PqcError::Sign(
                "ML-DSA context strings unsupported".to_owned(),
            ));
        }
        let sig = self
            .sig
            .sign_with_ctx_str(message, context, secret_key)
            .map_err(|e| PqcError::Sign(e.to_string()))?;
        Ok(sig.into_vec())
    }

    /// Verify a signature made by [`Self::sign_with_context`] under `context`.
    ///
    /// # Errors
    /// Returns [`Err`] if `context` is empty or longer than 255 bytes, the key or
    /// signature is malformed, or the signature does not verify under `context`.
    pub fn verify_with_context(
        public_key_bytes: &[u8],
        message: &[u8],
        signature: &[u8],
        context: &[u8],
    ) -> Result<(), PqcError> {
        check_context(context).map_err(|_| PqcError::Verify)?;
        let sig = oqs::sig::Sig::new(oqs::sig::Algorithm::MlDsa65)
            .map_err(|e| PqcError::SigKeyGen(e.to_string()))?;
        if !sig.has_ctx_str_support() {
            return Err(PqcError::Verify);
        }
        let pk = sig
            .public_key_from_bytes(public_key_bytes)
            .ok_or(PqcError::Verify)?;
        let s = sig
            .signature_from_bytes(signature)
            .ok_or(PqcError::Verify)?;
        sig.verify_with_ctx_str(message, s, context, pk)
            .map_err(|_| PqcError::Verify)
    }
}

/// FIPS 204 allows a context of 0..=255 bytes; a domain-separating context must be non-empty.
fn check_context(context: &[u8]) -> Result<(), String> {
    if context.is_empty() || context.len() > 255 {
        return Err(format!(
            "ML-DSA context must be 1..=255 bytes, got {}",
            context.len()
        ));
    }
    Ok(())
}

// ─── Wrapped shared-secret from PQC KEM ──────────────────────────────────────

/// A raw ML-KEM shared secret. Zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlKemSharedSecret(Vec<u8>);

impl MlKemSharedSecret {
    /// Return the underlying raw bytes of the ML-KEM shared secret.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mlkem_round_trip() {
        let alice = MlKemPair::generate().unwrap();
        let bob = MlKemPair::generate().unwrap();

        let (ss_alice, ct) = bob.encapsulate(alice.public_encap_key()).unwrap();
        let ss_bob = alice.decapsulate(&ct).unwrap();

        assert_eq!(ss_alice, ss_bob);
    }

    #[test]
    fn mlkem_invalid_peer_key() {
        let alice = MlKemPair::generate().unwrap();
        // Provide truncated/invalid key
        let result = alice.encapsulate(b"invalid_short_key");
        assert!(matches!(result, Err(PqcError::KemEncap(_))));
    }

    #[test]
    fn mlkem_invalid_ciphertext() {
        let alice = MlKemPair::generate().unwrap();
        // Attempt to decapsulate random junk
        let result = alice.decapsulate(b"random_junk_ciphertext");
        assert!(matches!(result, Err(PqcError::KemDecap(_))));
    }

    #[test]
    fn mldsa_sign_verify() {
        let kp = MlDsaKeyPair::generate().unwrap();
        let msg = b"`OpenHTTPA` handshake transcript";
        let sig = kp.sign(msg).unwrap();
        MlDsaKeyPair::verify(&kp.public_key, msg, &sig).unwrap();
    }

    #[test]
    fn mldsa_context_separates_signatures() {
        let kp = MlDsaKeyPair::generate().unwrap();
        let m = b"transcript";
        let with_ctx = kp.sign_with_context(m, b"openhttpa/test/a").unwrap();
        MlDsaKeyPair::verify_with_context(&kp.public_key, m, &with_ctx, b"openhttpa/test/a")
            .unwrap();
        // Neither another context nor the empty context (plain `verify`) accepts it, and a
        // plain signature does not verify under a context.
        assert!(
            MlDsaKeyPair::verify_with_context(&kp.public_key, m, &with_ctx, b"openhttpa/test/b")
                .is_err()
        );
        assert!(MlDsaKeyPair::verify(&kp.public_key, m, &with_ctx).is_err());
        let plain = kp.sign(m).unwrap();
        assert!(
            MlDsaKeyPair::verify_with_context(&kp.public_key, m, &plain, b"openhttpa/test/a")
                .is_err()
        );
        // Empty and over-long contexts are refused.
        assert!(kp.sign_with_context(m, b"").is_err());
        assert!(kp.sign_with_context(m, &[0u8; 256]).is_err());
        assert!(MlDsaKeyPair::verify_with_context(&kp.public_key, m, &with_ctx, b"").is_err());
        assert!(kp.sign_with_context(m, &[7u8; 255]).is_ok());
    }

    #[test]
    fn mldsa_export_import_round_trip() {
        let kp = MlDsaKeyPair::generate().unwrap();
        let sk = kp.secret_key_bytes().unwrap();
        let restored = MlDsaKeyPair::from_bytes(&kp.public_key, &sk).unwrap();
        let sig = restored.sign(b"m").unwrap();
        MlDsaKeyPair::verify(&kp.public_key, b"m", &sig).unwrap();
        assert!(MlDsaKeyPair::from_bytes(&kp.public_key, b"short").is_err());
    }

    #[test]
    fn mldsa_wrong_message_fails() {
        let kp = MlDsaKeyPair::generate().unwrap();
        let msg = b"original";
        let sig = kp.sign(msg).unwrap();
        let result = MlDsaKeyPair::verify(&kp.public_key, b"tampered", &sig);
        assert!(result.is_err());
    }

    #[test]
    fn mldsa_invalid_public_key() {
        let kp = MlDsaKeyPair::generate().unwrap();
        let msg = b"test message";
        let sig = kp.sign(msg).unwrap();
        // Provide invalid public key (truncated)
        let mut bad_pk = kp.public_key.clone();
        bad_pk.truncate(32);
        let result = MlDsaKeyPair::verify(&bad_pk, msg, &sig);
        assert!(matches!(
            result,
            Err(PqcError::Verify | PqcError::SigKeyGen(_))
        ));
    }

    #[test]
    fn mldsa_invalid_signature_format() {
        let kp = MlDsaKeyPair::generate().unwrap();
        let msg = b"test message";
        // Provide invalid signature format (too short)
        let bad_sig = b"short_sig";
        let result = MlDsaKeyPair::verify(&kp.public_key, msg, bad_sig);
        assert!(matches!(result, Err(PqcError::Verify)));
    }
}

/// TEST-02: Property-based tests for ML-KEM and ML-DSA.
///
/// These tests verify the PQC primitives across randomized inputs,
/// complementing the deterministic unit tests above.
#[cfg(test)]
mod proptest_pqc {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// ML-KEM round-trip: encapsulate(pk_alice) → decapsulate(sk_alice)
        /// must always recover the same shared secret.
        #[test]
        fn mlkem_round_trip_random(
            _seed in any::<u64>(),
        ) {
            let alice = MlKemPair::generate().unwrap();
            let bob = MlKemPair::generate().unwrap();

            let (ss_enc, ct) = bob.encapsulate(alice.public_encap_key()).unwrap();
            let ss_dec = alice.decapsulate(&ct).unwrap();

            // Shared secret must have non-trivial length
            prop_assert!(ss_enc.len() >= 32, "ML-KEM shared secret must be >= 32 bytes");

            prop_assert_eq!(ss_enc, ss_dec);
        }

        /// ML-DSA sign/verify round-trip must succeed for any message.
        #[test]
        fn mldsa_sign_verify_random(
            message in proptest::collection::vec(any::<u8>(), 0..=2048),
        ) {
            let kp = MlDsaKeyPair::generate().unwrap();
            let sig = kp.sign(&message).unwrap();
            MlDsaKeyPair::verify(&kp.public_key, &message, &sig).unwrap();
        }

        /// ML-DSA: modifying any single byte of the message must cause
        /// verification failure.
        #[test]
        fn mldsa_tampered_message_fails(
            message in proptest::collection::vec(any::<u8>(), 1..=512),
            flip_idx in any::<proptest::sample::Index>(),
        ) {
            let kp = MlDsaKeyPair::generate().unwrap();
            let sig = kp.sign(&message).unwrap();

            let mut tampered = message;
            let idx = flip_idx.index(tampered.len());
            tampered[idx] ^= 0xFF;

            let result = MlDsaKeyPair::verify(&kp.public_key, &tampered, &sig);
            prop_assert!(result.is_err(), "tampered message must fail verification");
        }
    }
}
