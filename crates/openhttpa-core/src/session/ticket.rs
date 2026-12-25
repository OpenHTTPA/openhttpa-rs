// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

//! `OpenHTTPA` Session Ticket (`AtST`) implementation.
//!
//! Provides high-assurance sealing and unsealing of session state for
//! `Attest-Ticket-Resumption`.

use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, SystemTime};

use crate::session::DurableSessionState;
use openhttpa_crypto::aead::{AeadAlgorithm, AeadError, AeadKey, AeadNonce, NONCE_LEN};
use openhttpa_crypto::hkdf::HkdfExpander;
use openhttpa_proto::types::SessionTicket;
use tracing::{info, instrument, warn};

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const SALT_LEN: usize = 32;
const TICKET_LABEL: &[u8] = b"openhttpa session ticket v2";

/// The server-side key that seals resumption tickets.
///
/// Every ticket is encrypted under a key of its own, derived from this one and
/// a random salt. There is no nonce counter to keep, so restarting from an
/// older key file, or sharing the key between servers, can't repeat a nonce.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct TicketKey {
    pub key: [u8; 32],
}

impl TicketKey {
    /// Generate a random key.
    ///
    /// # Panics
    /// Panics if the system entropy source fails.
    #[must_use]
    pub fn generate() -> Self {
        Self { key: random() }
    }

    fn ticket_key(&self, salt: &[u8]) -> Result<AeadKey, AeadError> {
        let key = HkdfExpander::extract_sha384(salt, &self.key)
            .and_then(|hkdf| hkdf.expand(TICKET_LABEL, 32))
            .map_err(|_| AeadError::KeyConstruction)?;
        AeadKey::new(AeadAlgorithm::Aes256Gcm, key.as_bytes())
    }

    fn open(&self, ticket: &[u8]) -> Result<DurableSessionState, AeadError> {
        let (salt, ciphertext) = ticket
            .split_at_checked(SALT_LEN)
            .ok_or(AeadError::OpenFailed)?;
        let mut data = Zeroizing::new(ciphertext.to_vec());
        let plaintext =
            self.ticket_key(salt)?
                .open_in_place(&TICKET_NONCE, TICKET_LABEL, &mut data)?;
        postcard::from_bytes(plaintext)
            .map_err(|e| AeadError::IoError(format!("ticket deserialisation failed: {e}")))
    }
}

/// Fixed: the key is used for one ticket only.
const TICKET_NONCE: AeadNonce = AeadNonce([0; NONCE_LEN]);

fn random() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    let rng = openhttpa_crypto::rand::SystemRandom::new();
    openhttpa_crypto::rand::SecureRandom::fill(&rng, &mut bytes).expect("entropy failure");
    bytes
}

/// Orchestrates the lifecycle of resumption tickets with rotation support.
///
/// Addresses SEC-03 (Ticket Key Rotation).
#[derive(Clone, Serialize, Deserialize)]
pub struct TicketEngine {
    #[serde(alias = "current")]
    current_key: TicketKey,
    #[serde(alias = "previous")]
    previous_key: Option<TicketKey>,
}

impl TicketEngine {
    /// Create a new engine with the provided key.
    #[must_use]
    pub const fn new(key: TicketKey) -> Self {
        Self {
            current_key: key,
            previous_key: None,
        }
    }

    /// Save the engine state to a file atomically with strict permissions.
    ///
    /// # Errors
    /// Returns an IO error if saving fails.
    ///
    /// # Panics
    /// Panics if serialization fails.
    pub fn save_to_file<P: AsRef<Path>>(&self, path: P) -> std::io::Result<()> {
        let path = path.as_ref();
        let tmp_path = path.with_extension("tmp");

        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);

        #[cfg(unix)]
        options.mode(0o600);

        let mut file = options.open(&tmp_path)?;
        let json = Zeroizing::new(
            serde_json::to_vec(self)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?,
        );
        file.write_all(&json)?;
        file.sync_all()?;
        drop(file);

        std::fs::rename(tmp_path, path)?;
        info!(path = ?path, "TicketEngine state saved atomically");
        Ok(())
    }

    /// Load the engine state from a file.
    ///
    /// # Errors
    /// Returns an IO error if loading or deserialization fails.
    pub fn load_from_file<P: AsRef<Path>>(path: P) -> std::io::Result<Self> {
        let mut file = OpenOptions::new().read(true).open(path)?;
        let mut json = Zeroizing::new(Vec::new());
        file.read_to_end(&mut json)?;
        let engine: Self = serde_json::from_slice(&json)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        Ok(engine)
    }

    /// Rotate the current key to previous and install a new key.
    pub fn rotate(&mut self) {
        self.previous_key = Some(self.current_key.clone());
        self.current_key = TicketKey::generate();
        info!("TicketKey rotated");
    }

    /// Seal a session into an opaque `SessionTicket`.
    ///
    /// # Errors
    /// Returns [`AeadError`] if encryption fails.
    #[instrument(skip_all)]
    pub fn seal_session(
        &self,
        state: &DurableSessionState,
        lifetime: Duration,
    ) -> Result<SessionTicket, AeadError> {
        let mut data = Zeroizing::new(
            postcard::to_allocvec(state)
                .map_err(|e| AeadError::IoError(format!("ticket serialisation failed: {e}")))?,
        );

        let salt = random();
        self.current_key.ticket_key(&salt)?.seal_in_place(
            &TICKET_NONCE,
            TICKET_LABEL,
            &mut data,
        )?;
        let ticket_blob = [&salt[..], &data].concat();

        Ok(SessionTicket {
            ticket: ticket_blob,
            lifetime: u32::try_from(lifetime.as_secs()).unwrap_or(u32::MAX),
            cipher_suite: state.cipher_suite,
            rtt0_eligible: true, // Tickets are eligible for 0-RTT by default in this implementation
        })
    }

    /// Unseal an opaque ticket blob into a `DurableSessionState`.
    ///
    /// # Errors
    /// Returns [`AeadError`] if decryption or deserialisation fails.
    #[instrument(skip_all)]
    pub fn unseal_session(&self, ticket: &[u8]) -> Result<DurableSessionState, AeadError> {
        let state = match (self.current_key.open(ticket), &self.previous_key) {
            (Err(_), Some(previous)) => previous.open(ticket)?,
            (state, _) => state?,
        };

        // Verify expiry
        if SystemTime::now() > state.expires_at {
            warn!("Unsealed session ticket has expired");
            return Err(AeadError::IoError("ticket expired".to_owned()));
        }

        Ok(state)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::session::sealed::SealedSessionKeys;
    use openhttpa_crypto::hkdf::SessionKeys;
    use openhttpa_proto::types::{AtbId, CipherSuite, ProtocolVersion};

    fn mock_state() -> DurableSessionState {
        DurableSessionState {
            id: AtbId::new(),
            cipher_suite: CipherSuite::X25519MlKem768Aes256GcmSha384,
            version: ProtocolVersion::V2,
            phase: crate::state::ProtocolPhase::Attested,
            keys: SealedSessionKeys::new(SessionKeys::derive(&[0u8; 64], &[0u8; 48]).unwrap()),
            resumption_secret: vec![0u8; 48],
            expires_at: SystemTime::now() + Duration::from_secs(3600),
            client_counter: 1,
            server_counter: 1,
            replay_highest: 0,
            replay_window: vec![0u64; 64],
            attestation_result: None,
        }
    }

    #[test]
    fn ticket_rotation_works() {
        let key = TicketKey::generate();
        let mut engine = TicketEngine::new(key);
        let state = mock_state();

        let ticket1 = engine
            .seal_session(&state, Duration::from_secs(3600))
            .unwrap();

        // Rotate key
        engine.rotate();

        // Should still be able to unseal with old ticket (using previous_key)
        let unsealed = engine.unseal_session(&ticket1.ticket).unwrap();
        assert_eq!(unsealed.id, state.id);

        // New tickets use new key
        let ticket2 = engine
            .seal_session(&state, Duration::from_secs(3600))
            .unwrap();
        assert_ne!(ticket1.ticket, ticket2.ticket);

        let unsealed2 = engine.unseal_session(&ticket2.ticket).unwrap();
        assert_eq!(unsealed2.id, state.id);
    }

    #[test]
    fn expired_ticket_rejected() {
        let key = TicketKey::generate();
        let engine = TicketEngine::new(key);
        let mut state = mock_state();
        state.expires_at = SystemTime::now() - Duration::from_secs(1);

        let ticket = engine
            .seal_session(&state, Duration::from_secs(3600))
            .unwrap();
        let res = engine.unseal_session(&ticket.ticket);
        assert!(res.is_err());
    }

    #[test]
    fn ticket_persistence_works() {
        let key = TicketKey::generate();
        let engine = TicketEngine::new(key);
        let path = std::env::temp_dir().join(format!("ticket_test_{}.json", uuid::Uuid::new_v4()));

        // Save
        engine.save_to_file(&path).unwrap();

        // Verify permissions on Unix
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = std::fs::metadata(&path).unwrap();
            let mode = metadata.mode() & 0o777;
            assert_eq!(mode, 0o600, "Ticket file must have 0600 permissions");
        }

        // Load
        let loaded = TicketEngine::load_from_file(&path).unwrap();
        assert_eq!(loaded.current_key.key, engine.current_key.key);

        // Restarting from a saved key must not repeat a key and nonce, which
        // would show in equal ciphertexts of equal sessions.
        let state = mock_state();
        let seal = |e: &TicketEngine| {
            let t = e.seal_session(&state, Duration::from_secs(60)).unwrap();
            t.ticket
        };
        let (a, b) = (seal(&engine), seal(&loaded));
        assert_ne!(a[SALT_LEN..], b[SALT_LEN..]);
        assert_eq!(engine.unseal_session(&b).unwrap().id, state.id);

        std::fs::remove_file(path).ok();
    }
}
