// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

use openhttpa_core::replay_guard::ReplayGuard;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write as _;
use std::path::PathBuf;

/// A file-backed wrapper around `ReplayGuard` for persistent anti-replay protection.
///
/// # Storage characteristics (REL-04)
///
/// The on-disk footprint is **fixed and bounded**: the JSON state file stores
/// exactly `W` `u64` words (a sliding bitmask) plus one `u64` for `highest`,
/// giving a maximum on-disk size of roughly `(W + 1) * 20` bytes for the JSON
/// representation.  The file is rewritten atomically on every [`check`] call.
///
/// The in-memory `ReplayGuard<W>` uses `O(W)` space regardless of the number of
/// nonces processed — it does **not** accumulate history.  Callers should choose
/// `W` so that `W * 64` covers the maximum expected nonce skew within the replay
/// window.
///
/// [`check`]: FileReplayGuard::check
pub struct FileReplayGuard<const W: usize = 64> {
    guard: ReplayGuard<W>,
    path: PathBuf,
}

#[derive(Serialize, Deserialize)]
struct ReplayState {
    highest: u64,
    window: Vec<u64>,
}

impl<const W: usize> FileReplayGuard<W> {
    /// Create a new file-backed replay guard. Loads state from `path` if it exists.
    ///
    /// # Errors
    /// If the file exists but can't be read, is damaged or was written with
    /// another `W`. Starting empty instead would accept every old nonce again.
    pub fn new(path: PathBuf) -> std::io::Result<Self> {
        let guard = ReplayGuard::new();
        match fs::read(&path) {
            Ok(data) => {
                let invalid = |m: String| std::io::Error::new(std::io::ErrorKind::InvalidData, m);
                let state: ReplayState =
                    serde_json::from_slice(&data).map_err(|e| invalid(e.to_string()))?;
                let window = <[u64; W]>::try_from(state.window)
                    .map_err(|w| invalid(format!("window of {} words, not {W}", w.len())))?;
                guard.import_state(state.highest, window);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        Ok(Self { guard, path })
    }

    /// Check if a nonce is valid.
    ///
    /// # Errors
    /// Returns `ReplayError::Replay` if the nonce has already been seen, or
    /// `ReplayError::TooOld` if it falls outside the window.
    pub fn check(&self, nonce: u64) -> Result<(), openhttpa_core::replay_guard::ReplayError> {
        self.guard.check(nonce)
    }

    /// Accept a nonce and persist the new state to disk.
    ///
    /// # Errors
    /// Returns an `io::Error` if the state could not be persisted to disk.
    #[must_use = "persisting replay state may fail; dropping this error leaves the guard out of sync with disk"]
    pub fn accept(&self, nonce: u64) -> std::io::Result<()> {
        self.guard.accept(nonce);
        self.persist()
    }

    fn persist(&self) -> std::io::Result<()> {
        let (highest, window) = self.guard.export_state();
        let state = ReplayState {
            highest,
            window: window.to_vec(),
        };
        let data = serde_json::to_vec(&state).map_err(std::io::Error::other)?;

        // [Expert Recommendation: Atomic Writes]
        // Write to a temporary file first, then rename to ensure atomicity.
        let mut tmp_path = self.path.clone();
        tmp_path.set_extension("tmp");

        // FS-PERM-01: use OpenOptions + mode(0o600) on Unix so the replay
        // state file is readable only by the owner — not world-readable.
        // Matches the pattern used by FileNonceStorage and FileTicketEngine.
        let tmp_file = {
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                fs::OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(&tmp_path)?
            }
            #[cfg(not(unix))]
            {
                fs::OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(&tmp_path)?
            }
        };
        {
            let mut f = tmp_file;
            f.write_all(&data)?;
            f.sync_all()?;
        }
        fs::rename(&tmp_path, &self.path)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_file_replay_guard_persistence() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("replay.json");

        {
            let guard = FileReplayGuard::<4>::new(path.clone()).unwrap();
            guard.accept(100).unwrap();
            guard.accept(101).unwrap();
        }

        // Re-load from same file
        let guard = FileReplayGuard::<4>::new(path.clone()).unwrap();
        assert!(guard.check(100).is_err()); // Replay
        assert!(guard.check(101).is_err()); // Replay
        assert!(guard.check(102).is_ok()); // Fresh

        // Damaged state must not pass for an empty one.
        assert!(FileReplayGuard::<8>::new(path.clone()).is_err());
        fs::write(&path, b"{").unwrap();
        assert!(FileReplayGuard::<4>::new(path).is_err());
    }

    #[test]
    fn test_file_replay_guard_window() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("replay_window.json");

        let guard = FileReplayGuard::<1>::new(path).unwrap(); // Window = 1*64 = 64
        guard.accept(1000).unwrap();

        // 1000 - 64 = 936. So 935 should be too old.
        assert!(guard.check(935).is_err());
        assert!(guard.check(950).is_ok());
    }
}
