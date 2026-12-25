// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

//! In-memory registry for live `OpenHTTPA` Attestation Bases (`AtBs`).
//!
//! An **Attestation Base** (`AtB`) is the session context established after a
//! successful `AtHS` handshake.  It carries the negotiated session keys,
//! expiry time, and the server's TEE attestation quote.
//!
//! The [`AtbRegistry`] is a cheap-to-clone (`Arc`-backed) hash map that maps
//! [`AtbId`] → [`AttestSession`].  Expired sessions are pruned lazily on
//! every [`get`](AtbRegistry::get) call and eagerly by the background
//! eviction task started with [`start_eviction_task`](AtbRegistry::start_eviction_task).
//!
//! ## Thread Safety
//!
//! [`AtbRegistry`] uses a [`DashMap`] internally and is safe to share across
//! async tasks without external locking.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use dashmap::DashMap;
// Use tracing via absolute paths or import correctly.

use openhttpa_core::session::AttestSession;
use openhttpa_proto::AtbId;

/// Thread-safe registry of live `AttestSession`s, keyed by `AtbId`.
///
/// Expired sessions are lazily evicted on lookup.
#[derive(Clone)]
pub struct AtbRegistry {
    sessions: Arc<DashMap<AtbId, AttestSession>>,
    max_sessions: usize,
    /// Monotonically-tracked live count used for the capacity check.
    ///
    /// SEC-10: `DashMap::len()` + a separate `insert` is not atomic. Using an
    /// `AtomicUsize` with a `fetch_update` CAS loop ensures we never exceed
    /// `max_sessions` even under heavy concurrent insert pressure.
    live_count: Arc<AtomicUsize>,
}

impl Default for AtbRegistry {
    fn default() -> Self {
        Self::with_capacity(10_000)
    }
}

impl AtbRegistry {
    /// Create an empty registry with a default capacity of 10,000 sessions.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Create an empty registry with the specified maximum capacity.
    #[must_use]
    pub fn with_capacity(max_sessions: usize) -> Self {
        Self {
            sessions: Arc::new(DashMap::new()),
            max_sessions,
            live_count: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Insert a newly established session.
    ///
    /// If the registry is at capacity, the session is rejected.
    ///
    /// SEC-10: The capacity check is performed via an atomic `fetch_update`
    /// CAS loop, so no two concurrent inserts can both pass the limit check.
    ///
    /// # Errors
    /// Returns `Err` if the registry is full.
    pub fn insert(&self, session: AttestSession) -> Result<(), &'static str> {
        let id = session.state().id;
        // Atomically claim a slot. If the CAS fails because we are already at
        // capacity, reject the session without inserting into the DashMap.
        let claimed = self
            .live_count
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |current| {
                if current < self.max_sessions {
                    Some(current + 1)
                } else {
                    None
                }
            });
        if claimed.is_err() {
            tracing::error!(%id, "AtB registry full — rejecting session establishment");
            return Err("AtB registry full");
        }
        tracing::info!(%id, "AtB registered in registry");
        if self.sessions.insert(id, session).is_some() {
            // VV-05: replacing an existing entry does not add a live session;
            // release the slot claimed above so `live_count` cannot drift up
            // (and eventually report "full") through repeated re-inserts.
            self.live_count.fetch_sub(1, Ordering::SeqCst);
        }
        Ok(())
    }

    /// Look up a session by ID.
    ///
    /// Returns `None` if the session is not found **or** has expired (the
    /// expired entry is evicted eagerly).
    pub fn get(&self, id: &AtbId) -> Option<AttestSession> {
        let session = self.sessions.get(id).map(|e| e.value().clone())?;
        if !session.is_alive() {
            tracing::warn!(%id, "AtB expired — evicting");
            // R-02: only decrement live_count if we actually removed the entry.
            // If evict_expired() raced us and already removed it, `remove`
            // returns None and we must NOT double-decrement the counter.
            if self.sessions.remove(id).is_some() {
                self.live_count.fetch_sub(1, Ordering::SeqCst);
            }
            return None;
        }
        tracing::debug!(%id, "AtB found in registry");
        Some(session)
    }

    /// Evict all expired sessions.  Call this from a background task.
    ///
    /// ## Race-safety (SEC-03)
    ///
    /// `DashMap::retain` + a single `fetch_sub` at the end would create a
    /// TOCTOU window: in the time between `retain` completing and the counter
    /// being decremented, new insert attempts see an inflated `live_count` and
    /// are falsely rejected.  Instead, we:
    ///
    /// 1. Collect expired IDs with a read-only pass (no long-held shard locks).
    /// 2. Remove each session individually with `DashMap::remove`, which
    ///    returns `Some` only if the entry was actually present.
    /// 3. Decrement the counter once *per successful removal* — exactly the
    ///    same pattern used by the lazy-eviction path in [`Self::get`].
    ///
    /// This ensures that a race between `get` and `evict_expired` on the same
    /// expired entry can only cause one decrement (the loser's `remove` returns
    /// `None` and no decrement is performed), keeping `live_count` accurate.
    pub fn evict_expired(&self) {
        // Read-only pass: collect expired IDs without holding shard write locks.
        let expired: Vec<AtbId> = self
            .sessions
            .iter()
            .filter(|e| !e.value().is_alive())
            .map(|e| e.key().clone())
            .collect();

        // Remove-and-decrement, one entry at a time.  Checking `remove`'s
        // return value ensures we don't double-decrement when `get`'s lazy
        // eviction races ahead of us on the same entry.
        for id in expired {
            if self.sessions.remove(&id).is_some() {
                self.live_count.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }

    /// Return the number of live sessions (includes sessions that may have
    /// expired but not yet been lazily evicted).
    #[must_use]
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// Returns `true` if there are no registered sessions.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    /// Spawn a background `tokio` task that calls [`Self::evict_expired`]
    /// at the given `interval`.
    ///
    /// The task stops automatically when the last strong reference to the
    /// underlying [`DashMap`] is dropped (i.e. when all registry clones are
    /// dropped).
    /// if all strong references are dropped.
    #[must_use]
    pub fn start_eviction_task(
        &self,
        interval: std::time::Duration,
    ) -> tokio::task::JoinHandle<()> {
        // DRIFT-01: clone the whole registry (not just the inner DashMap) so
        // that evict_expired() can correctly decrement live_count.  Using
        // inner.retain() directly would bypass the atomic counter and cause
        // live_count to drift permanently high, eventually blocking all new
        // session establishment.
        let registry = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                // Stop if no external owner holds a reference.
                if Arc::strong_count(&registry.sessions) <= 1 {
                    break;
                }
                registry.evict_expired();
            }
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use openhttpa_core::session::{AttestSession, ReplayStrategy};
    use openhttpa_crypto::hkdf::SessionKeys;
    use openhttpa_proto::{CipherSuite, ProtocolVersion};
    use std::time::{Duration, Instant};

    fn make_session(ttl: Duration) -> AttestSession {
        let keys = SessionKeys::derive(&[0u8; 64], &[0u8; 48]).unwrap();
        AttestSession::new(
            AtbId::new(),
            CipherSuite::X25519MlKem768Aes256GcmSha384,
            ProtocolVersion::V2,
            keys,
            Instant::now() + ttl,
            ReplayStrategy::default(),
            None,
        )
    }

    #[test]
    fn insert_and_get() {
        let reg = AtbRegistry::new();
        let sess = make_session(Duration::from_secs(3600));
        let id = sess.state().id;
        reg.insert(sess).unwrap();
        assert!(reg.get(&id).is_some());
    }

    /// VV-05 regression: re-inserting an id must not consume a slot.
    #[test]
    fn reinsert_same_id_does_not_leak_capacity() {
        let reg = AtbRegistry::with_capacity(2);
        let sess = make_session(Duration::from_secs(3600));
        for _ in 0..10 {
            reg.insert(sess.clone()).unwrap();
        }
        assert_eq!(reg.live_count.load(Ordering::SeqCst), 1);
        reg.insert(make_session(Duration::from_secs(3600))).unwrap();
        assert!(reg.insert(make_session(Duration::from_secs(3600))).is_err());
    }

    #[test]
    fn expired_session_not_returned() {
        let reg = AtbRegistry::new();
        let sess = make_session(Duration::from_nanos(1));
        let id = sess.state().id;
        reg.insert(sess).unwrap();
        std::thread::sleep(Duration::from_millis(5));
        assert!(reg.get(&id).is_none());
    }

    #[tokio::test]
    async fn background_eviction_task_runs() {
        let reg = AtbRegistry::new();
        let sess = make_session(Duration::from_nanos(1));
        let id = sess.state().id;
        reg.insert(sess).unwrap();
        let _handle = reg.start_eviction_task(Duration::from_millis(10));
        tokio::time::sleep(Duration::from_millis(50)).await;
        // After eviction the session should be gone from the map.
        assert!(reg.sessions.get(&id).is_none());
    }
}
