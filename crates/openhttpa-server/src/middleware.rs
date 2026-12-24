// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

//! Tower middleware for trusted requests.
//!
//! [`TrRequestLayer`] validates the `Attest-Base-ID` header, checks the
//! session is alive and attested, and passes the request through.
//! Actual payload decryption is left to the inner handler which has access
//! to the session keys via [`crate::atb_registry::AtbRegistry`].

use std::task::{Context, Poll};

use axum::body::Body;
use http::{Request, Response};
use std::sync::Arc;
use tower::{Layer, Service};

use crate::atb_registry::AtbRegistry;
use bloomfilter::Bloom;
use openhttpa_core::replay_guard::{DistributedReplayGuard, ReplayError};
use std::sync::Mutex;

/// Trait for evaluating per-request authorization policies based on session state.
pub trait RequestPolicy: Send + Sync {
    /// Evaluate whether the given request should be allowed under the authenticated session.
    fn evaluate(
        &self,
        req: &Request<Body>,
        session: &openhttpa_core::session::AttestSession,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + '_>>;
}

/// Tower [`Layer`] that injects `AtB` session validation before the inner service.
#[derive(Clone)]
pub struct TrRequestLayer {
    registry: AtbRegistry,
    policy: Option<Arc<dyn RequestPolicy>>,
}

impl TrRequestLayer {
    #[must_use]
    pub const fn new(registry: AtbRegistry) -> Self {
        Self {
            registry,
            policy: None,
        }
    }

    #[must_use]
    pub fn with_policy(mut self, policy: Arc<dyn RequestPolicy>) -> Self {
        self.policy = Some(policy);
        self
    }
}

impl<S> Layer<S> for TrRequestLayer {
    type Service = TrRequestMiddleware<S>;

    fn layer(&self, inner: S) -> Self::Service {
        TrRequestMiddleware {
            inner,
            registry: self.registry.clone(),
            policy: self.policy.clone(),
        }
    }
}

/// The concrete middleware service produced by [`TrRequestLayer`].
#[derive(Clone)]
pub struct TrRequestMiddleware<S> {
    inner: S,
    registry: AtbRegistry,
    policy: Option<Arc<dyn RequestPolicy>>,
}

impl<S> Service<Request<Body>> for TrRequestMiddleware<S>
where
    S: Service<Request<Body>, Response = Response<Body>> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        use http::StatusCode;
        use openhttpa_headers::HDR_ATTEST_BASE_ID;
        use openhttpa_proto::AtbId;

        let registry = self.registry.clone();
        let policy = self.policy.clone();
        let mut inner = self.inner.clone();

        Box::pin(async move {
            let base_id_hdr = req.headers().get(&*HDR_ATTEST_BASE_ID);
            let session = base_id_hdr
                .and_then(|val| val.to_str().ok())
                .and_then(|s| s.parse::<AtbId>().ok())
                .and_then(|id| registry.get(&id));

            if let Some(sess) = session {
                // M3: Per-request policy enforcement.
                if let Some(ref p) = policy
                    && !p.evaluate(&req, &sess).await
                {
                    tracing::warn!(base_id = %sess.state().id, "Middleware: Request rejected by policy");
                    let resp = Response::builder()
                        .status(StatusCode::FORBIDDEN)
                        .body(Body::empty())
                        .expect("valid response builder");
                    return Ok(resp);
                }

                let mut req = req;
                req.extensions_mut().insert(sess.state().id);
                req.extensions_mut().insert(sess);
                inner.call(req).await
            } else {
                let id_raw = base_id_hdr.and_then(|v| v.to_str().ok()).unwrap_or("none");
                tracing::error!(base_id = %id_raw, "Middleware: Session not found or invalid");
                let resp = Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .body(Body::empty())
                    .expect("valid response builder");
                Ok(resp)
            }
        })
    }
}

/// A local in-memory Bloom Filter replay guard.
///
/// ## Capacity Warning (SEC-07)
///
/// A Bloom filter has a fixed capacity. Once the number of accepted nonces
/// approaches `items`, the false-positive rate climbs, causing legitimate
/// nonces to be rejected as replays. This is a `DoS` vector: an adversary can
/// exhaust the filter by submitting `items` unique nonces.
///
/// ## Rotation and the retention guarantee (MED-01, VV-02)
///
/// [`LocalReplayGuard::rotate`] swaps in a fresh filter while retaining the
/// previous one as a read-only overlap filter; a nonce seen in *either* filter
/// is rejected. A nonce accepted at time `t` is therefore remembered until the
/// **second** rotation after `t`, i.e. for at least one full rotation interval.
///
/// The rotation interval must consequently be **at least** the longest period
/// for which a replayed message could otherwise be accepted (for 0-RTT, the
/// session-ticket lifetime). A shorter interval — e.g. `ttl / 2` — lets a
/// nonce accepted just before a rotation be forgotten while its ticket is still
/// valid, re-opening the replay window.
///
/// **Mitigations required in production:**
/// - Set `items` to at least `2 × peak_requests_per_interval`.
/// - Rotate with an interval `≥ ticket lifetime` (see above).
/// - For multi-node deployments, use `RedisReplayGuard` instead.
///
/// ## Rotation example
///
/// ```rust,no_run
/// use std::sync::Arc;
/// use openhttpa_server::middleware::LocalReplayGuard;
///
/// let guard = Arc::new(LocalReplayGuard::new(100_000, 0.001));
/// // … wire into Rtt0ResumptionLayer …
///
/// // In a background task, rotate once per ticket lifetime (never faster):
/// // guard.rotate();
/// ```
pub struct LocalReplayGuard {
    /// Active and overlap filters behind **one** lock (VV-01), so that a
    /// lookup in both filters and the insert form a single atomic step with
    /// respect to [`Self::rotate`].
    filters: Mutex<BloomPair>,
    /// Number of items the filter was sized for. Used to detect exhaustion.
    capacity: usize,
    /// Configured false-positive rate preserved across [`Self::rotate`] calls.
    fp_rate: f64,
}

/// The double-buffered filter state of a [`LocalReplayGuard`].
struct BloomPair {
    /// The current (active) Bloom filter — all new nonces are written here.
    active: Bloom<Vec<u8>>,
    /// MED-01: the previous filter retained after a rotation (read-only).
    prev: Option<Bloom<Vec<u8>>>,
    /// Number of items inserted into `active`.
    count: usize,
}

impl BloomPair {
    fn contains(&self, item: &Vec<u8>) -> bool {
        self.active.check(item) || self.prev.as_ref().is_some_and(|p| p.check(item))
    }

    fn insert(&mut self, item: &Vec<u8>) {
        self.active.set(item);
        self.count = self.count.saturating_add(1);
    }
}

/// Canonical filter item for `(key, nonce)`: `key ‖ 0x00 ‖ nonce_be`.
///
/// Every guard operation must use this encoding (VV-01: `accept` previously
/// inserted the bare nonce, so `check` never saw nonces committed by `accept`).
fn replay_item(key: &str, nonce: u64) -> Vec<u8> {
    let mut item = Vec::with_capacity(key.len() + 1 + 8);
    item.extend_from_slice(key.as_bytes());
    item.push(0u8);
    item.extend_from_slice(&nonce.to_be_bytes());
    item
}

impl LocalReplayGuard {
    /// Create a new `LocalReplayGuard`.
    ///
    /// * `items` — expected number of unique nonces per rotation period.
    ///   Size to at least `2 × peak_requests_per_interval`.
    /// * `fp_rate` — desired false-positive rate at `items` capacity (e.g. `0.001`).
    ///
    /// # Panics
    /// Panics if `items == 0` or if `fp_rate` is not strictly between `0.0` and `1.0`.
    #[must_use]
    pub fn new(items: usize, fp_rate: f64) -> Self {
        Self {
            filters: Mutex::new(BloomPair {
                active: Self::fresh_filter(items, fp_rate),
                prev: None,
                count: 0,
            }),
            capacity: items,
            fp_rate,
        }
    }

    fn fresh_filter(items: usize, fp_rate: f64) -> Bloom<Vec<u8>> {
        Bloom::new_for_fp_rate(items, fp_rate).expect("Bloom filter params valid")
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BloomPair> {
        // The critical sections never panic mid-update, so a poisoned lock
        // still guards consistent state; fail-open on poison is not possible
        // because the data itself is intact.
        self.filters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Create a new `LocalReplayGuard` that automatically rotates its internal
    /// Bloom filter on the given `interval`.
    ///
    /// A background `tokio` task is spawned that calls [`Self::rotate`] every
    /// `interval`.  The task stops automatically when the last `Arc` clone of
    /// the returned guard is dropped.
    ///
    /// * `items`   — expected unique nonces per rotation period (size to at
    ///   least `2 × peak_requests_per_interval`).
    /// * `fp_rate`  — desired false-positive rate at `items` capacity.
    /// * `interval` — how often to rotate the filter. Must be **at least** the
    ///   ticket lifetime; see the type-level docs (VV-02).
    ///
    /// # Panics
    /// Panics if called outside a Tokio runtime.
    #[must_use]
    pub fn with_auto_rotate(
        items: usize,
        fp_rate: f64,
        interval: std::time::Duration,
    ) -> Arc<Self> {
        let guard = Arc::new(Self::new(items, fp_rate));
        let weak = Arc::downgrade(&guard);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // The first tick completes immediately; skip it so the initial
            // filter is retained for a full interval like every later one.
            ticker.tick().await;
            loop {
                ticker.tick().await;
                match weak.upgrade() {
                    Some(g) => g.rotate(),
                    // All strong references have been dropped — stop the task.
                    None => break,
                }
            }
        });
        guard
    }

    /// Whether the active filter has reached 80 % of its sized capacity.
    #[must_use]
    pub fn is_near_capacity(&self) -> bool {
        self.lock().count >= (self.capacity * 4 / 5)
    }

    /// Replace the active filter with a fresh empty filter (MED-01 double-buffer).
    ///
    /// The previous filter is retained as an *overlap buffer*; nonces in
    /// **either** filter are rejected. See the type-level docs for the
    /// required rotation interval.
    pub fn rotate(&self) {
        let fresh = Self::fresh_filter(self.capacity, self.fp_rate);
        {
            let mut f = self.lock();
            let old = std::mem::replace(&mut f.active, fresh);
            f.prev = Some(old);
            f.count = 0;
        }
        tracing::info!(
            capacity = self.capacity,
            "LocalReplayGuard rotated — overlap filter retained"
        );
    }
}

type ReplayFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), ReplayError>> + Send + 'a>>;

impl DistributedReplayGuard for LocalReplayGuard {
    /// Atomically check both filters and insert under a single lock.
    ///
    /// Holding one lock across the lookup in the active **and** overlap
    /// filters and the insert means neither a concurrent caller with the same
    /// nonce nor a concurrent [`LocalReplayGuard::rotate`] can interleave
    /// (VV-01).
    fn check_and_accept(&self, key: &str, nonce: u64) -> ReplayFuture<'_> {
        let item = replay_item(key, nonce);
        Box::pin(async move {
            let near_capacity = {
                let mut f = self.lock();
                if f.contains(&item) {
                    return Err(ReplayError::Replay(nonce));
                }
                f.insert(&item);
                f.count >= self.capacity * 4 / 5
            };
            if near_capacity {
                tracing::warn!(
                    capacity = self.capacity,
                    "LocalReplayGuard approaching capacity — \
                     false-positive rate rising; rotate the guard"
                );
            }
            Ok(())
        })
    }

    fn check(&self, key: &str, nonce: u64) -> ReplayFuture<'_> {
        let item = replay_item(key, nonce);
        Box::pin(async move {
            if self.lock().contains(&item) {
                Err(ReplayError::Replay(nonce))
            } else {
                Ok(())
            }
        })
    }

    fn accept(&self, key: &str, nonce: u64) -> ReplayFuture<'_> {
        let item = replay_item(key, nonce);
        Box::pin(async move {
            self.lock().insert(&item);
            Ok(())
        })
    }
}

/// Layer that handles 0-RTT session resumption.
#[derive(Clone)]
pub struct Rtt0ResumptionLayer {
    registry: AtbRegistry,
    ticket_engine: std::sync::Arc<openhttpa_core::session::ticket::TicketEngine>,
    replay_guard: Arc<dyn DistributedReplayGuard>,
}

impl Rtt0ResumptionLayer {
    #[must_use]
    pub fn new(
        registry: AtbRegistry,
        ticket_engine: openhttpa_core::session::ticket::TicketEngine,
        replay_guard: Arc<dyn DistributedReplayGuard>,
    ) -> Self {
        Self {
            registry,
            ticket_engine: std::sync::Arc::new(ticket_engine),
            replay_guard,
        }
    }
}

impl<S> Layer<S> for Rtt0ResumptionLayer {
    type Service = Rtt0ResumptionMiddleware<S>;

    fn layer(&self, inner: S) -> Self::Service {
        Rtt0ResumptionMiddleware {
            inner,
            registry: self.registry.clone(),
            ticket_engine: self.ticket_engine.clone(),
            replay_guard: self.replay_guard.clone(),
        }
    }
}

/// Middleware that intercepts 0-RTT tickets and restores sessions.
#[derive(Clone)]
pub struct Rtt0ResumptionMiddleware<S> {
    inner: S,
    registry: AtbRegistry,
    ticket_engine: std::sync::Arc<openhttpa_core::session::ticket::TicketEngine>,
    replay_guard: Arc<dyn DistributedReplayGuard>,
}

impl<S> Service<Request<Body>> for Rtt0ResumptionMiddleware<S>
where
    S: Service<Request<Body>, Response = Response<Body>> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<Body>) -> Self::Future {
        use openhttpa_core::session::AttestSession;
        use openhttpa_headers::HDR_ATTEST_TICKET_RESUMPTION;

        let registry = self.registry.clone();
        let engine = self.ticket_engine.clone();
        let guard = self.replay_guard.clone();
        let mut inner = self.inner.clone();

        Box::pin(async move {
            let ticket_hdr = req.headers().get(&*HDR_ATTEST_TICKET_RESUMPTION);

            if let Some(hdr_val) = ticket_hdr {
                if !req.method().is_safe() {
                    tracing::warn!(
                        "Rejecting 0-RTT resumption for unsafe method {}",
                        req.method()
                    );
                    let mut resp = Response::new(Body::empty());
                    *resp.status_mut() = http::StatusCode::TOO_EARLY;
                    return Ok(resp);
                }

                let Ok(ticket_b64) = hdr_val.to_str() else {
                    let mut resp = Response::new(Body::empty());
                    *resp.status_mut() = http::StatusCode::UNAUTHORIZED;
                    return Ok(resp);
                };
                let Ok(ticket_raw) = hex::decode(ticket_b64) else {
                    let mut resp = Response::new(Body::empty());
                    *resp.status_mut() = http::StatusCode::UNAUTHORIZED;
                    return Ok(resp);
                };
                let mut durable_state = match engine.unseal_session(&ticket_raw) {
                    Ok(state) => state,
                    Err(e) => {
                        tracing::warn!(error = %e, "Rejected invalid or expired 0-RTT ticket");
                        let mut resp = Response::new(Body::empty());
                        *resp.status_mut() = http::StatusCode::UNAUTHORIZED;
                        return Ok(resp);
                    }
                };

                // ADR-006: a 0-RTT flight MUST carry a fresh salt; the flight's
                // keys are derived from it, so restoring the ticket's original
                // keys (and with them already-used AEAD nonces) is impossible.
                let Some(rtt0_salt) = openhttpa_headers::decode_attest_ticket(req.headers())
                    .ok()
                    .and_then(|d| d.salt)
                else {
                    tracing::warn!("Rejected 0-RTT ticket without an Attest-Ticket salt");
                    let mut resp = Response::new(Body::empty());
                    *resp.status_mut() = http::StatusCode::UNAUTHORIZED;
                    return Ok(resp);
                };

                let parent = durable_state.id.to_string();

                // SA-05 / ADR-006: fresh 0-RTT keys, counters restart at 1.
                if let Err(e) = durable_state.begin_rtt0(&rtt0_salt) {
                    tracing::error!(error = %e, "0-RTT key derivation failed");
                    let mut resp = Response::new(Body::empty());
                    *resp.status_mut() = http::StatusCode::INTERNAL_SERVER_ERROR;
                    return Ok(resp);
                }
                let session = AttestSession::from_durable(&durable_state);

                // Tickets travel in the clear. Only someone who holds the
                // session may use one up, so check the request's MAC first.
                let (mut parts, body) = req.into_parts();
                if let Err(refusal) = crate::extractors::verify_ticket_once(&mut parts, &session) {
                    tracing::warn!(base_id = %parent, "Rejected unauthenticated 0-RTT flight");
                    return Ok(refusal);
                }
                req = Request::from_parts(parts, body);

                // SEC-02: every ticket is single-use. Key the distributed guard
                // on the session and a digest of the sealed ticket itself
                // (tickets carry a random salt, so each is distinct);
                // snapshot counters are not unique once a resumed session,
                // whose counters restart (ADR-006), issues tickets of its own.
                let nonce = {
                    let digest = <sha2::Sha256 as sha2::Digest>::digest(&ticket_raw);
                    u64::from_be_bytes(digest[..8].try_into().expect("SHA-256 is 32 bytes"))
                };

                // SEC-03: Use the atomic check_and_accept to avoid
                // the TOCTOU window between a separate check + accept.
                if guard.check_and_accept(&parent, nonce).await.is_err() {
                    tracing::warn!(base_id = %parent, nonce = nonce, "Blocked replayed 0-RTT ticket");
                    let mut resp = Response::new(Body::empty());
                    *resp.status_mut() = http::StatusCode::TOO_EARLY;
                    return Ok(resp);
                }

                if let Err(e) = registry.insert(session.clone()) {
                    tracing::error!(error = %e, "Failed to insert resumed session");
                } else {
                    tracing::debug!(base_id = %session.state().id, "0-RTT session resumed");
                }
            }

            inner.call(req).await
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use openhttpa_core::replay_guard::ReplayError;

    // ── LocalReplayGuard::check_and_accept ────────────────────────────────

    #[tokio::test]
    async fn local_guard_accepts_fresh_nonce() {
        let guard = LocalReplayGuard::new(1000, 0.001);
        assert!(guard.check_and_accept("", 1).await.is_ok());
    }

    #[tokio::test]
    async fn local_guard_rejects_duplicate_nonce() {
        let guard = LocalReplayGuard::new(1000, 0.001);
        guard.check_and_accept("", 42).await.unwrap();
        let result = guard.check_and_accept("", 42).await;
        assert!(
            matches!(result, Err(ReplayError::Replay(42))),
            "expected Replay(42), got {result:?}"
        );
    }

    #[tokio::test]
    async fn local_guard_independent_nonces_all_accepted() {
        let guard = LocalReplayGuard::new(1000, 0.001);
        for n in 0u64..100 {
            assert!(
                guard.check_and_accept("", n).await.is_ok(),
                "nonce {n} rejected"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn local_guard_concurrent_replays_prevent_toctou() {
        use std::sync::Arc;
        let guard = Arc::new(LocalReplayGuard::new(1000, 0.001));

        let mut handles = vec![];
        for _ in 0..100 {
            let guard_clone = guard.clone();
            handles.push(tokio::spawn(async move {
                guard_clone.check_and_accept("k_concurrent", 1337).await
            }));
        }

        let mut success_count = 0;
        let mut replay_err_count = 0;

        for h in handles {
            match h.await.unwrap() {
                Ok(()) => success_count += 1,
                Err(ReplayError::Replay(1337)) => replay_err_count += 1,
                Err(e) => panic!("Unexpected error type: {e:?}"),
            }
        }

        assert_eq!(success_count, 1, "Exactly one thread should win the race");
        assert_eq!(
            replay_err_count, 99,
            "All other 99 threads must receive ReplayError"
        );
    }

    // ── LocalReplayGuard::rotate (MED-01 overlap) ─────────────────────────

    #[tokio::test]
    async fn rotate_rejects_pre_rotation_nonces() {
        let guard = LocalReplayGuard::new(1000, 0.001);
        // Accept nonce BEFORE rotation.
        guard.check_and_accept("", 99).await.unwrap();
        // Rotate — old filter moves to overlap buffer.
        guard.rotate();
        // The nonce should still be rejected (overlap filter consulted).
        let result = guard.check_and_accept("", 99).await;
        assert!(
            matches!(result, Err(ReplayError::Replay(99))),
            "pre-rotation nonce should be rejected post-rotate; got {result:?}"
        );
    }

    #[tokio::test]
    async fn rotate_resets_count_and_accepts_new_nonces() {
        let guard = LocalReplayGuard::new(1000, 0.001);
        guard.check_and_accept("", 1).await.unwrap();
        guard.rotate();
        // count should be reset; new nonces (including previously seen ones
        // after a second rotation that clears the overlap) can be accepted.
        // A brand-new nonce not in either filter must be accepted immediately.
        assert!(guard.check_and_accept("", 2).await.is_ok());
    }

    #[tokio::test]
    async fn double_rotate_clears_overlap() {
        let guard = LocalReplayGuard::new(1000, 0.001);
        guard.check_and_accept("", 7).await.unwrap();
        // First rotate: nonce 7 is in overlap buffer.
        guard.rotate();
        // Second rotate: overlap is replaced — nonce 7 no longer tracked.
        guard.rotate();
        // Now nonce 7 should be accepted again (guard has forgotten it).
        assert!(guard.check_and_accept("", 7).await.is_ok());
    }

    // ── VV-01 regressions ─────────────────────────────────────────────────

    /// `accept` must commit the same `(key, nonce)` item that `check` and
    /// `check_and_accept` look up (it previously inserted the bare nonce).
    #[tokio::test]
    async fn accept_is_visible_to_check_and_check_and_accept() {
        let guard = LocalReplayGuard::new(1000, 0.001);
        guard.accept("atb-1", 5).await.unwrap();
        assert!(matches!(
            guard.check("atb-1", 5).await,
            Err(ReplayError::Replay(5))
        ));
        assert!(matches!(
            guard.check_and_accept("atb-1", 5).await,
            Err(ReplayError::Replay(5))
        ));
        // Keys are distinct namespaces.
        assert!(guard.check("atb-2", 5).await.is_ok());
    }

    /// A replay racing a rotation must never be accepted twice: the lookup in
    /// both filters and the insert are one atomic step w.r.t. `rotate`.
    /// Each round races 4 submissions of one nonce against exactly one
    /// rotation, so the overlap filter must still catch every replay.
    #[test]
    fn replay_never_accepted_twice_across_concurrent_rotation() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let guard = Arc::new(LocalReplayGuard::new(1 << 16, 0.000_1));
        for nonce in 0..2_000u64 {
            let accepted = Arc::new(AtomicUsize::new(0));
            let barrier = Arc::new(Barrier::new(5));
            let mut threads: Vec<_> = (0..4)
                .map(|_| {
                    let (g, a, b) = (guard.clone(), accepted.clone(), barrier.clone());
                    std::thread::spawn(move || {
                        let rt = tokio::runtime::Builder::new_current_thread()
                            .build()
                            .unwrap();
                        b.wait();
                        if rt.block_on(g.check_and_accept("k", nonce)).is_ok() {
                            a.fetch_add(1, Ordering::SeqCst);
                        }
                    })
                })
                .collect();
            threads.push({
                let (g, b) = (guard.clone(), barrier.clone());
                std::thread::spawn(move || {
                    b.wait();
                    g.rotate();
                })
            });
            for t in threads {
                t.join().unwrap();
            }
            let n = accepted.load(Ordering::SeqCst);
            assert_eq!(n, 1, "nonce {nonce} accepted {n} times");
        }
    }

    // ── is_near_capacity ─────────────────────────────────────────────────

    #[test]
    fn near_capacity_threshold_at_80_percent() {
        let guard = LocalReplayGuard::new(10, 0.001);
        // At 0 items, not near capacity.
        assert!(!guard.is_near_capacity());
        // Manually bump counter to exactly 80% (8/10).
        guard.lock().count = 8;
        assert!(guard.is_near_capacity());
        // Below threshold (7/10 = 70%).
        guard.lock().count = 7;
        assert!(!guard.is_near_capacity());
    }

    // ── TrRequestMiddleware ───────────────────────────────────────────────

    #[tokio::test]
    async fn tr_request_middleware_missing_header() {
        use axum::Router;
        use axum::body::Body;
        use axum::routing::get;
        use http::{Request, StatusCode};
        use tower::ServiceExt;

        let registry = AtbRegistry::new();
        let app = Router::new()
            .route("/", get(|| async { "OK" }))
            .layer(TrRequestLayer::new(registry));

        let req = Request::builder().uri("/").body(Body::empty()).unwrap();

        let response = app.oneshot(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    fn dummy_cx() -> std::task::Context<'static> {
        let waker = Box::leak(Box::new(std::task::Waker::noop()));
        std::task::Context::from_waker(waker)
    }

    #[tokio::test]
    async fn middleware_poll_ready_delegation() {
        use axum::body::Body;
        use http::Request;
        use tower::Service;

        let registry = AtbRegistry::new();
        let inner = tower::service_fn(|_req: Request<Body>| async {
            Ok::<_, std::convert::Infallible>(http::Response::new(Body::empty()))
        });

        let mut svc = TrRequestMiddleware {
            inner,
            registry,
            policy: None,
        };

        let mut cx = dummy_cx();
        assert!(svc.poll_ready(&mut cx).is_ready());
    }

    #[tokio::test]
    async fn rtt0_middleware_poll_ready_delegation() {
        use axum::body::Body;
        use http::Request;
        use tower::Service;

        let registry = AtbRegistry::new();
        let engine = openhttpa_core::session::ticket::TicketEngine::new(
            openhttpa_core::session::ticket::TicketKey::generate(),
        );
        let guard = Arc::new(LocalReplayGuard::new(1000, 0.001));

        let inner = tower::service_fn(|_req: Request<Body>| async {
            Ok::<_, std::convert::Infallible>(http::Response::new(Body::empty()))
        });

        let mut svc = Rtt0ResumptionMiddleware {
            inner,
            registry,
            ticket_engine: Arc::new(engine),
            replay_guard: guard,
        };

        let mut cx = dummy_cx();
        assert!(svc.poll_ready(&mut cx).is_ready());
    }
}
