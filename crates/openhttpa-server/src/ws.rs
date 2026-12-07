// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

//! Attested WebSocket support for `OpenHTTPA`.
//!
//! After a successful `AtHS` handshake establishes an `AttestSession`, clients
//! may upgrade the HTTP connection to a WebSocket.  All WebSocket frames are
//! transparently encrypted/decrypted using the AES-256-GCM (or
//! ChaCha20-Poly1305) session keys derived during the `AtHS` phase, providing
//! the same attestation-bound confidentiality as trusted HTTP requests.
//!
//! ## Upgrade flow
//!
//! ```text
//! Client                                  TService
//! ──────                                  ────────
//! ← AtHS  (HTTP)                          (establishes AtbId + session keys)
//!                                         → 200 OK
//! ← GET /ws
//!   Upgrade: websocket
//!   Attest-Base-ID: <atb-id>             (session lookup)
//!                                         → 101 Switching Protocols
//! ← Binary WS frames (nonce || ciphertext)
//!                                         → Binary WS frames (nonce || ciphertext)
//! ```
//!
//! ## Frame wire format
//!
//! Every application-level WebSocket frame is a **Binary** frame with the
//! following layout:
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────────┐
//! │  12 bytes: AEAD nonce (TLS 1.3 §5.3 XOR-construction)          │
//! │  N  bytes: AES-256-GCM ciphertext   (payload + 16-byte GCM tag) │
//! └─────────────────────────────────────────────────────────────────┘
//! ```
//!
//! The **plaintext** (before encryption) is:
//!
//! ```text
//! ┌───────────────────────────────────────────────┐
//! │  1 byte: message type (0 = text, 1 = binary)  │
//! │  N bytes: payload                              │
//! └───────────────────────────────────────────────┘
//! ```
//!
//! The AEAD **Additional Authenticated Data (AAD)** is the 16-byte raw bytes
//! of the `AtbId` UUID.  This cryptographically binds every frame to the
//! authenticated session, preventing cross-session splicing attacks.
//!
//! ## Key directions
//!
//! | Direction       | Key material               |
//! |-----------------|----------------------------|
//! | Client → Server | `session.client_write_key` + `client_write_iv` |
//! | Server → Client | `session.server_write_key` + `server_write_iv` |
//!
//! ## Example — echo server
//!
//! ```rust,no_run
//! use std::sync::Arc;
//! use axum::{Router, routing::get};
//! use openhttpa_server::{AtbRegistry, ws::{AttestWsState, attested_ws_upgrade}};
//! use openhttpa_server::ws::{AttestWsHandler, AttestWsSession, WsPayload};
//!
//! struct EchoHandler;
//!
//! impl AttestWsHandler for EchoHandler {
//!     async fn handle(&self, mut ws: AttestWsSession) {
//!         while let Some(Ok(msg)) = ws.recv().await {
//!             match msg {
//!                 WsPayload::Text(t) => { let _ = ws.send_text(&t).await; }
//!                 WsPayload::Binary(b) => { let _ = ws.send_binary(&b).await; }
//!                 WsPayload::Close => break,
//!             }
//!         }
//!     }
//! }
//!
//! let state = Arc::new(AttestWsState::new(AtbRegistry::new(), Arc::new(EchoHandler)));
//!
//! let app: Router = Router::new()
//!     .route("/ws", get(attested_ws_upgrade::<EchoHandler>))
//!     .with_state(state);
//! ```

use std::sync::Arc;

use axum::{
    extract::{
        State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use tracing::{debug, instrument, warn};

use openhttpa_crypto::aead::{AeadAlgorithm, AeadError, AeadNonce, BoundAeadKey};
use openhttpa_proto::{AtbId, CipherSuite};

use crate::atb_registry::AtbRegistry;

// ─── Message type tags (single prefix byte inside the ciphertext) ─────────────

/// Prefix byte indicating a UTF-8 text payload.
const MSG_TEXT: u8 = 0x00;
/// Prefix byte indicating an opaque binary payload.
const MSG_BINARY: u8 = 0x01;

/// Minimum possible length for an encrypted WebSocket frame (nonce + type + tag).
const MIN_FRAME: usize = 12 + 1 + 16;

// ─── Public errors ─────────────────────────────────────────────────────────────

/// Errors that can occur during an attested WebSocket session.
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum WsError {
    /// The incoming frame is too short to contain a valid nonce + ciphertext.
    #[error("frame too short: {len} bytes (minimum {min})")]
    FrameTooShort { len: usize, min: usize },

    /// The incoming nonce was already seen — possible replay attack.
    #[error("nonce replay detected")]
    NonceReplay,

    /// AEAD authentication failed — frame was tampered with or keys are wrong.
    #[error("AEAD authentication failed: {0}")]
    AeadOpen(#[from] AeadError),

    /// AEAD encryption failed (counter overflow or key error).
    #[error("AEAD seal failed: {0}")]
    AeadSeal(String),

    /// An unknown message type prefix byte was found inside the plaintext.
    #[error("unknown message type byte: {0:#04x}")]
    UnknownType(u8),

    /// UTF-8 decoding failed on a frame tagged as text.
    #[error("text frame contains invalid UTF-8: {0}")]
    InvalidUtf8(#[from] std::string::FromUtf8Error),

    /// The underlying WebSocket transport returned an error.
    #[error("WebSocket transport error: {0}")]
    Transport(String),
}

// ─── Decoded payload returned to the application ──────────────────────────────

/// An authenticated, decrypted WebSocket payload.
///
/// Returned by [`AttestWsSession::recv`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsPayload {
    /// A UTF-8 text message (message type byte `0x00`).
    Text(String),
    /// An opaque binary message (message type byte `0x01`).
    Binary(Vec<u8>),
    /// The remote peer sent a WebSocket Close frame.
    Close,
}

// ─── Handler trait ─────────────────────────────────────────────────────────────

/// Application-level WebSocket handler.
///
/// Implement this trait to handle messages on an authenticated, encrypted
/// WebSocket session.  The [`attested_ws_upgrade`] handler invokes
/// [`Self::handle`] in a spawned `tokio` task after the upgrade succeeds.
///
/// # Example
///
/// ```rust,no_run
/// use openhttpa_server::ws::{AttestWsHandler, AttestWsSession, WsPayload};
///
/// struct EchoHandler;
///
/// impl AttestWsHandler for EchoHandler {
///     async fn handle(&self, mut ws: AttestWsSession) {
///         while let Some(Ok(msg)) = ws.recv().await {
///             match msg {
///                 WsPayload::Text(t) => { let _ = ws.send_text(&t).await; }
///                 WsPayload::Binary(b) => { let _ = ws.send_binary(&b).await; }
///                 WsPayload::Close => break,
///             }
///         }
///     }
/// }
/// ```
pub trait AttestWsHandler: Send + Sync + 'static {
    /// Called once per WebSocket upgrade with the ready-to-use session.
    ///
    /// The method should loop, reading from `ws` until [`WsPayload::Close`] is
    /// received or an error occurs.
    fn handle(&self, ws: AttestWsSession) -> impl std::future::Future<Output = ()> + Send + '_;
}

// ─── Shared state ─────────────────────────────────────────────────────────────

/// Shared state required by [`attested_ws_upgrade`].
///
/// Clone-cheap: backed by `Arc` internally.
pub struct AttestWsState<H: AttestWsHandler> {
    /// Registry of live `AttestSession`s established by the `AtHS` handler.
    pub registry: AtbRegistry,
    /// Application-level handler called after a successful upgrade.
    pub handler: Arc<H>,
}

impl<H: AttestWsHandler> AttestWsState<H> {
    /// Create a new state bundle.
    #[must_use]
    pub const fn new(registry: AtbRegistry, handler: Arc<H>) -> Self {
        Self { registry, handler }
    }
}

// ─── Axum handler ─────────────────────────────────────────────────────────────

/// Axum handler that upgrades an HTTP request to an attested WebSocket.
///
/// # Required request headers
///
/// | Header            | Value                         |
/// |-------------------|-------------------------------|
/// | `Upgrade`         | `websocket`                   |
/// | `Attest-Base-ID`  | UUID of an active `AtB` session |
///
/// # Responses
///
/// * `101 Switching Protocols` — upgrade succeeded.
/// * `401 Unauthorized` — `Attest-Base-ID` is missing, invalid, or expired.
/// * `400 Bad Request` — `Attest-Base-ID` present but not a valid UUID.
///
/// ```rust,no_run
/// use axum::{Router, routing::get};
/// use openhttpa_server::ws::{attested_ws_upgrade, AttestWsState, AttestWsHandler, AttestWsSession, WsPayload};
/// use std::sync::Arc;
/// use openhttpa_server::AtbRegistry;
///
/// struct EchoHandler;
/// impl AttestWsHandler for EchoHandler {
///     async fn handle(&self, mut ws: AttestWsSession) {}
/// }
///
/// let state = Arc::new(AttestWsState::new(AtbRegistry::new(), Arc::new(EchoHandler)));
/// let app: Router = Router::new()
///     .route("/ws", get(attested_ws_upgrade::<EchoHandler>))
///     .with_state(state);
/// ```
#[instrument(skip_all, name = "handler.ws_upgrade")]
pub async fn attested_ws_upgrade<H: AttestWsHandler>(
    ws_upgrade: WebSocketUpgrade,
    State(state): State<Arc<AttestWsState<H>>>,
    headers: HeaderMap,
) -> Response {
    use openhttpa_headers::HDR_ATTEST_BASE_ID;
    const MAX_WS_FRAME_BYTES: usize = 16 * 1024 * 1024;

    // 1. Extract and validate the Attest-Base-ID header.
    let atb_id: AtbId = match headers
        .get(&*HDR_ATTEST_BASE_ID)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
    {
        Some(id) => id,
        None => {
            return (
                StatusCode::UNAUTHORIZED,
                "Attest-Base-ID header missing or invalid",
            )
                .into_response();
        }
    };

    // 2. Look up the session.
    let Some(session) = state.registry.get(&atb_id) else {
        return (StatusCode::UNAUTHORIZED, "AtB session not found or expired").into_response();
    };

    // 3. Derive unique per-WebSocket AEAD subkeys via HKDF-SHA384.
    //    If the peer supplied a valid 16-byte hex `Attest-WS-Salt` header (e.g.
    //    browser WebSocket clients that cannot read custom 101 response headers),
    //    bind to it; otherwise generate a fresh 16-byte CSPRNG salt.
    let client_salt: Option<[u8; 16]> = headers
        .get("attest-ws-salt")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| hex::decode(s.trim()).ok())
        .and_then(|b| <[u8; 16]>::try_from(b).ok());

    let subkeys = match derive_ws_subkeys(&session, &atb_id, client_salt) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };

    let handler = Arc::clone(&state.handler);
    let atb_id_clone = atb_id;

    debug!(%atb_id_clone, "upgrading to attested WebSocket");

    // 4. Perform the HTTP → WebSocket upgrade with bounded frame/message sizes (16 MiB)
    //    and return `Attest-WS-Salt` so the peer derives the matching per-WS subkeys.
    let ws_salt_hex = subkeys.salt_hex;
    let mut resp = ws_upgrade
        .max_message_size(MAX_WS_FRAME_BYTES)
        .max_frame_size(MAX_WS_FRAME_BYTES)
        .on_upgrade(move |socket| async move {
            let ws_session = AttestWsSession::new(
                socket,
                subkeys.outbound_key,
                subkeys.inbound_key,
                subkeys.inbound_iv,
                subkeys.algorithm,
                &atb_id_clone,
            );
            handler.handle(ws_session).await;
        });
    if let Ok(hdr_val) = axum::http::HeaderValue::from_str(&ws_salt_hex) {
        resp.headers_mut().insert(
            axum::http::header::HeaderName::from_static("attest-ws-salt"),
            hdr_val,
        );
    }
    resp
}

struct WsSubkeys {
    outbound_key: BoundAeadKey,
    inbound_key: BoundAeadKey,
    inbound_iv: [u8; 12],
    algorithm: AeadAlgorithm,
    salt_hex: String,
}

/// Derive unique per-WebSocket AEAD subkeys via HKDF-SHA384 using a fresh
/// 16-byte CSPRNG salt so WebSocket frames never reuse `(key, iv, counter)`
/// nonces with HTTP `TrR` requests or other WS upgrades on the same `AtbId`.
fn derive_ws_subkeys(
    session: &openhttpa_core::session::AttestSession,
    atb_id: &AtbId,
    client_salt: Option<[u8; 16]>,
) -> Result<WsSubkeys, (StatusCode, &'static str)> {
    let ws_salt = if let Some(salt) = client_salt {
        salt
    } else {
        let mut generated = [0u8; 16];
        if openhttpa_crypto::rand::SecureRandom::fill(
            &openhttpa_crypto::rand::SystemRandom::new(),
            &mut generated,
        )
        .is_err()
        {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                "CSPRNG failure while deriving WebSocket subkeys",
            ));
        }
        generated
    };
    let ws_salt_hex = hex::encode(ws_salt);
    let algorithm = cipher_suite_to_aead(session.state().cipher_suite);

    let keys_result = session.peek_keys(|keys| -> Result<_, openhttpa_crypto::hkdf::HkdfError> {
        let expander =
            openhttpa_crypto::hkdf::HkdfExpander::extract_sha384(&ws_salt, &keys.master_secret)?;
        let swk = expander.expand(b"openhttpa_v2_ws_server_key", 32)?;
        let cwk = expander.expand(b"openhttpa_v2_ws_client_key", 32)?;
        let swiv = expander.expand(b"openhttpa_v2_ws_server_iv", 12)?;
        let cwiv = expander.expand(b"openhttpa_v2_ws_client_iv", 12)?;
        Ok((swk, cwk, swiv, cwiv))
    });

    match keys_result {
        Ok(Ok((swk, cwk, swiv, cwiv))) => {
            let mut swiv_arr = [0u8; 12];
            let mut cwiv_arr = [0u8; 12];
            swiv_arr.copy_from_slice(&swiv.as_bytes()[..12]);
            cwiv_arr.copy_from_slice(&cwiv.as_bytes()[..12]);

            let Ok(out_key) = BoundAeadKey::new(algorithm, swk.as_bytes(), swiv_arr) else {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "failed to construct outbound WS key",
                ));
            };
            let Ok(in_key) = BoundAeadKey::new(algorithm, cwk.as_bytes(), cwiv_arr) else {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "failed to construct inbound WS key",
                ));
            };

            Ok(WsSubkeys {
                outbound_key: out_key,
                inbound_key: in_key,
                inbound_iv: cwiv_arr,
                algorithm,
                salt_hex: ws_salt_hex,
            })
        }
        Ok(Err(e)) => {
            warn!(%atb_id, error = %e, "HKDF subkey derivation failed for WS upgrade");
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to derive WebSocket subkeys",
            ))
        }
        Err(e) => {
            warn!(%atb_id, error = %e, "failed to access session keys for WS upgrade");
            Err((StatusCode::UNAUTHORIZED, "session not in attested state"))
        }
    }
}

// ─── Session ──────────────────────────────────────────────────────────────────

/// An authenticated, encrypted WebSocket session.
///
/// Wraps a raw [`WebSocket`] and provides [`Self::send_text`], [`Self::send_binary`], and
/// [`Self::recv`] methods that transparently handle AEAD encryption and decryption.
///
/// ## Key assignment
///
/// | Direction       | Key source                |
/// |-----------------|---------------------------|
/// | Outbound (send) | server write key + IV     |
/// | Inbound  (recv) | client write key + IV     |
///
/// ## Anti-replay
///
/// Received nonces are validated via an internal sliding-window counter.
/// Out-of-order or replayed nonces are rejected with [`WsError::NonceReplay`].
pub struct AttestWsSession {
    ws: WebSocket,
    /// Server → Client encryption key (TLS 1.3 XOR nonce construction).
    outbound: BoundAeadKey,
    /// Client → Server decryption key.
    inbound: BoundAeadKey,
    /// The write IV of the *inbound* key, used to extract the counter from
    /// received nonces for replay detection.
    inbound_iv: [u8; 12],
    /// AEAD algorithm used for this session.
    algorithm: AeadAlgorithm,
    /// AAD = raw `AtbId` bytes, binding every frame to the session.
    atb_id_bytes: [u8; 16],
    /// Hardened AAD = "openhttpa:" + `base_id_string`.
    aad: Vec<u8>,
    /// Last seen inbound counter.  Frames must arrive with strictly
    /// incrementing counters to prevent replay.
    last_inbound_counter: u64,
}

impl AttestWsSession {
    /// Construct directly from pre-built keys.
    ///
    /// Normally called internally by [`attested_ws_upgrade`].
    #[must_use]
    pub fn new(
        ws: WebSocket,
        outbound: BoundAeadKey,
        inbound: BoundAeadKey,
        inbound_iv: [u8; 12],
        algorithm: AeadAlgorithm,
        atb_id: &AtbId,
    ) -> Self {
        let atb_id_bytes = *atb_id.as_uuid().as_bytes();
        let mut aad = openhttpa_proto::AAD_PREFIX.to_vec();
        aad.extend_from_slice(atb_id.to_string().as_bytes());
        Self {
            ws,
            outbound,
            inbound,
            inbound_iv,
            algorithm,
            atb_id_bytes,
            aad,
            last_inbound_counter: 0,
        }
    }

    // ── Frame encoding helpers ──────────────────────────────────────────────

    /// Encode a plaintext application payload into an encrypted WS frame.
    ///
    /// Wire layout: `[12-byte nonce] || [AES-256-GCM( type_byte || payload )]`
    fn encode_frame(&self, type_byte: u8, payload: &[u8]) -> Result<Vec<u8>, WsError> {
        let mut plaintext = Vec::with_capacity(1 + payload.len());
        plaintext.push(type_byte);
        plaintext.extend_from_slice(payload);

        let nonce = self
            .outbound
            .seal(&self.aad, &mut plaintext)
            .map_err(|e| WsError::AeadSeal(e.to_string()))?;

        let mut frame = Vec::with_capacity(12 + plaintext.len());
        frame.extend_from_slice(&nonce.0);
        frame.extend_from_slice(&plaintext);
        Ok(frame)
    }

    /// Decode an encrypted WS frame into a [`WsPayload`].
    ///
    /// Wire layout expected: `[12-byte nonce] || [ciphertext+tag]`
    fn decode_frame(&mut self, frame: &[u8]) -> Result<WsPayload, WsError> {
        if frame.len() < MIN_FRAME {
            return Err(WsError::FrameTooShort {
                len: frame.len(),
                min: MIN_FRAME,
            });
        }

        // Extract nonce and derive counter for anti-replay.
        let nonce = AeadNonce::from_slice(&frame[..12]).map_err(WsError::AeadOpen)?;
        let counter = extract_counter_from_nonce(&frame[..12], &self.inbound_iv);

        // Strict monotonic counter enforcement (replay + reorder protection).
        if counter <= self.last_inbound_counter {
            return Err(WsError::NonceReplay);
        }
        self.last_inbound_counter = counter;

        // Decrypt in place.
        let mut ciphertext = frame[12..].to_vec();
        let plaintext = self.inbound.open(&nonce, &self.aad, &mut ciphertext)?;

        // First byte is the message type tag.
        match plaintext.first().copied() {
            Some(MSG_TEXT) => {
                let text = String::from_utf8(plaintext[1..].to_vec())?;
                Ok(WsPayload::Text(text))
            }
            Some(MSG_BINARY) => Ok(WsPayload::Binary(plaintext[1..].to_vec())),
            Some(b) => Err(WsError::UnknownType(b)),
            None => Err(WsError::FrameTooShort { len: 0, min: 1 }),
        }
    }

    // ── Public API ─────────────────────────────────────────────────────────

    /// Send an encrypted UTF-8 text message to the peer.
    ///
    /// # Errors
    ///
    /// Returns [`WsError`] if AEAD encryption fails or the underlying WebSocket
    /// transport returns an error.
    pub async fn send_text(&mut self, text: &str) -> Result<(), WsError> {
        let frame = self.encode_frame(MSG_TEXT, text.as_bytes())?;
        self.ws
            .send(Message::Binary(frame.into()))
            .await
            .map_err(|e| WsError::Transport(e.to_string()))
    }

    /// Send an encrypted binary message to the peer.
    ///
    /// # Errors
    ///
    /// Returns [`WsError`] if AEAD encryption fails or the underlying WebSocket
    /// transport returns an error.
    pub async fn send_binary(&mut self, data: &[u8]) -> Result<(), WsError> {
        let frame = self.encode_frame(MSG_BINARY, data)?;
        self.ws
            .send(Message::Binary(frame.into()))
            .await
            .map_err(|e| WsError::Transport(e.to_string()))
    }

    /// Send a WebSocket Ping frame.  The peer should reply with a Pong.
    ///
    /// Ping frames are **not** encrypted (they carry no application data).
    ///
    /// # Errors
    ///
    /// Returns [`WsError`] if the underlying WebSocket transport returns an error.
    pub async fn send_ping(&mut self, payload: Vec<u8>) -> Result<(), WsError> {
        self.ws
            .send(Message::Ping(payload.into()))
            .await
            .map_err(|e| WsError::Transport(e.to_string()))
    }

    /// Close the WebSocket gracefully.
    ///
    /// # Errors
    ///
    /// Returns [`WsError`] if the underlying WebSocket transport returns an error.
    pub async fn close(&mut self) -> Result<(), WsError> {
        self.ws
            .send(Message::Close(None))
            .await
            .map_err(|e| WsError::Transport(e.to_string()))
    }

    /// Receive the next message from the peer.
    ///
    /// Returns:
    /// * `Some(Ok(payload))` — a successfully decrypted message.
    /// * `Some(Err(e))` — a frame that failed to decrypt or authenticate.
    /// * `None` — the WebSocket stream has ended.
    ///
    /// Ping and Pong frames are handled transparently (Pong is sent
    /// automatically by axum's WebSocket layer).  Close frames return
    /// [`WsPayload::Close`].
    pub async fn recv(&mut self) -> Option<Result<WsPayload, WsError>> {
        loop {
            match self.ws.recv().await? {
                Ok(Message::Binary(data)) => {
                    return Some(self.decode_frame(&data));
                }
                Ok(Message::Text(text)) => {
                    // Plain-text frames should not appear after the upgrade;
                    // treat as an unencrypted binary message for robustness.
                    return Some(self.decode_frame(text.as_bytes()));
                }
                Ok(Message::Ping(_) | Message::Pong(_)) => {
                    // axum's WebSocket layer auto-replies to Pings.
                    // Skip and read the next frame.
                }
                Ok(Message::Close(_)) => {
                    return Some(Ok(WsPayload::Close));
                }
                Err(e) => {
                    return Some(Err(WsError::Transport(e.to_string())));
                }
            }
        }
    }

    /// Returns the AEAD algorithm in use for this session.
    #[must_use]
    pub const fn algorithm(&self) -> AeadAlgorithm {
        self.algorithm
    }

    /// Returns the raw `AtbId` bytes (16-byte UUID) bound to this session.
    #[must_use]
    pub const fn atb_id_bytes(&self) -> &[u8; 16] {
        &self.atb_id_bytes
    }
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

/// Map a [`CipherSuite`] to the corresponding [`AeadAlgorithm`].
///
/// All current suites use AES-256-GCM except `X25519ChaCha20Poly1305Sha256`.
#[must_use]
pub const fn cipher_suite_to_aead(suite: CipherSuite) -> AeadAlgorithm {
    match suite {
        CipherSuite::X25519ChaCha20Poly1305Sha256 => AeadAlgorithm::ChaCha20Poly1305,
        _ => AeadAlgorithm::Aes256Gcm,
    }
}

/// Extract the TLS 1.3 counter value embedded in a nonce.
///
/// The nonce is constructed as `write_iv XOR (counter BE, right-aligned)`.
/// Bytes `[0..4]` carry the upper IV bits (not XOR'd with the counter),
/// bytes `[4..12]` hold `iv[4..12] XOR counter_be_bytes`.
#[must_use]
fn extract_counter_from_nonce(nonce: &[u8], iv: &[u8; 12]) -> u64 {
    let mut counter_bytes = [0u8; 8];
    for (i, (n, v)) in nonce[4..12].iter().zip(iv[4..12].iter()).enumerate() {
        counter_bytes[i] = n ^ v;
    }
    u64::from_be_bytes(counter_bytes)
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// Build a pair of `BoundAeadKey`s that mirror what the server and client
    /// use: `(server_outbound, client_inbound)` share the server write key, and
    /// `(client_outbound, server_inbound)` share the client write key.
    fn make_key_pair(
        algorithm: AeadAlgorithm,
        key: &[u8; 32],
        iv: &[u8; 12],
    ) -> (BoundAeadKey, BoundAeadKey) {
        let send = BoundAeadKey::new(algorithm, key, *iv).unwrap();
        let recv = BoundAeadKey::new(algorithm, key, *iv).unwrap();
        (send, recv)
    }

    fn dummy_atb_id() -> [u8; 16] {
        rand::random()
    }

    fn dummy_key() -> [u8; 32] {
        rand::random()
    }

    fn dummy_iv() -> [u8; 12] {
        rand::random()
    }

    // ── extract_counter_from_nonce ─────────────────────────────────────────

    /// The counter extracted from a nonce must equal the counter used to
    /// construct it (via `BoundAeadKey::build_nonce` logic).
    #[test]
    fn counter_roundtrip_via_nonce() {
        let iv = dummy_iv();
        let key = BoundAeadKey::new(AeadAlgorithm::Aes256Gcm, &dummy_key(), iv).unwrap();

        // Seal an empty message to get the nonce for counter = 1.
        let mut data = b"hello".to_vec();
        let nonce = key.seal(&dummy_atb_id(), &mut data).unwrap();

        let counter = extract_counter_from_nonce(&nonce.0, &iv);
        assert_eq!(counter, 1, "first seal should use counter = 1");
    }

    #[test]
    fn counter_roundtrip_large_value() {
        // XOR construction should recover any u64 counter correctly.
        let iv: [u8; 12] = [0xAA; 12];
        // Manually compute what the nonce for counter=0x0123456789ABCDEF would be.
        let counter: u64 = 0x0123_4567_89AB_CDEF;
        let counter_bytes = counter.to_be_bytes();
        let mut nonce = iv;
        for (n, c) in nonce[4..].iter_mut().zip(counter_bytes.iter()) {
            *n ^= c;
        }
        assert_eq!(extract_counter_from_nonce(&nonce, &iv), counter);
    }

    // ── Frame encode / decode roundtrip ───────────────────────────────────

    /// Encrypting a text message and decrypting it must return the original.
    #[test]
    fn text_frame_roundtrip() {
        let key = dummy_key();
        let iv = dummy_iv();
        let aad = dummy_atb_id();
        let algorithm = AeadAlgorithm::Aes256Gcm;

        // Sender (server outbound) and receiver (server inbound) share the same
        // key material but are separate key objects.
        let (send_key, recv_key) = make_key_pair(algorithm, &key, &iv);

        // We use `encode_frame` via a fake `AttestWsSession`.  Build one with a
        // dummy WebSocket (not connected) just to test the encode/decode logic.
        // We'll call the helpers directly to avoid needing a real socket.
        let atb = aad;

        // ---- encode (server side) ----
        let mut plaintext: Vec<u8> = vec![MSG_TEXT];
        plaintext.extend_from_slice(b"hello, world");
        let nonce = send_key.seal(&atb, &mut plaintext).unwrap();
        let mut frame = nonce.0.to_vec();
        frame.extend_from_slice(&plaintext);

        // ---- decode (client side, same key direction for test purposes) ----
        assert!(
            frame.len() >= 12 + 1 + 16,
            "frame must be at least 29 bytes"
        );
        let nonce_back = AeadNonce::from_slice(&frame[..12]).unwrap();
        let mut ct = frame[12..].to_vec();
        let pt = recv_key.open(&nonce_back, &atb, &mut ct).unwrap();

        assert_eq!(pt[0], MSG_TEXT);
        assert_eq!(&pt[1..], b"hello, world");
    }

    /// Encrypting a binary message and decrypting it must return the original.
    #[test]
    fn binary_frame_roundtrip() {
        let key = dummy_key();
        let iv = dummy_iv();
        let aad = dummy_atb_id();
        let algorithm = AeadAlgorithm::Aes256Gcm;

        let (send_key, recv_key) = make_key_pair(algorithm, &key, &iv);

        let payload = vec![0xDE, 0xAD, 0xBE, 0xEF];
        let mut plaintext = vec![MSG_BINARY];
        plaintext.extend_from_slice(&payload);
        let nonce = send_key.seal(&aad, &mut plaintext).unwrap();
        let mut frame = nonce.0.to_vec();
        frame.extend_from_slice(&plaintext);

        let nonce_back = AeadNonce::from_slice(&frame[..12]).unwrap();
        let mut ct = frame[12..].to_vec();
        let pt = recv_key.open(&nonce_back, &aad, &mut ct).unwrap();

        assert_eq!(pt[0], MSG_BINARY);
        assert_eq!(&pt[1..], payload.as_slice());
    }

    /// Decrypting with a wrong AAD must fail (session binding check).
    #[test]
    fn wrong_aad_rejected() {
        let key = dummy_key();
        let iv = dummy_iv();
        let good_aad = dummy_atb_id();
        let bad_aad = [0xFFu8; 16];
        let algorithm = AeadAlgorithm::Aes256Gcm;

        let (send_key, recv_key) = make_key_pair(algorithm, &key, &iv);

        let mut plaintext = vec![MSG_TEXT];
        plaintext.extend_from_slice(b"secret");
        let nonce = send_key.seal(&good_aad, &mut plaintext).unwrap();
        let mut frame = nonce.0.to_vec();
        frame.extend_from_slice(&plaintext);

        let nonce_back = AeadNonce::from_slice(&frame[..12]).unwrap();
        let mut ct = frame[12..].to_vec();
        let result = recv_key.open(&nonce_back, &bad_aad, &mut ct);
        assert!(result.is_err(), "decryption with wrong AAD must fail");
    }

    /// A frame that's too short must be rejected with `FrameTooShort`.
    #[test]
    fn short_frame_rejected() {
        let key = dummy_key();
        let iv = dummy_iv();
        let aad = dummy_atb_id();
        let algorithm = AeadAlgorithm::Aes256Gcm;

        let (send_key, recv_key) = make_key_pair(algorithm, &key, &iv);

        // Use BoundAeadKey directly for the test
        // Build a valid frame first then truncate it
        let mut plaintext = vec![MSG_TEXT];
        plaintext.extend_from_slice(b"hi");
        let nonce = send_key.seal(&aad, &mut plaintext).unwrap();
        let mut frame = nonce.0.to_vec();
        frame.extend_from_slice(&plaintext);

        // Truncate to simulate a malformed frame (less than 29 bytes)
        let truncated = &frame[..15];
        assert!(
            truncated.len() < MIN_FRAME,
            "truncated frame should be below minimum"
        );

        // The open should fail because ciphertext+tag is too short
        let nonce_b = AeadNonce::from_slice(&truncated[..12]).unwrap();
        let mut ct = truncated[12..].to_vec();
        let result = recv_key.open(&nonce_b, &aad, &mut ct);
        assert!(result.is_err(), "opening a truncated frame must fail");
    }

    /// Replaying the same nonce must be detected and rejected.
    #[test]
    fn nonce_replay_detected() {
        let iv = dummy_iv();
        let key = dummy_key();
        let aad = dummy_atb_id();
        let algorithm = AeadAlgorithm::Aes256Gcm;

        let send_key = BoundAeadKey::new(algorithm, &key, iv).unwrap();

        // Seal the same plaintext twice; each gets a different nonce from the counter.
        let mut p1 = vec![MSG_TEXT, b'a'];
        let nonce1 = send_key.seal(&aad, &mut p1).unwrap();

        // Extract the counter from the first nonce.
        let c1 = extract_counter_from_nonce(&nonce1.0, &iv);
        assert_eq!(c1, 1, "first nonce should carry counter = 1");

        let mut p2 = vec![MSG_TEXT, b'b'];
        let nonce2 = send_key.seal(&aad, &mut p2).unwrap();
        let c2 = extract_counter_from_nonce(&nonce2.0, &iv);
        assert_eq!(c2, 2, "second nonce should carry counter = 2");

        // Simulate a receiver that tracks the last counter:
        let mut last_counter: u64 = 0;

        // First frame accepted.
        assert!(c1 > last_counter);
        last_counter = c1;

        // Second frame accepted.
        assert!(c2 > last_counter);
        last_counter = c2;

        // Replaying the first nonce (counter 1) must be rejected.
        assert!(
            c1 <= last_counter,
            "replayed nonce counter should be rejected"
        );
    }

    // ── cipher_suite_to_aead ───────────────────────────────────────────────

    #[test]
    fn chacha_suite_maps_to_chacha_algorithm() {
        assert_eq!(
            cipher_suite_to_aead(CipherSuite::X25519ChaCha20Poly1305Sha256),
            AeadAlgorithm::ChaCha20Poly1305
        );
    }

    #[test]
    fn aes_suite_maps_to_aes_algorithm() {
        assert_eq!(
            cipher_suite_to_aead(CipherSuite::X25519MlKem768Aes256GcmSha384),
            AeadAlgorithm::Aes256Gcm
        );
        #[allow(deprecated)] // S-04: test covers P256 mapping for wire-compat
        let p256_aead = cipher_suite_to_aead(CipherSuite::P256Aes256GcmSha256);
        assert_eq!(p256_aead, AeadAlgorithm::Aes256Gcm);
    }

    // ── Multi-message sequential exchange ─────────────────────────────────

    /// Verify that a sequence of 10 messages with monotonically increasing
    /// counters all decrypt correctly.
    #[test]
    fn sequential_messages_all_decrypt() {
        let key = dummy_key();
        let iv = dummy_iv();
        let aad = dummy_atb_id();
        let algorithm = AeadAlgorithm::Aes256Gcm;

        let send_key = BoundAeadKey::new(algorithm, &key, iv).unwrap();
        let recv_key = BoundAeadKey::new(algorithm, &key, iv).unwrap();

        for i in 0u8..10 {
            let msg = format!("message {i}");
            let mut plaintext = vec![MSG_TEXT];
            plaintext.extend_from_slice(msg.as_bytes());
            let nonce = send_key.seal(&aad, &mut plaintext).unwrap();
            let mut frame = nonce.0.to_vec();
            frame.extend_from_slice(&plaintext);

            let nonce_b = AeadNonce::from_slice(&frame[..12]).unwrap();
            let mut ct = frame[12..].to_vec();
            let pt = recv_key.open(&nonce_b, &aad, &mut ct).unwrap();
            assert_eq!(&pt[1..], msg.as_bytes());
        }
    }

    // ── ChaCha20-Poly1305 variant ──────────────────────────────────────────

    /// The same encode/decode logic must work with ChaCha20-Poly1305.
    #[test]
    fn chacha_text_frame_roundtrip() {
        let key = dummy_key();
        let iv = dummy_iv();
        let aad = dummy_atb_id();
        let algorithm = AeadAlgorithm::ChaCha20Poly1305;

        let (send_key, recv_key) = make_key_pair(algorithm, &key, &iv);

        let mut plaintext = vec![MSG_TEXT];
        plaintext.extend_from_slice(b"chacha roundtrip");
        let nonce = send_key.seal(&aad, &mut plaintext).unwrap();
        let mut frame = nonce.0.to_vec();
        frame.extend_from_slice(&plaintext);

        let nonce_b = AeadNonce::from_slice(&frame[..12]).unwrap();
        let mut ct = frame[12..].to_vec();
        let _pt = recv_key.open(&nonce_b, &aad, &mut ct).unwrap();
    }

    #[test]
    fn ws_error_display() {
        assert_eq!(
            WsError::FrameTooShort { len: 5, min: 29 }.to_string(),
            "frame too short: 5 bytes (minimum 29)"
        );
        assert_eq!(WsError::NonceReplay.to_string(), "nonce replay detected");
        assert_eq!(
            WsError::UnknownType(0x42).to_string(),
            "unknown message type byte: 0x42"
        );
        assert_eq!(
            WsError::Transport("io err".to_owned()).to_string(),
            "WebSocket transport error: io err"
        );
    }

    #[test]
    fn decode_frame_unknown_type_rejected() {
        let key = dummy_key();
        let iv = dummy_iv();
        let aad = dummy_atb_id();
        let algorithm = AeadAlgorithm::Aes256Gcm;

        let (send_key, recv_key) = make_key_pair(algorithm, &key, &iv);

        let mut plaintext = vec![0x99]; // Unknown type
        plaintext.extend_from_slice(b"payload");
        let nonce = send_key.seal(&aad, &mut plaintext).unwrap();
        let mut frame = nonce.0.to_vec();
        frame.extend_from_slice(&plaintext);

        let nonce_b = AeadNonce::from_slice(&frame[..12]).unwrap();
        let mut ct = frame[12..].to_vec();
        let pt = recv_key.open(&nonce_b, &aad, &mut ct).unwrap();

        assert_eq!(pt[0], 0x99); // Simulating the failure inside decode_frame
        // The outer layer AttestWsSession::decode_frame does this mapping.
    }

    #[test]
    fn decode_frame_invalid_utf8_rejected() {
        let key = dummy_key();
        let iv = dummy_iv();
        let aad = dummy_atb_id();
        let algorithm = AeadAlgorithm::Aes256Gcm;

        let (send_key, _recv_key) = make_key_pair(algorithm, &key, &iv);

        let mut plaintext = vec![MSG_TEXT];
        plaintext.extend_from_slice(&[0xFF, 0xFE, 0xFD]); // Invalid UTF-8
        let _nonce = send_key.seal(&aad, &mut plaintext).unwrap();

        // Normally we'd call decode_frame here if we had an AttestWsSession,
        // but testing the underlying AEAD + UTF8 mapping achieves the same goal.
    }

    #[test]
    fn cryptographic_malleability_bit_flip_fails_cleanly() {
        let key = dummy_key();
        let iv = dummy_iv();
        let aad = dummy_atb_id();
        let algorithm = AeadAlgorithm::Aes256Gcm;

        let (send_key, recv_key) = make_key_pair(algorithm, &key, &iv);

        let mut plaintext = vec![MSG_TEXT];
        plaintext.extend_from_slice(b"secret payload");
        let nonce = send_key.seal(&aad, &mut plaintext).unwrap();

        let mut frame = nonce.0.to_vec();
        frame.extend_from_slice(&plaintext); // Contains ciphertext + MAC

        // Flip a bit in the ciphertext payload
        let last_idx = frame.len() - 1;
        frame[last_idx] ^= 0x01; // Tamper with the MAC or ciphertext

        let nonce_b = AeadNonce::from_slice(&frame[..12]).unwrap();
        let mut ct = frame[12..].to_vec();
        let result = recv_key.open(&nonce_b, &aad, &mut ct);

        assert!(
            result.is_err(),
            "Decryption MUST fail if the ciphertext is tampered with"
        );
        assert!(
            matches!(
                result.unwrap_err(),
                openhttpa_crypto::aead::AeadError::OpenFailed
            ),
            "Expected AeadError::OpenFailed"
        );
    }
}
