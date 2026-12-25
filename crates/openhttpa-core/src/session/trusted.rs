// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

//! Sealing and opening of trusted bodies and streams (ADR-008).

use openhttpa_crypto::aead::{AeadAlgorithm, AeadKey, AeadNonce};
use openhttpa_headers::record::{
    BULK_BYTES, FRAME_INTERVAL, FRAMES_PER_BURST, FrameDecoder, StreamFrame, frame_aad, pad,
    request_aad, response_aad, unpad,
};
use sha2::Digest as _;

use super::{AttestSession, SessionError};

/// Which end of the session this process is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Client,
    Server,
}

/// `write_iv XOR counter`, as in TLS 1.3 section 5.3.
fn aead(key: &[u8], iv: &[u8], counter: u64) -> Result<(AeadKey, AeadNonce), SessionError> {
    let mut nonce: [u8; 12] = iv.try_into().map_err(|_| SessionError::Aead)?;
    for (n, c) in nonce[4..].iter_mut().zip(counter.to_be_bytes()) {
        *n ^= c;
    }
    let key = AeadKey::new(AeadAlgorithm::Aes256Gcm, key).map_err(|_| SessionError::Aead)?;
    Ok((key, AeadNonce(nonce)))
}

impl AttestSession {
    /// Seal `data` under the next counter `side` sends with.
    fn seal_as(&self, side: Side, aad: &[u8], data: &[u8]) -> Result<(u64, Vec<u8>), SessionError> {
        let seal = |key: &[u8], iv: &[u8], counter: u64| {
            let (key, nonce) = aead(key, iv, counter)?;
            let mut data = data.to_vec();
            key.seal_in_place(&nonce, aad, &mut data)
                .map_err(|_| SessionError::Aead)?;
            Ok((counter, data))
        };
        match side {
            Side::Client => self
                .with_keys_for_next_trr(|k, n| seal(&k.client_write_key, &k.client_write_iv, n))?,
            Side::Server => {
                self.with_keys_for_trs(|k, n| seal(&k.server_write_key, &k.server_write_iv, n))?
            }
        }
    }

    /// Open what the other end sealed. The caller is responsible for replay
    /// protection: `aad` has to name a request that is only answered once.
    fn open_as(
        &self,
        side: Side,
        counter: u64,
        aad: &[u8],
        mut data: Vec<u8>,
    ) -> Result<Vec<u8>, SessionError> {
        if !self.state().phase.allows_trusted_request() {
            return Err(SessionError::NotAttested);
        }
        self.peek_keys(|k| {
            let (key, iv) = match side {
                Side::Client => (&k.server_write_key, &k.server_write_iv),
                Side::Server => (&k.client_write_key, &k.client_write_iv),
            };
            let (key, nonce) = aead(key, iv, counter)?;
            key.open_in_place(&nonce, aad, &mut data)
                .map(<[u8]>::to_vec)
                .map_err(|_| SessionError::Aead)
        })?
    }

    /// Client: seal the body of a trusted request and add the `Attest-Base-ID`
    /// and `Attest-Ticket` headers, whose MAC covers the method, path, query,
    /// authority and `Attest-*` headers.
    ///
    /// Returns the request number, which [`Self::open_response`] needs, and the
    /// ciphertext.
    ///
    /// # Errors
    /// The session's own state errors.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_request(
        &self,
        method: &str,
        path: &str,
        query: Option<&str>,
        authority: &str,
        headers: &mut http::HeaderMap,
        body: &[u8],
        rtt0_salt: Option<[u8; 16]>,
    ) -> Result<(u64, Vec<u8>), SessionError> {
        use hmac::{KeyInit as _, Mac as _};

        let base_id = self.id().to_string();
        let value = http::HeaderValue::from_str(&base_id)
            .map_err(|e| SessionError::Ticket(e.to_string()))?;
        headers.insert(&*openhttpa_headers::HDR_ATTEST_BASE_ID, value);

        let (request, ciphertext) = self.seal_as(Side::Client, &request_aad(&base_id), body)?;

        let ahl = openhttpa_headers::canonicalize_ahl(method, path, query, authority, headers)
            .map_err(|e| SessionError::Ticket(e.to_string()))?;
        let mac = self.peek_keys(|keys| {
            let mut mac = hmac::Hmac::<sha2::Sha384>::new_from_slice(&keys.client_mac_key)
                .map_err(|_| SessionError::Aead)?;
            mac.update(&request.to_be_bytes());
            mac.update(&ahl);
            Ok::<_, SessionError>(mac.finalize().into_bytes())
        })??;
        headers.insert(
            &*openhttpa_headers::HDR_ATTEST_TICKET,
            openhttpa_headers::encode_attest_ticket(request, &mac, rtt0_salt),
        );
        Ok((request, ciphertext))
    }

    /// Server: check the `Attest-Ticket` of a trusted request against its method,
    /// path, query, authority and headers, use up the request number and return
    /// it. A request number is never accepted twice.
    ///
    /// `authority` is the `:authority` or `Host` the client sent.
    ///
    /// # Errors
    /// [`SessionError::Ticket`] if the ticket is missing, malformed or does not
    /// match the request, [`SessionError::Replay`] if it was used before, or the
    /// session's own state errors.
    pub fn accept_ticket(
        &self,
        method: &str,
        path: &str,
        query: Option<&str>,
        authority: &str,
        headers: &http::HeaderMap,
    ) -> Result<u64, SessionError> {
        use hmac::{KeyInit as _, Mac as _};

        // SEC-04: without an authority the MAC would not stop re-routing.
        if authority.is_empty() {
            return Err(SessionError::Ticket("no authority".to_owned()));
        }
        let ticket = openhttpa_headers::decode_attest_ticket(headers)
            .map_err(|e| SessionError::Ticket(e.to_string()))?;
        // SEC-01: the query is covered, so parameters can't be changed.
        let ahl = openhttpa_headers::canonicalize_ahl(method, path, query, authority, headers)
            .map_err(|e| SessionError::Ticket(e.to_string()))?;
        self.with_keys_for_trr(ticket.nonce, |keys, _| {
            let mut mac = hmac::Hmac::<sha2::Sha384>::new_from_slice(&keys.client_mac_key)
                .map_err(|_| SessionError::Aead)?;
            mac.update(&ticket.nonce.to_be_bytes());
            mac.update(&ahl);
            mac.verify_slice(&ticket.mac)
                .map_err(|_| SessionError::Ticket("MAC mismatch".to_owned()))
        })??;
        Ok(ticket.nonce)
    }

    /// Server: open the body of request number `request`.
    ///
    /// `request` comes from [`Self::accept_ticket`]; this does not check for
    /// replays.
    ///
    /// # Errors
    /// [`SessionError::Aead`] if the body is not authentic, or the session's
    /// own state errors.
    pub fn open_request(&self, request: u64, ciphertext: Vec<u8>) -> Result<Vec<u8>, SessionError> {
        let aad = request_aad(&self.id().to_string());
        self.open_as(Side::Server, request, &aad, ciphertext)
    }

    /// Server: seal the response to request number `request`. Returns the
    /// response counter, which the client needs, and the ciphertext.
    ///
    /// # Errors
    /// The session's own state errors.
    pub fn seal_response(
        &self,
        request: u64,
        plaintext: &[u8],
    ) -> Result<(u64, Vec<u8>), SessionError> {
        let aad = response_aad(&self.id().to_string(), request);
        self.seal_as(Side::Server, &aad, plaintext)
    }

    /// Client: open the response to request number `request`.
    ///
    /// # Errors
    /// [`SessionError::Aead`] if this is not the server's response to that
    /// request, or the session's own state errors.
    pub fn open_response(
        &self,
        request: u64,
        counter: u64,
        ciphertext: Vec<u8>,
    ) -> Result<Vec<u8>, SessionError> {
        let aad = response_aad(&self.id().to_string(), request);
        self.open_as(Side::Client, counter, &aad, ciphertext)
    }
}

/// State shared by both directions of a stream.
struct Chain {
    session: AttestSession,
    base_id: String,
    side: Side,
    request: u64,
    hash: [u8; 48],
}

impl Chain {
    fn new(session: AttestSession, side: Side, request: u64) -> Self {
        Self {
            base_id: session.id().to_string(),
            session,
            side,
            request,
            hash: [0; 48],
        }
    }

    fn aad(&self, last: bool) -> Vec<u8> {
        frame_aad(&self.base_id, self.request, &self.hash, last)
    }

    fn advance(&mut self, ciphertext: &[u8]) {
        let mut h = sha2::Sha384::new();
        h.update(self.hash);
        h.update(ciphertext);
        self.hash = h.finalize().into();
    }
}

/// Encrypts the stream that belongs to one request.
pub struct StreamSealer(Chain);

impl StreamSealer {
    #[must_use]
    pub fn new(session: AttestSession, side: Side, request: u64) -> Self {
        Self(Chain::new(session, side, request))
    }

    /// Encrypt one frame. The stream must end with a frame that has `last` set.
    ///
    /// # Errors
    /// The session's state errors, or [`SessionError::Frame`] for an oversized
    /// frame.
    pub fn seal(&mut self, plaintext: &[u8], last: bool) -> Result<Vec<u8>, SessionError> {
        let aad = self.0.aad(last);
        let (counter, ciphertext) = self.0.session.seal_as(self.0.side, &aad, &pad(plaintext))?;
        self.0.advance(&ciphertext);
        let frame = StreamFrame {
            counter,
            last,
            ciphertext,
        };
        Ok(frame.encode()?)
    }

    /// Seal a byte stream. How `chunks` is divided is not preserved, and the
    /// frames don't show it: they go out at fixed intervals ([`FRAME_INTERVAL`])
    /// with filler when there is no data, until the stream has ended and its
    /// duration is a full second. Only data beyond [`BULK_BYTES`] goes out at
    /// once.
    ///
    /// An error in `chunks` ends the stream without a last frame, which the other
    /// end sees as a truncated stream.
    pub fn seal_all<S, E>(
        self,
        chunks: S,
    ) -> impl futures::Stream<Item = Result<bytes::Bytes, std::io::Error>>
    where
        S: futures::Stream<Item = Result<bytes::Bytes, E>>,
        E: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let paced = Paced {
            sealer: self,
            chunks: Box::pin(chunks),
            waiting: bytes::BytesMut::new(),
            ticks: None,
            sent: 0,
            ended: false,
        };
        futures::stream::unfold(Some(paced), |paced| async move {
            let mut paced = paced?;
            let (item, last) = match paced.next_frame().await {
                Ok((frame, last)) => (Ok(frame.into()), last),
                Err(e) => (Err(e), true),
            };
            Some((item, (!last).then_some(paced)))
        })
    }
}

/// The state of [`StreamSealer::seal_all`].
struct Paced<S> {
    sealer: StreamSealer,
    chunks: std::pin::Pin<Box<S>>,
    waiting: bytes::BytesMut,
    /// Created on first use, which is inside the runtime.
    ticks: Option<tokio::time::Interval>,
    sent: u32,
    ended: bool,
}

impl<S, E> Paced<S>
where
    S: futures::Stream<Item = Result<bytes::Bytes, E>>,
    E: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    /// The next frame, and whether it is the last.
    async fn next_frame(&mut self) -> Result<(Vec<u8>, bool), std::io::Error> {
        use futures::StreamExt as _;
        let ticks = self.ticks.get_or_insert_with(|| {
            let mut ticks = tokio::time::interval(FRAME_INTERVAL);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticks
        });
        let last = loop {
            if self.waiting.len() >= BULK_BYTES {
                break false;
            }
            tokio::select! {
                biased;
                _ = ticks.tick() => {
                    self.sent = self.sent.wrapping_add(1);
                    break self.ended && self.sent.is_multiple_of(FRAMES_PER_BURST);
                }
                chunk = self.chunks.next(), if !self.ended => match chunk {
                    Some(Ok(chunk)) => self.waiting.extend_from_slice(&chunk),
                    Some(Err(e)) => return Err(std::io::Error::other(e)),
                    None => self.ended = true,
                },
            }
        };
        let data = self.waiting.split_to(self.waiting.len().min(BULK_BYTES));
        let frame = self.sealer.seal(&data, last);
        Ok((frame.map_err(std::io::Error::other)?, last))
    }
}

/// Decrypts the stream that belongs to one request.
pub struct StreamOpener {
    chain: Chain,
    decoder: FrameDecoder,
}

impl StreamOpener {
    #[must_use]
    pub fn new(session: AttestSession, side: Side, request: u64) -> Self {
        Self {
            chain: Chain::new(session, side, request),
            decoder: FrameDecoder::default(),
        }
    }

    fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, SessionError> {
        let Some(frame) = self.decoder.next_frame()? else {
            return Ok(None);
        };
        let aad = self.chain.aad(frame.last);
        // The stream ends if opening fails, so the chain may advance first.
        self.chain.advance(&frame.ciphertext);
        let chain = &self.chain;
        let padded = chain
            .session
            .open_as(chain.side, frame.counter, &aad, frame.ciphertext)?;
        Ok(Some(unpad(padded)?))
    }

    /// Decrypt `body`. The output ends with an error, once, if a frame is not
    /// authentic or the stream stops before its authenticated end.
    pub fn open_all<S, E>(
        self,
        body: S,
    ) -> impl futures::Stream<Item = Result<bytes::Bytes, std::io::Error>>
    where
        S: futures::Stream<Item = Result<bytes::Bytes, E>>,
        E: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        use futures::StreamExt as _;
        let state = Some((self, Box::pin(body)));
        futures::stream::unfold(state, |state| async move {
            let (mut opener, mut body) = state?;
            loop {
                match opener.next_chunk() {
                    // The closing frame is normally empty; don't pass that on.
                    Ok(Some(p)) if p.is_empty() => {}
                    Ok(Some(p)) => return Some((Ok(p.into()), Some((opener, body)))),
                    Ok(None) => match body.next().await {
                        Some(Ok(data)) => opener.decoder.push(&data),
                        Some(Err(e)) => return Some((Err(std::io::Error::other(e)), None)),
                        None => {
                            let end = opener.decoder.finish().err()?;
                            return Some((Err(std::io::Error::other(end)), None));
                        }
                    },
                    Err(e) => return Some((Err(std::io::Error::other(e)), None)),
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::StreamExt as _;
    use std::time::Duration;

    /// (time, length, last) of every frame: all that the network sees.
    async fn on_the_wire(chunks: Vec<(u64, &'static str)>) -> (Vec<(u128, usize, bool)>, Vec<u8>) {
        let session = super::super::tests::attested_session();
        let start = tokio::time::Instant::now();
        let source = futures::stream::iter(chunks).then(|(delay, text)| async move {
            tokio::time::sleep(Duration::from_millis(delay)).await;
            Ok::<_, std::io::Error>(bytes::Bytes::from_static(text.as_bytes()))
        });
        let sealed = StreamSealer::new(session.clone(), Side::Server, 1).seal_all(source);
        let frames: Vec<_> = sealed
            .map(|frame| (start.elapsed().as_millis(), frame.unwrap()))
            .collect()
            .await;
        let seen = frames
            .iter()
            .map(|(at, frame)| (*at, frame.len(), frame[0] & 0x80 != 0))
            .collect();
        let body =
            futures::stream::iter(frames.into_iter().map(|(_, f)| Ok::<_, std::io::Error>(f)));
        let text = StreamOpener::new(session, Side::Client, 1)
            .open_all(body)
            .map(|chunk| chunk.unwrap().to_vec())
            .concat()
            .await;
        (seen, text)
    }

    #[tokio::test(start_paused = true)]
    async fn streams_do_not_show_how_many_tokens_there_were_or_when() {
        let (few, text) = on_the_wire(vec![(700, "antidisestablishmentarianism")]).await;
        assert_eq!(text, b"antidisestablishmentarianism");
        let (many, text) = on_the_wire(vec![(13, "a"); 60]).await;
        assert_eq!(text, b"a".repeat(60));
        assert_eq!(few, many);
        assert_eq!(few.len(), 20);
        assert!(few.iter().enumerate().all(|(i, f)| f.0 == i as u128 * 50));
        assert_eq!(few.iter().filter(|f| f.2).count(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn bulk_data_is_not_slowed_down() {
        let megabyte: &'static str = Box::leak("x".repeat(1 << 20).into_boxed_str());
        let (seen, text) = on_the_wire(vec![(0, megabyte); 40]).await;
        assert_eq!(text.len(), 40 << 20);
        // At 64 KiB per interval this would take half a minute.
        assert!(seen.last().unwrap().0 < 1000);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failing_source_leaves_the_stream_without_a_last_frame() {
        let session = super::super::tests::attested_session();
        let source = futures::stream::iter([Ok(bytes::Bytes::from("a")), Err("broken")]);
        let sealed: Vec<_> = StreamSealer::new(session, Side::Server, 1)
            .seal_all(source)
            .collect()
            .await;
        let (end, frames) = sealed.split_last().unwrap();
        assert!(end.is_err());
        assert!(frames.iter().all(|f| f.as_ref().unwrap()[0] & 0x80 == 0));
    }
}
