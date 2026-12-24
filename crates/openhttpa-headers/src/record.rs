// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

//! AEAD associated data and stream framing for trusted messages (ADR-008).
//!
//! Every implementation (server, client, C and Wasm bindings) builds these
//! bytes here, so they cannot drift apart. The request number is the counter in
//! `Attest-Ticket`: unique within a session and covered by the ticket MAC.

use openhttpa_proto::AAD_PREFIX;

/// `Content-Type` of an encrypted stream.
pub const STREAM_CONTENT_TYPE: &str = "application/x-openhttpa-stream";

/// Largest ciphertext accepted in one stream frame.
pub const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024;

const FRAME_HEADER: usize = 4 + 8;
const LAST_BIT: u32 = 1 << 31;

/// Associated data of a request body.
#[must_use]
pub fn request_aad(base_id: &str) -> Vec<u8> {
    [AAD_PREFIX, base_id.as_bytes()].concat()
}

/// Associated data of the response to request number `request`.
///
/// Without the request number, a response held back by the network would open
/// as the answer to a later request.
#[must_use]
pub fn response_aad(base_id: &str, request: u64) -> Vec<u8> {
    [AAD_PREFIX, base_id.as_bytes(), &request.to_be_bytes()].concat()
}

/// Associated data of one stream frame, in either direction.
///
/// `prev_hash` chains the frames of a stream (all zeros for the first), and
/// `last` authenticates its end.
#[must_use]
pub fn frame_aad(base_id: &str, request: u64, prev_hash: &[u8; 48], last: bool) -> Vec<u8> {
    let mut aad = response_aad(base_id, request);
    aad.extend_from_slice(prev_hash);
    aad.push(u8::from(last));
    aad
}

/// One frame of an encrypted stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamFrame {
    /// AEAD counter of the frame.
    pub counter: u64,
    /// Whether this frame ends the stream. Only trustworthy once the frame has
    /// been opened with [`frame_aad`].
    pub last: bool,
    pub ciphertext: Vec<u8>,
}

/// Why a stream could not be read.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    #[error("stream frame of {0} bytes is over the limit of {MAX_FRAME_SIZE}")]
    TooLarge(usize),
    #[error("stream ended before its last frame")]
    Truncated,
    #[error("data after the last stream frame")]
    TrailingData,
}

impl StreamFrame {
    /// `last (1 bit) || length (31 bits) || counter (8 bytes) || ciphertext`.
    ///
    /// # Errors
    /// [`FrameError::TooLarge`] if the ciphertext is over [`MAX_FRAME_SIZE`].
    pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
        let too_large = FrameError::TooLarge(self.ciphertext.len());
        if self.ciphertext.len() > MAX_FRAME_SIZE {
            return Err(too_large);
        }
        let len = u32::try_from(self.ciphertext.len()).map_err(|_| too_large)?;
        let word = if self.last { len | LAST_BIT } else { len };
        let mut out = Vec::with_capacity(FRAME_HEADER + self.ciphertext.len());
        out.extend_from_slice(&word.to_be_bytes());
        out.extend_from_slice(&self.counter.to_be_bytes());
        out.extend_from_slice(&self.ciphertext);
        Ok(out)
    }
}

/// Splits received bytes into frames and refuses streams that stop early.
#[derive(Debug, Default)]
pub struct FrameDecoder {
    buffer: bytes::BytesMut,
    done: bool,
}

impl FrameDecoder {
    pub fn push(&mut self, data: &[u8]) {
        self.buffer.extend_from_slice(data);
    }

    /// The next complete frame, or `None` if more data is needed.
    ///
    /// # Errors
    /// [`FrameError::TooLarge`] or [`FrameError::TrailingData`].
    pub fn next_frame(&mut self) -> Result<Option<StreamFrame>, FrameError> {
        if self.done {
            return if self.buffer.is_empty() {
                Ok(None)
            } else {
                Err(FrameError::TrailingData)
            };
        }
        let Some((word, rest)) = self.buffer.split_first_chunk::<4>() else {
            return Ok(None);
        };
        let word = u32::from_be_bytes(*word);
        let last = word & LAST_BIT != 0;
        let len = (word & !LAST_BIT) as usize;
        if len > MAX_FRAME_SIZE {
            return Err(FrameError::TooLarge(len));
        }
        let Some((counter, rest)) = rest.split_first_chunk::<8>() else {
            return Ok(None);
        };
        let Some(ciphertext) = rest.get(..len) else {
            return Ok(None);
        };
        let frame = StreamFrame {
            counter: u64::from_be_bytes(*counter),
            last,
            ciphertext: ciphertext.to_vec(),
        };
        bytes::Buf::advance(&mut self.buffer, FRAME_HEADER + len);
        self.done = last;
        Ok(Some(frame))
    }

    /// Whether the last frame has been returned.
    #[must_use]
    pub const fn is_done(&self) -> bool {
        self.done
    }

    /// Call when the underlying stream ends.
    ///
    /// # Errors
    /// [`FrameError::Truncated`] unless the last frame has arrived.
    pub const fn finish(&self) -> Result<(), FrameError> {
        if self.done {
            Ok(())
        } else {
            Err(FrameError::Truncated)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0b0e4d5a-0000-4000-8000-000000000000";

    fn frame(counter: u64, last: bool, ciphertext: &[u8]) -> StreamFrame {
        StreamFrame {
            counter,
            last,
            ciphertext: ciphertext.to_vec(),
        }
    }

    /// ADR-008 is a wire break: no response or frame AAD equals the old one.
    #[test]
    fn new_aad_differs_from_the_unbound_aad() {
        let old = request_aad(ID);
        let old_frame = [old.as_slice(), &[0; 48]].concat();
        assert_ne!(response_aad(ID, 1), old);
        for last in [false, true] {
            assert_ne!(frame_aad(ID, 1, &[0; 48], last), old_frame);
        }
    }

    #[test]
    fn aad_depends_on_every_input() {
        assert_ne!(response_aad(ID, 1), response_aad(ID, 2));
        let base = frame_aad(ID, 1, &[0; 48], false);
        assert_ne!(base, frame_aad(ID, 2, &[0; 48], false));
        assert_ne!(base, frame_aad(ID, 1, &[1; 48], false));
        assert_ne!(base, frame_aad(ID, 1, &[0; 48], true));
    }

    #[test]
    fn frames_survive_any_split() {
        let frames = [frame(1, false, b"abc"), frame(2, true, b"")];
        let wire = [frames[0].encode().unwrap(), frames[1].encode().unwrap()].concat();
        for size in 1..=wire.len() {
            let mut d = FrameDecoder::default();
            let mut got = vec![];
            for part in wire.chunks(size) {
                d.push(part);
                while let Some(f) = d.next_frame().unwrap() {
                    got.push(f);
                }
            }
            assert_eq!(got, frames);
            assert_eq!(d.finish(), Ok(()));
        }
    }

    #[test]
    fn early_end_trailing_data_and_oversized_frames_are_errors() {
        let mut d = FrameDecoder::default();
        assert_eq!(d.finish(), Err(FrameError::Truncated));
        d.push(&frame(1, false, b"abc").encode().unwrap());
        d.next_frame().unwrap().unwrap();
        assert_eq!(d.finish(), Err(FrameError::Truncated));
        d.push(&frame(2, true, b"").encode().unwrap());
        d.next_frame().unwrap().unwrap();
        d.push(b"x");
        assert_eq!(d.next_frame(), Err(FrameError::TrailingData));

        let mut d = FrameDecoder::default();
        d.push(&(16 * 1024 * 1024 + 1_u32).to_be_bytes());
        assert!(matches!(d.next_frame(), Err(FrameError::TooLarge(_))));
    }
}
