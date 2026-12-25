# ADR-009: Bind the Client's Offer, and Hide the Shape of Streams

**Status:** Accepted
**Date:** 2026-12-24
**Authors:** OpenHTTPA maintainers
**Replaces:** N/A
**Affects:** `openhttpa-headers` (`transcript`, `record`), `openhttpa-core` (`handshake`,
`session::trusted`), `openhttpa-server`, `openhttpa-client`, `openhttpa-grpc`, the Wasm binding,
`formal/handshake.pv`.

---

## 1. Context

1. **Downgrade (AUD-18).** The transcript covered the cipher suite and version the server chose, but
   not what the client had offered. Someone on the path could remove the hybrid suite from an offer.
   Both ends then agreed on the classical suite, and the quote and signature were valid. The client in
   this repository offers one suite and refuses any other, so it was not affected. A client that offers
   several, as the specification allows, was.
2. **Token lengths (AUD-19).** A language model streams one token per frame. AES-GCM keeps the length
   of its input, so the frame lengths were the token lengths. Published attacks reconstruct much of a
   reply from those. `PaddingConfig` existed in `openhttpa-proto`, but nothing used it.

3. **Token timing (AUD-29).** One frame per token also shows how many tokens there are and when each was
   ready. That depends on the text too, for example with speculative decoding or a prompt cache.

The transcript was also computed by three separate copies of the code: server, client and Wasm.

## 2. Decision

**Offer.** The transcript ends with one more field, 48 bytes without a length prefix:

```text
offer = SHA-384( lp(suites) || lp(versions) )
```

`suites` and `versions` are the offered tokens, in the client's order, joined with `,`. The server
hashes the tokens it received, including those it does not know. The JSON handshake has a fixed offer:
`X25519_ML_KEM768_AES256GCM_SHA384` and `openhttpa`.

`openhttpa_headers::transcript` is now the only implementation. All three ends call it.

**Padding.** The plaintext of every stream frame and WebSocket message is padded with `0x80` and then
zeros to the next multiple of 2048 bytes. A receiver removes the padding after authentication and
refuses a message that is not padded, or is padded by more than one block.

**Pacing.** A stream is a stream of bytes. Frames don't correspond to what the application wrote.

- The sender sends one frame every 50 ms, with whatever is waiting. If nothing is, it sends a filler frame:
  a normal frame whose plaintext is only padding.
- The stream goes on until its number of intervals is a multiple of 20, so it lasts full seconds.
- With 64 KiB waiting, the sender doesn't wait. Pacing bulk data would slow it down and hide nothing.
- `seal_stream` writes one JSON value per line, because frames no longer separate them.

**WebSockets** work the same way, with two differences. The plaintext of a frame is a list of messages,
each `kind (1 byte) || BE_u32(length) || payload`, and can be empty. An idle connection sends nothing. The
first message starts the clock, and it stops at a full second once a second has passed without messages.

The library paces everything that `openhttpa-server` and `openhttpa-client` stream, and what the server
sends on a WebSocket. The Wasm binding seals single messages and does not pace them.

## 3. Alternatives

- **A MAC over both hello messages**, as in the TLS `Finished` message. This needs another message. The
  quote and signature already cover the transcript, so adding the offer there is enough.
- **Leaving it to applications** to send tokens in batches. This was the first version of this decision. It
  leaves the leak in place for everyone who doesn't know about it.
- **A constant stream on idle WebSockets.** It would hide when messages are sent, at 40 kB/s for every open
  connection.
- **Configurable padding or pacing.** Two ends could then disagree, and a server could turn it off without the
  client noticing. One fixed size has neither problem.
- **Padding single JSON requests and responses.** They reveal the size of a whole message, not of each
  token, and rounding to 2 KiB would hide little. Applications that need this can pad the content.

## 4. Consequences

- **⚠️ Wire-incompatible.** Old and new ends compute different transcripts, so the handshake fails.
  Upgrade clients and servers together.
- Every frame is 2,076 bytes long, except in bulk data. A stream costs about 42 kB/s while it runs. A token
  waits up to 50 ms, and the end of a reply can come up to a second after its last token.
- Still visible: when a stream or a burst of messages starts, how many seconds it lasts, the volume of bulk
  data, and when a browser sends a message. The number of seconds still says roughly how long a reply is.

## 5. Verification

- `transcript::tests::removing_a_suite_from_the_offer_changes_the_transcript` shows that the old
  transcript was the same after stripping a suite, and that the new one differs from it.
- `formal/handshake.pv` lets the attacker change the offer, and has the query
  `event(client_negotiated(T, suite_classical))`. It is unreachable. Without the offer in the
  transcript, ProVerif finds the attack.
- `session::trusted::tests::streams_do_not_show_how_many_tokens_there_were_or_when` compares a reply of one
  long word with one of 60 tokens. Times, lengths and number of frames are identical.
- `websocket_frames_do_not_show_the_messages` does the same for one and seven messages on a WebSocket.
- `record::tests` cover padding, and `tests/web/streaming.spec.ts` checks the frames in a browser.
