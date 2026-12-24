# ADR-008: Bind Responses, Streams and WebSockets to Their Request

**Status:** Accepted
**Date:** 2026-12-23
**Authors:** OpenHTTPA maintainers
**Replaces:** N/A
**Affects:** `openhttpa-headers` (`record`), `openhttpa-core` (`session::trusted`, `session::ticket`),
`openhttpa-server`, `openhttpa-client`, `openhttpa-ingress`, the C, Go and Wasm bindings, the Caddy
module, `formal/handshake.pv`.

---

## 1. Context

An audit of the messages after the handshake found that someone on the network path could change what
a session means without breaking any cryptography:

1. **Swapped responses.** A response was authenticated with the session id only. A response that was
   held back opened as the answer to a later request.
2. **Truncated streams.** Frames were chained, but nothing marked the last one. Cutting a stream
   between two frames looked like a normal end.
3. **Requests without a ticket.** Streamed requests, the ingress, the C and Go bindings and the Caddy
   module accepted the session id without checking the ticket MAC, so method, path and query were not
   authenticated.
4. **WebSockets.** Knowing a session id was enough to open one. The client could choose the salt of
   the connection keys, so an attacker could repeat it and cause AES-GCM nonce reuse or replay a
   recorded connection.
5. **Resumption tickets.** The nonce counter of the ticket key was saved only on rotation. After a
   restart the server used the same nonces again under the same key.

## 2. Decision

The **request number** is the counter in `Attest-Ticket`. It is unique in a session, and the ticket
MAC covers it together with the method, path, query, authority and `Attest-*` headers. Everything that
belongs to a request is bound to its number.

| Item              | Value                                                                                         |
| ----------------- | --------------------------------------------------------------------------------------------- |
| Request AAD       | `"openhttpa:" ‖ base_id` (unchanged)                                                          |
| Response AAD      | `"openhttpa:" ‖ base_id ‖ BE_u64(request)`                                                    |
| Stream frame AAD  | response AAD `‖ chain ‖ last`, in both directions                                             |
| `chain`           | 48 zero bytes for the first frame, then `SHA-384(chain ‖ ciphertext)`                         |
| Stream frame      | `last (1 bit) ‖ length (31 bits) ‖ BE_u64(counter) ‖ ciphertext`                              |
| Response body     | `{"nonce": <server counter>, "ciphertext": "<hex>"}`                                          |
| WebSocket keys    | `HKDF-SHA384(salt = BE_u64(request), ikm = master_secret)`, labels `openhttpa_v2_ws_*`        |
| WebSocket frames  | counters are consecutive from 1 in each direction                                             |
| Resumption ticket | `salt[32] ‖ AES-256-GCM(HKDF-SHA384(salt, ticket_key, "openhttpa session ticket v2"), state)` |

Every trusted request needs a ticket, including streamed requests and WebSocket upgrades. A stream
always ends with a frame that has `last` set, even if it is empty. A receiver reports an error if a
stream stops earlier or continues afterwards.

Browsers can't set headers on a WebSocket. They offer the subprotocols `openhttpa` and
`openhttpa.ticket.<base_id>.<ticket>`, with the ticket in unpadded base64url, and the server selects
`openhttpa`. `Attest-WS-Salt` and the `atb-id` query parameter are gone.

`openhttpa_headers::record` builds these bytes for every implementation in this repository.

## 3. Alternatives

- **Send `Attest-Binder`.** The response trailer was specified but never sent. Browsers can't read
  trailers, and a second MAC adds nothing that the AEAD can't do.
- **Use the request counter as the response nonce.** This saves a field, but one request can have
  many response frames.

## 4. Consequences

- **⚠️ Wire-incompatible.** Clients and servers must be upgraded together. The handshake, transcript
  and key schedule are unchanged.
- Resumption tickets issued before the upgrade are refused, and clients fall back to a full handshake.
  Ticket key files can still be read.
- Closing a WebSocket is not authenticated. An application that must notice a missing end has to send
  a final message.

## 5. Verification

- `openhttpa-headers` `record::tests::new_aad_differs_from_the_unbound_aad`: old and new bytes differ.
- `tests/integration/tests/trusted_messages_e2e.rs`: swapped responses, cut streams, replayed or
  missing tickets and the WebSocket attacks are refused.
- `formal/handshake.pv` proves that a request is accepted only with its own number and target, a
  response only for its request, and a stream only as a whole. With the old response AAD the
  corresponding query is false.
