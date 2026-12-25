# ADR-006: 0-RTT Flights Use Salted Fresh Keys, Fresh Counters and Their Own AtbId

**Status:** Accepted
**Date:** 2026-12-09
**Authors:** OpenHTTPA maintainers (V&V audit VV-08)
**Replaces:** N/A
**Affects:** `openhttpa-core` (`DurableSessionState::begin_rtt0`, `rtt0_atb_id`), `openhttpa-server`
(`Rtt0ResumptionMiddleware`, `AtbRegistry`), `openhttpa-client` (`trusted_request_0rtt`),
`openhttpa-proto` (`AtbId::from_bytes`), `formal/handshake.pv`.

---

## 1. Context

A resumption ticket seals a `DurableSessionState` snapshot (keys, counters, replay window) under the
server's ticket key. The 2026-12-09 V&V audit found that the 0-RTT path was unsafe and had never
been exercised end to end:

1. **AES-GCM nonce reuse (server).** `Rtt0ResumptionMiddleware` derived fresh keys only when the
   `Attest-Ticket` header carried a salt. Without one it restored the snapshot's _original_ keys
   together with its counters. The snapshot is taken before later messages of the live session are
   sealed (e.g. the very response that carries the ticket), so those `(key, iv ⊕ counter)` pairs had
   already been used: restoring them reuses AES-GCM nonces, which breaks confidentiality and lets
   the GHASH key be recovered.
2. **Keys derivable from public data (client).** `HttpaClient::trusted_request_0rtt` derived its
   keys from `SHA-384(ticket)`. The ticket travels in clear in `Attest-Ticket-Resumption`, so anyone
   who saw it could decrypt the flight. It also sent neither the ticket nor the salt, so it could not
   interoperate with the server.
3. **Live-session clobbering.** The restored session was inserted under the _parent_ `AtbId`,
   replacing a still-live 1-RTT session, and `AtbRegistry::insert` counted every replacement as a new
   live session, so repeated resumptions leaked capacity until the registry reported "full".

## 2. Decision

A 0-RTT flight is a new session derived from the ticket, identical on both peers:

| Item          | Value                                                                                                     |
| ------------- | --------------------------------------------------------------------------------------------------------- |
| Salt          | 16 fresh random bytes chosen by the client; **mandatory** (`Attest-Ticket` mode `0x01`)                   |
| Keys          | `SessionKeys::derive_0rtt(resumption_master_secret, salt)` (unchanged labels, `openhttpa_v2_0rtt` prefix) |
| Counters      | client and server counters restart at **1**; replay window empty                                          |
| `AtbId`       | `AtbId::from_bytes(SHA-384("openhttpa 0rtt atb" ‖ parent_uuid ‖ salt)[..16])`                             |
| Ticket header | `Attest-Ticket-Resumption: hex(ticket)` (part of the AHL MAC like every `Attest-*` header)                |
| Single use    | the server's replay guard keys each ticket by `(parent AtbId, SHA-256(ticket)[..8])`                      |

The server rejects a ticket without a salt with `401` before consuming it. Both peers obtain the
flight state from one function, `DurableSessionState::begin_rtt0`, so the derivation has a single
owner. The client uses its own `resumption_master_secret` from the 1-RTT session in which the ticket
was issued; the ticket stays opaque to it.

## 3. Consequences

- **⚠️ Wire-incompatible for 0-RTT.** Salt-less 0-RTT flights are refused; 0-RTT AEAD nonces restart
  at counter 1 under the fresh keys; the flight is addressed by its derived `AtbId`. 1-RTT AtHS and
  TrR are unchanged. The previous client could not complete a 0-RTT flight at all, so no working
  deployment depends on the old behaviour.
- Nonce reuse is impossible: every flight has keys unique to its salt.
- A resumed flight never replaces its parent session, and re-inserting an `AtbId` no longer consumes
  registry capacity.
- `trusted_request_0rtt` takes the parent `AttestSession`, refuses tickets that are not 0-RTT
  eligible and refuses unsafe methods before anything is sealed or sent.

## 4. Verification

- `openhttpa-core` `session::tests::begin_rtt0_derives_fresh_state_and_distinct_id` — fresh keys
  differ from the ticket's, counters are 1, the window is empty, the id is deterministic per salt
  and distinct across salts (regression: old output differs from new).
- `openhttpa-server` `atb_registry::tests::reinsert_same_id_does_not_leak_capacity`.
- `tests/integration/tests/rtt0_e2e.rs` — AtHS → ticket inside TrR → 0-RTT flight decrypted end to
  end; the parent session keeps working; replay refused; unsafe method refused; salt-less ticket
  refused with `401`.
- `formal/handshake.pv` models the ticket, the salted `KDF0` and the 0-RTT flight: secrecy of 0-RTT
  data (with long-term keys compromised later) and origin authentication are proven, and the flight
  is reachable (`sanity_server_rtt0`).
