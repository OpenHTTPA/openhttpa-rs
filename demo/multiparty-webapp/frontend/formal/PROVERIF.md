# ProVerif Verification: `OpenHTTPA` AtHS → TrR → 0-RTT

Verified with **ProVerif 2.05**. Reproduce with `make formal` (runs
[`check.sh`](check.sh), which fails unless every security query is proven
**and** every `sanity_*` reachability query is reachable).

## Audit note (VV-03, VV-04 — 2026-12-09)

The previous revision of this report was not backed by its model:

- `handshake.pv` was **vacuous** for the 1-RTT handshake. Its SVN values were
  fresh names on which the `svn_ge` equations never held, so neither role ever
  reached acceptance and the secrecy/agreement results were trivially "true".
  Adding reachability queries showed `server_accepts` and `client_accepts`
  unreachable.
- `replay_guard.pv` reported "cannot be proved" for both of its queries: the
  plain-nonce authenticity query is false (the attacker can send any nonce) and
  at-most-once acceptance cannot be expressed with ProVerif's monotonic
  abstraction.

Both models were rewritten; the results below are from the current files.

## `handshake.pv`

Follows `openhttpa-core::handshake` and `openhttpa-client`: hybrid X25519 +
ML-KEM-768 IKM, transcript-bound TEE quote (`H(srv_prefix, T)` in report data),
ML-DSA-65 transcript signature under the `hs-server-transcript` context
(ADR-005), counter-based AEAD nonces, a ticket MAC over the request number and
AHL, responses, streams and WebSocket keys bound to that number (ADR-008), a
resumption ticket issued inside TrR, and a 0-RTT flight keyed by `KDF0(rms, salt)` (ADR-006).

**Adversary.** Phase 0: active Dolev-Yao attacker that can also run its own
workload on genuine hardware (hardware-signed quotes over any report data for
measurement `meas_evil`) and obtain identity-key signatures under any other
context. Phase 1 ("harvest now, decrypt later"): every X25519 exponent and the
ECDSA hardware key are revealed (quantum break), and so is the long-term ML-DSA
identity key. ML-KEM decapsulation keys are ephemeral and never revealed; the
ticket key is not revealed (0-RTT has no forward secrecy w.r.t. it, as in TLS
1.3).

| Query                                                                                                                                 | Result           |
| ------------------------------------------------------------------------------------------------------------------------------------- | ---------------- |
| `attacker(req_secret) phase 1`                                                                                                        | not derivable ✅ |
| `attacker(resp_secret) phase 1`                                                                                                       | not derivable ✅ |
| `attacker(rtt0_secret) phase 1`                                                                                                       | not derivable ✅ |
| `inj-event(client_accepts(T)) ==> inj-event(server_sent(T))`                                                                          | true ✅          |
| `event(client_negotiated(T, suite_classical))`, with the attacker free to change the offer (ADR-009)                                  | unreachable ✅   |
| `attacker(stream_secret) phase 1`, `attacker(ws_secret) phase 1`                                                                      | not derivable ✅ |
| `event(server_recv(T,n,ahl,m)) ==> event(client_sent(T,n,ahl,m))`                                                                     | true ✅          |
| `event(client_recv(T,n,m)) ==> event(server_resp(T,n,m))`                                                                             | true ✅          |
| `event(client_stream(T,n,m1,m2)) ==> event(server_stream(T,n,m1,m2))`                                                                 | true ✅          |
| `event(client_ws(T,n,m)) ==> event(server_ws(T,n,m))`                                                                                 | true ✅          |
| `event(server_accepts_client(cr)) ==> event(client_started(cr))`                                                                      | true ✅          |
| `event(server_accepts_rtt0(s,k)) ==> event(client_sends_rtt0(s,k))`                                                                   | true ✅          |
| `sanity_client_accepts`, `sanity_server_recv`, `sanity_client_recv`, `sanity_server_rtt0`, `sanity_client_stream`, `sanity_client_ws` | reachable ✅     |

**Sensitivity check.** Removing the client's measurement and ML-DSA checks
makes both the injective agreement and `req_secret` secrecy fail (the
attacker's `meas_evil` workload is accepted), so the proofs depend on those
checks. Leaving the request number out of the response AAD, as before ADR-008,
makes the `client_recv` query and `resp_secret` secrecy fail. Leaving out the
ticket MAC makes the `server_recv` query fail.

**Not claimed.** At-most-once acceptance of a 0-RTT ticket or a request number
(single use is enforced by the replay guard). AES-GCM nonce reuse: the model's
AEAD is ideal, so it can't show what separate WebSocket keys prevent.
The two hybrid suites (X25519 + ML-KEM-768 and P-384 + ML-KEM-1024) are one
ideal hybrid KEM in the model. Downgrade (former FV-01) is a query since
ADR-009: a client offers a strong and a weak suite, and the attacker may change
the offer. Without the offer in `T`, ProVerif finds the attack.

## `replay_guard.pv`

| Query                                                            | Result           |
| ---------------------------------------------------------------- | ---------------- |
| `attacker(k)` (session MAC key)                                  | not derivable ✅ |
| `event(nonce_accepted(sid,n)) ==> event(nonce_generated(sid,n))` | true ✅          |

At-most-once acceptance across Bloom-filter rotation is verified against the
implementation instead (`openhttpa-server` `middleware::tests`, VV-01), see the
model header.
