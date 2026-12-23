# ADR-007: Encrypted Hello Must Protect the Whole Handshake or Be Removed

**Status:** Proposed
**Date:** 2026-12-22
**Authors:** OpenHTTPA maintainers
**Replaces:** N/A
**Affects (if accepted):** `openhttpa-crypto` (`hpke`), `openhttpa-headers`, `openhttpa-core`
(transcript), `openhttpa-server` (`aths_handler`, preflight), `openhttpa-client`, `API.md`, the IETF
draft, `formal/`.

---

## 1. Context

The draft defines `Attest-Encrypted-Hello` as hiding cipher suites, versions and routing identifiers
from observers. The implementation does not do this:

1. **No client support.** `OpenHttpaClient` never sends the header.
2. **No key distribution.** A server can hold an HPKE key (`with_hpke_key`), but nothing publishes
   the public half, and nothing would let a client authenticate it. An unauthenticated key gives no
   protection from an active attacker, who can substitute their own.
3. **Not hybrid.** `HpkeClient::seal` uses ML-KEM-768 alone. The rest of the protocol requires a
   classical component as well, so that a break in one KEM is not enough.
4. **Not bound to the request.** The AEAD uses empty associated data and the handshake transcript
   does not cover the header, so a sealed hello can be moved onto a different outer request.
5. **The response leaks.** The selected suite, version, key share and server quotes return in clear.
6. **Cover traffic is recognisable.** The reply has a zero `Attest-Random` and a dummy key share.

Since 2026-12-22 the server rejects an Encrypted Hello that carries inner headers, so nobody is
misled into relying on it. That is a safe stop, not a design.

The most sensitive handshake field is not the suite list. With mutual attestation it is the client's
quote, which can identify a specific machine.

## 2. Decision to Make

Who is the observer?

- **Only the network path.** An outer TLS 1.3 connection with a hybrid key exchange already hides
  every header. Encrypted Hello adds nothing, and Option B is the better choice.
- **Also the TLS-terminating edge** (CDN, load balancer, ingress). OpenHTTPA exists because that edge
  is not trusted, so this is consistent with the threat model. Only Option A addresses it.

## 3. Option A: Protect the Whole Handshake (recommended if the edge is an observer)

| Item             | Proposal                                                                                                                                 |
| ---------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| Key distribution | Preflight returns a key config: key id, X25519 key, ML-KEM-768 key, expiry; signed with the ML-DSA-65 identity key under its own context |
| Trust            | The client uses it only with a pinned server identity; without one it fails, with no fallback to a plaintext hello                       |
| KEM              | X25519 + ML-KEM-768 through the existing hybrid combiner, with a distinct label                                                          |
| Inner hello      | The complete `AtHS` header set. The server uses it **instead of** the outer headers and never merges the two                             |
| Outer hello      | `Attest-Encrypted-Hello`, `Attest-Challenge` and `Attest-Date` only; anything else is rejected                                           |
| Binding          | Outer fields and key id are AEAD associated data; the transcript covers the inner values and a hash of the sealed hello                  |
| Response         | Sealed under a second key derived from the same shared secret                                                                            |
| Padding          | Inner hello and response are padded to fixed sizes                                                                                       |
| Cover traffic    | Runs the same code path and returns a response of the same shape and size                                                                |

Costs and limits:

- The transcript changes when the feature is used. This is a wire break for that mode only, and needs
  regression vectors and updates to `handshake.pv` and `handshake.spthy`.
- The hello has no forward secrecy: whoever obtains the server's hello key can open recorded hellos
  until it is rotated and erased. Session traffic is unaffected.
- Quotes and post-quantum keys are large. Sizes must be measured against common proxy header limits
  first; the sealed hello may have to move to the request body.
- The path, IP addresses, timing, and the use of Encrypted Hello itself remain visible.

## 4. Option B: Remove It

Delete the header, `EncryptedHelloPayload`, the `hpke` module and the draft text, and document that
handshake metadata is visible to whoever terminates the outer TLS connection. This is a breaking
change for anyone sending cover-traffic probes, and leaves less code to audit.

## 5. Rejected: Merge Inner Headers into the Outer Ones

This is what the original code comment suggested. It leaves problems 2 to 6 in place, and lets
whoever controls the outer headers influence any field the inner hello omits.

## 6. Acceptance Criteria for Option A

- An altered outer field, a substituted key config, an expired key and a replayed hello each fail,
  with a test per case.
- A captured request and response contain no inner value, and cover traffic matches a real handshake
  in status, header names and sizes.
- ProVerif proves secrecy of the inner hello against an active attacker without the hello key, and
  the existing queries still hold.
