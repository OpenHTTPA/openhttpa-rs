# ADR-007: Remove Encrypted Hello

**Status:** Accepted
**Date:** 2026-12-22
**Authors:** OpenHTTPA maintainers
**Replaces:** N/A
**Affects:** `openhttpa-crypto` (`hpke` module), `openhttpa-headers`, `openhttpa-proto`,
`openhttpa-server`, `API.md`, the IETF draft (-02).

---

## 1. Context

The draft defined `Attest-Encrypted-Hello` as hiding cipher suites, versions and routing identifiers
from observers. The implementation never did:

1. **No client support.** `OpenHttpaClient` never sent the header.
2. **No key distribution.** Nothing published the server's key, and nothing let a client authenticate
   it. An active attacker could substitute their own.
3. **Not hybrid.** It used ML-KEM-768 alone, while the rest of the protocol pairs it with a classical
   key exchange.
4. **Not bound to the request.** A sealed hello could be moved onto a different outer request.
5. **Inner headers were discarded.** The server continued on the plaintext outer ones.
6. **Cover traffic was recognizable.** The dummy response did not resemble a real handshake.

## 2. Decision

Remove the header, `EncryptedHelloPayload`, the `hpke` module, `with_hpke_key` and the draft text.

OpenHTTPA promises that application data and keys stay between the client and the TEE, even when the
TLS edge is not trusted. That does not depend on hiding the handshake, which carries only versions,
suite names, public key shares, nonces and attestation evidence.

- **Observers on the network path** already see none of it when an outer TLS 1.3 connection is used.
- **The TLS-terminating edge** (CDN, load balancer) sees it, and can already see the client's address
  and the server it is talking to. This is documented in `SECURITY.md`.

## 3. Rejected: Protect the Whole Handshake

Doing it properly needs a signed and rotating key config, a pinned server identity, a second hybrid
KEM, an outer and an inner hello, a sealed response, and new formal proofs. That is a second handshake
in front of the first, for data that is not secret. If a deployment ever needs it, a new ADR should
start from the TLS Encrypted ClientHello design instead of the code removed here.

## 4. Consequences

- **Breaking:** the server no longer answers cover-traffic probes. The header is ignored like any
  unknown header, so a request that has only this header fails for its missing handshake fields. See
  `encrypted_hello_is_not_a_handshake` in `tests/integration/tests/handshake_e2e.rs`.
- The transcript never covered the header, so transcript bytes, combiner and key schedule are
  unchanged.
- **Formal models:** `handshake.pv` and `handshake.spthy` never modeled Encrypted Hello. Reviewed; no
  change is needed.
