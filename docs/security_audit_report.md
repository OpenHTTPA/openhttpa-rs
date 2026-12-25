# Security Audit Report — OpenHTTPA v0.1.x

> **Status**: Production-Hardened (2026-11-25 Formal Audit Completed)  
> **Last Updated**: 2026-12-24  
> **Scope**: Full codebase, formal verification models, cryptographic primitives, FFI bindings, proxy modules, CI/CD, supply chain, and protocol specification

## Overview

This document tracks all security findings from internal and external audits of the
`openhttpa-rs` reference implementation. Each finding is assigned a unique ID and
severity level per the project's security taxonomy.

## Finding Classification

| Severity | Definition                                                       |
| :------- | :--------------------------------------------------------------- |
| **P0**   | Critical — immediate exploitation risk; blocks release           |
| **P1**   | High — exploitable under specific conditions; must fix before GA |
| **P2**   | Medium — defense-in-depth improvement; should fix before GA      |
| **P3**   | Low — informational; fix when convenient                         |

## Remediated Findings

### SA-01 — Hybrid Combiner IKM Injection Vulnerability (P1)

**Component**: `crates/openhttpa-crypto/src/key_exchange.rs`  
**Status**: ✅ FIXED  
**Description**: Variable-length public key fields concatenated without length prefixes,
violating the injective encoding requirement of `draft-ietf-tls-hybrid-design §3.2`.  
**Fix**: Added `encode_lengthed()` helper with 2-byte big-endian u16 length prefix for all
variable-length fields.  
**Regression Tests**: `encode_lengthed_format`, `hybrid_combiner_field_swap_changes_secret`

### SA-02 — HKDF Key Schedule RFC 5869 Violation (P0)

**Component**: `crates/openhttpa-crypto/src/hkdf.rs`  
**Status**: ✅ FIXED  
**Description**: The version label was placed in the HKDF-Extract salt position instead of
HKDF-Expand info, violating RFC 5869 §2.2.  
**Fix**: Moved to zero-byte salt with protocol-version-prefixed info strings. See
[ADR-001](adr/ADR-001-key-schedule-wire-break.md) for the full analysis.  
**Regression Tests**: `session_keys_known_answer_vector_v2_prefix`,
`new_schedule_differs_from_old_label_as_salt`

### SA-03 — Silent Client Quote Verification Bypass (P0)

**Component**: `crates/openhttpa-core/src/handshake.rs`  
**Status**: ✅ FIXED  
**Description**: When a `QuoteVerifier` was not configured but client quotes were submitted,
all quotes passed unconditionally — a silent mutual-attestation bypass.  
**Fix**: Returns `HandshakeError::AttestationRequired` when quotes are submitted but no
verifier is available.  
**Regression Test**: `client_quotes_without_verifier_rejected`

### Audit of 2026-12-24: negotiation, confidential AI and demo

Reviewed by hand: handshake and records, the LLM, MCP, oracle and agent crates, the demo, and the claims
in the documentation. Not a review by an independent third party.

| ID     | Severity | Finding                                                                                         | Status   |
| ------ | -------- | ----------------------------------------------------------------------------------------------- | -------- |
| AUD-18 | High     | The transcript left out the client's offer, so a client with several suites could be downgraded | ✅ Fixed |
| AUD-19 | High     | Stream and WebSocket frame lengths revealed token lengths                                       | ✅ Fixed |
| AUD-20 | High     | One V-AI proof matched several conversations; `require_provenance` did not exist                | ✅ Fixed |
| AUD-21 | Medium   | `chat_stream` hid unreadable events and server errors                                           | ✅ Fixed |
| AUD-22 | Medium   | The MCP client did not check which request a response answered                                  | ✅ Fixed |
| AUD-23 | High     | Oracle: DNS rebinding, and Azure's platform endpoint was reachable                              | ✅ Fixed |
| AUD-24 | High     | Demo: script injection between visitors, secrets in logs, made-up evidence                      | ✅ Fixed |
| AUD-25 | Medium   | An inference engine without a model answered with fixed text                                    | ✅ Fixed |
| AUD-26 | Medium   | Documents claimed Tamarin proofs that do not exist, and that quotes always cover model weights  | ✅ Fixed |

| AUD-27 | High | The evidence did not name the model that a server loaded | ✅ Fixed on TDX |
| AUD-28 | High | The agent server always returned a simulated quote labelled `tdx` | ✅ Fixed |
| AUD-29 | Medium | The number and timing of frames showed the number and timing of tokens | ✅ Fixed |
| AUD-30 | Medium | The Java and .NET bindings could not be built or tested as documented | ✅ Fixed |

AUD-18, AUD-19 and AUD-29 change the wire format ([ADR-009](adr/ADR-009-offer-binding-and-padding.md)).
Details are in the [changelog](../CHANGELOG.md). What remains:

- **AUD-27** ([ADR-010](adr/ADR-010-model-measurement.md)) covers Intel TDX. There is no equivalent for
  SEV-SNP or a vTPM yet. The operator has to keep the weights and the root file system out of the host's reach.
- **AUD-29** leaves visible when a reply starts, how many seconds it takes, the volume of bulk data, and when a
  browser sends a WebSocket message.

AUD-27 and AUD-28 were tested on 2026-12-24 on Google Cloud, on a TDX guest with an NVIDIA H100 in confidential
mode. The client accepted the measured model and refused another one. The agent server returned genuine TDX and
GPU quotes. All eight tests in `tests/integration/tests/{tee,gpu}_hardware.rs` passed.

## Open Findings

> [!NOTE]
> Additional findings from the 2026-06-22 formal audit are tracked in the
> implementation plan artifact and are being addressed in the v0.1.2 release cycle.

### CRYPTO-C03 — FIPS 140-3 Certification Status (P2)

**Component**: Documentation  
**Status**: ✅ FIXED (documentation). `OpenHTTPA` is still not FIPS 140-3 validated.  
**Description**: Documents mixed up NIST-standardized algorithms and FIPS-validated modules. The FIPS report
also claimed Level 3, self-tests and an integrity check that do not exist.  
**Fix**: The [FIPS status](nist/OPENHTTPA-FIPS-Compliance-Capability.md) lists which algorithms run in the
validated AWS-LC module and which don't. The README and the demo say the same.

### PROTO-H01 — Cipher Suite Negotiation Order (P1)

**Component**: `crates/openhttpa-core/src/handshake.rs`  
**Status**: ✅ FIXED  
**Description**: Cipher suite negotiation used client-preference ordering instead of
server-preference ordering as documented in the formal model.  
**Fix**: Changed to server-preference iteration.

### PQC-P256-01 — December 2026 P-256 Cryptographic Advisory & Silicon Root Mitigation (P1)

**Components**: `crates/openhttpa-crypto/src/{key_exchange,signature}.rs`, `crates/openhttpa-attestation/src/policy.rs`  
**Status**: ✅ FIXED  
**Description**: Following the December 2026 NSA/CISA/ONCD advisories on 256-bit elliptic curves,
legacy P-256 key-generation helpers remained undeprecated, and `SimplePolicy` lacked
enforcement controls for TEE platforms whose unmodifiable silicon roots still emit ECDSA P-256
(Intel TDX/SGX DCAP) versus ECDSA P-384 (AMD SEV-SNP, AWS Nitro, NVIDIA Hopper).  
**Fix**: Deprecated `EcdhePair::generate_p256` and `EcdsaKeyPair::generate_p256`; added
`classify_silicon_root_bits()`, `SimplePolicy::min_silicon_root_bits`, and
`SimplePolicy::require_composite_for_p256` with fail-closed semantics on missing/unknown hardware models.

### DOC-01-ENFORCE — Runtime All-Zero `ChallengeKey` Rejection (P1)

**Component**: `crates/openhttpa-server/src/handlers.rs`  
**Status**: ✅ FIXED  
**Description**: `ChallengeKey::new` and `ChallengeKey::rotate` previously accepted `[0u8; 32]`
without runtime enforcement.  
**Fix**: Added `ChallengeKey::generate()` (OS CSPRNG), `try_new()` / `try_rotate()` (rejecting
all-zero keys in all builds), and release-build fail-closed assertions in `new()` / `rotate()`.

---

_For the complete audit methodology and findings, see the formal audit artifact in the
project's issue tracker._
