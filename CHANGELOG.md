# CHANGELOG

All notable changes to `openhttpa-rs` are documented here.

This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) and
[Conventional Commits](https://www.conventionalcommits.org/).

---

## [Unreleased]

### Security

- **⚠️ BREAKING: the handshake covers what the client offered (AUD-18, ADR-009).** Someone on the network
  path could remove the hybrid post-quantum suite from an offer, and both ends agreed on a classical one.
  The client in this repository offers a single suite and was not affected. Upgrade clients and servers
  together. `AtHsRequest` has a new field, `client_offer`.
- **⚠️ BREAKING: streams and WebSockets no longer show the length, number or timing of tokens (AUD-19, AUD-29,
  ADR-009).** Frames are padded to 2 KiB and leave every 50 ms, with filler when there is no data.
  - A stream now carries bytes. Frames don't match what the application wrote. `seal_stream` writes one JSON
    value per line.
  - A WebSocket frame holds a list of messages, so `openhttpa_unseal_ws` returns an array.
  - `AttestWsSession::send_*` queue a message. Success no longer means that it was sent.
  - The unused `PaddingConfig` is gone.
- **Evidence can name the model (AUD-27, ADR-010).** `openhttpa_tee::tdx::measure_model` measures the weights
  into a TDX register, and `TdxPolicy::with_model` makes a client refuse any other model. Tested on TDX with an
  NVIDIA H100.
- **⚠️ BREAKING: the agent server returns the quotes of its hardware (AUD-28).** `getAgentAttestation` always
  returned a simulated quote labelled `tdx`. It now returns a list of `quotes`, and `simulated`. Simulated quotes
  need a debug build and `OPENHTTPA_ALLOW_MOCK_HARDWARE=1`.
- **V-AI proofs are bound to one conversation (AUD-20).** Messages were hashed without separators, so a
  proof for one conversation also matched others. Servers must now hash with
  `ConfidentialLlmClient::compute_vai_hashes`. `require_provenance` was documented but did not exist; now
  it does, and refuses replies without a proof.
- **`chat_stream` no longer hides errors (AUD-21).** It skipped events it could not read, lost events that
  were split over two chunks, and ended normally when the server reported an error.
- **The MCP client checks that a response answers its request (AUD-22)**, and no longer reads an empty
  response as an empty tool list.
- **The oracle connects only to addresses it has checked (AUD-23).** It resolved a name twice, so DNS
  rebinding could reach internal services. Azure's platform endpoint, multicast and NAT64 forms of private
  addresses are refused too.
- **Demo: script injection, logged secrets and made-up evidence (AUD-24).** Chat messages from other visitors were
  inserted as HTML, which allowed script injection. The server logged submitted values and messages, and
  returned a constant as evidence for the sum. The page called simulated evidence "Verified". The content
  security policy no longer allows inline scripts.
- **`openhttpa_llm::enclave_inference` is removed (AUD-25).** It had no model and answered with fixed text.
- **Corrected claims (AUD-26).** The README and reports said that Tamarin proved the protocol, when it had
  no result. The LLM documentation said that a quote always covers the model weights.
- **Corrected FIPS claims (CRYPTO-C03).** The FIPS report claimed Level 3, self-tests and an integrity check that
  do not exist. It now lists what runs in a validated module and what doesn't.
- **Tamarin proves the handshake.** ML-KEM was modelled as a Diffie-Hellman exchange, and no lemma ever
  finished. It is now modelled as a KEM, and all six lemmas are verified.
- **⚠️ BREAKING: responses, streams and WebSockets are bound to their request (AUD-01, ADR-008).**
  Upgrade clients and servers together. The handshake is unchanged. Someone on the network path could:
  - hold back a response and deliver it as the answer to a later request;
  - cut a stream between two frames without anyone noticing;
  - change the method, path or query of a streamed request, or of any request to the ingress, the C and
    Go bindings or the Caddy module, because they never checked the ticket;
  - open a WebSocket with just a session id, and repeat the connection salt to force AES-GCM nonce
    reuse or replay an old connection. `Attest-WS-Salt` is gone.
- **Resumption tickets no longer reuse nonces after a restart (AUD-02).** The counter was saved only on
  rotation. Each ticket now has its own key. Old tickets are refused and clients do a full handshake.
- **⚠️ BREAKING: Azure MAA and Intel Trust Authority verifiers rewritten (AUD-03).** They could not
  parse the services' real signing keys, looked for claims under wrong names, and accepted a token that
  did not mention debug mode. They now check the session binding, debug flag, measurement and TCB
  status, and nothing passes until you list the measurements you trust. `new` is now `try_new`.
- **0-RTT tickets are used up only after the request is authenticated (AUD-04).** Anyone who saw a
  ticket could invalidate it.
- **State files fail closed (AUD-05).** A damaged `FileReplayGuard` or `FileNonceSequence` file, or a
  nonce file deleted while in use, restarted the count. All three are errors now, and
  `FileReplayGuard::new` returns a `Result`.
- **JSON handshakes return the server's evidence (AUD-06).** The C library, ingress and nginx module
  left out the TEE quote, so their clients had nothing to verify.
- **nginx and Caddy modules (AUD-07).** nginx used request memory from another thread. Caddy sent
  plaintext if a backend flushed or hijacked the connection, ignored unknown options, and sealed
  oversized responses cut short. The Envoy filter let clients set `X-OpenHTTPA-Proxied` themselves.
- **Federation manifests (AUD-08).** An older signed manifest can no longer replace a newer one, a
  quorum of zero trusts nothing, and an unknown debug status counts as debug.
- **A malicious server could crash the client** with an absurd `Attest-Expires` value (AUD-09).
- **⚠️ BREAKING: removed `with_bypass` from the LLM client (AUD-11).** It was documented as test-only,
  but it was public in release builds and sent prompts unencrypted to `127.0.0.1:8080`.
- **Provenance is labelled as what it is (AUD-10).** `Attest-Provenance` entries were documented as
  signed, but nothing signs or checks them. Admission policies now see them as
  `unverified_provenance`. **Rego policies that read `input.provenance` must be changed.**
- **⚠️ BREAKING: removed `openhttpa-contract`.** `OpenHttpaOracleVerifier.sol` checked only field
  lengths and a prefix, never the quote or the ZK receipt, then returned `true`, so anyone could forge
  a verified payload. On-chain verification is now out of scope. **Stop relying on any deployed copy.**
- **Client attestation works with real hardware.** The server passed client quotes to the verifier
  without their report data, so every TDX, SEV-SNP and MAA verifier refused them. Mock verifiers
  don't check it, which hid the problem. The server now fills it in from its own transcript.
- **⚠️ BREAKING: NVIDIA GPU attestation is real now.** Release builds of `NvidiaGpuTeeProvider`
  needed an outside agent that we never shipped, and `NvidiaRemoteVerifier` spoke an old API at an old
  address, so no real GPU could pass. The provider now reads evidence from the NVIDIA driver, and the
  verifier uses NVIDIA's current service. Tested on an H100 in a GCP TDX guest. `NvidiaGpuEvidence`
  has new fields, `NvidiaRemoteVerifier::new` takes no arguments, and `NvidiaGpuVerifier`, which could
  only check mock quotes, is gone.
- **A GPU quote alone is never enough.** Clients and servers refuse a quote set without a CPU TEE quote,
  and `detect_best_provider` no longer prefers a GPU over the CPU TEE.
- **Clients can require server quote types.** Without `required_server_quote_types`, a server could leave
  out its GPU quote and still be accepted on the CPU quote.
- **TDX quotes contain the requested report data.** The provider passed hex to a library that expects
  base64, so quotes were bound to other bytes and verification failed. It now uses the kernel's
  `configfs-tsm` interface, which needs Linux 6.7 or later, and the `tdx_attest` dependency is gone.
  `TdxTeeProvider::derive_key` always reports that TDX has no sealing key.
- **⚠️ BREAKING: ZK proofs are not accepted as TEE evidence.** The guest committed
  `is_valid = true` without verifying the quote, discarded its one signature check, and took the
  DCAP root certificate and TCB data from the prover. A journal layout mismatch happened to stop
  such proofs from decoding. The guest now commits `is_valid = false`, the layouts match, the
  unsound verifier code is gone, and `ZkVerifier` reports why it rejects. The guest image ID changes.
- `ZkVerifier` ignores `RISC0_DEV_MODE`, which makes fake receipts verify, in release builds.
- **⚠️ BREAKING: only implemented cipher suites are negotiated.** The handshake always ran
  X25519 + ML-KEM-768, but the server also negotiated `P384_ML_KEM1024_AES256GCM_SHA384` by
  default, and any suite it was configured with, recording a suite the session did not use.
  `P384_ML_KEM1024_AES256GCM_SHA384` now runs P-384 + ML-KEM-1024 (see Added). Classical suites
  have no key exchange here: `CipherSuite::preferred_list` omits them, `AtHsExecutor` drops them
  with an error log, and preflight advertises exactly what the executor accepts (it used to
  advertise the classical `X25519_AES256GCM_SHA384`). Clients that offer only classical suites, or
  that offer the P-384 suite with an X25519 key share, are refused. Transcript layout, combiner
  and key schedule are unchanged, and so is the default suite.
- **⚠️ BREAKING (ADR-007): removed Encrypted Hello.** It never hid anything: no client sent it, its key
  could not be authenticated, and the server discarded the inner headers. `Attest-Encrypted-Hello`,
  `EncryptedHelloPayload`, `openhttpa_crypto::hpke` and `with_hpke_key` are gone. Transcript and key
  schedule are unchanged. The docs now say who can see handshake metadata.
- **⚠️ BREAKING: removed `TpmVerifier`.** It fetched the key that signs a quote from a URL named in
  that quote and never authenticated the key. No provider could produce such quotes. A `Tpm` quote
  now has no verifier and is refused.
- `openhttpa-ingress` is documented as an experimental skeleton. Its handshake response carries
  neither the server's key share nor its evidence, so no client can complete a session with it.
- The release workflow runs only for version tags. It ran for every tag starting with `v`, so pushing
  an audit tag such as `vv-2026-12-22` would have published packages.
- Updated Next.js to 16.5.3 in the agent demo; 16.4.0 had critical remote code execution
  advisories (GHSA-2464-fhr4-w9xw, GHSA-673q-mjm6-r5xr).
- Updated `ark-crypto-primitives` to 0.5.1 (RUSTSEC-2026-0664, reached through `risc0-groth16`).
- **Formal V&V audit 2026-12-09 (VV-01 … VV-08):**
  - **⚠️ BREAKING (ADR-006, VV-08): 0-RTT flights use salted fresh keys, fresh counters and their
    own `AtbId`.** `Rtt0ResumptionMiddleware` restored a ticket's original keys and counters when no
    salt was sent, reusing AES-GCM nonces already used by the live session; it now requires the
    salt and both peers derive the flight via `DurableSessionState::begin_rtt0`.
    `HttpaClient::trusted_request_0rtt` derived its keys from `SHA-384(ticket)` (public) and could
    not interoperate; it now takes the parent session, uses its resumption master secret, sends the
    ticket and salt, and refuses unsafe methods. Tickets are single-use by ticket digest.
  - **VV-01**: `LocalReplayGuard::check_and_accept` checked the overlap and active Bloom filters
    under separate locks, so a replay racing `rotate()` could be accepted twice; both filters now sit
    behind one lock. `accept()` inserted the bare nonce while `check()` looked up `key ‖ 0x00 ‖ nonce`,
    so nonces committed via `accept()` were never detected; all operations share one encoder.
  - **VV-02**: the rotation guidance ("every `ttl / 2`") re-opened the replay window for still-valid
    tickets; the interval must be at least the ticket lifetime (documented on `LocalReplayGuard`).
  - **VV-05**: `AtbRegistry::insert` counted the replacement of an existing `AtbId` as a new live
    session, leaking capacity until the registry reported "full".
  - **VV-06**: the client accepted an `Attest-Random` shorter than 32 bytes (padding with zeros) and
    did not check that the server's selected suite and version were among those offered.
  - **VV-03 / VV-04**: `formal/handshake.pv` was vacuous (no role ever reached acceptance) and
    `formal/replay_guard.pv` could not prove its queries. Both were rewritten; `handshake.pv` now
    covers AtHS, TrR, ticket issuance and 0-RTT against a harvest-now-decrypt-later quantum
    adversary, and `formal/check.sh` (used by `make formal`) fails unless every security query is
    proven and every `sanity_*` reachability query is reachable.
  - **VV-07**: `formal/handshake.spthy`'s `Perfect_Forward_Secrecy` lemma was weaker than secrecy
    and `Mutual_Authentication` was false as stated; both are replaced by standard statements.
    `formal/TAMARIN.md` no longer reports unreproduced results.
  - **VV-10 (dependencies)**: `serde_json` 1.0.157 (RUSTSEC-2026-0649/0650/0659), `url` 2.5.9
    (RUSTSEC-2026-0592), un-yanked `serde` 1.0.230 and `pin-project-lite` 0.2.19, `postcard` 1.2.0;
    `openhttpa-llm` moves to `candle-core` 0.11.1, which drops the vulnerable `zip` 7 (RUSTSEC-2026-0367,
    -0368, -0369, -0429, -0545, -0546, -0547, -0548). Advisories with no semver-compatible fix
    (`crypto-bigint` 0.5, `curve25519-dalek` 4 AVX-512, `ruzstd` 0.7) and the unmaintained
    `chrono`/`chrono-tz`/`unsafe-libyaml` (via `regorus`) are triaged with reasons in
    `deny.toml` and `.cargo/audit.toml`; `cargo audit` and `cargo deny check` pass.

- **Comprehensive Production-Readiness Security Audit (AUD-01 through AUD-17)**:
  - **Fail-closed attestation & TEE**: `TpmVerifier` now enforces `qudd == report_data` and fails closed on signature errors; `TpmTeeAdapter` fails closed until real `tss-esapi` quoting is wired; `FederatedVerifier` verifies ML-DSA-65 signatures over canonical manifest bytes, deduplicates quorum validators, and forbids `InsecureSkipSignatureCheck` in release builds; `MockTeeProvider` hardware guard now covers `QuoteType::AwsNitro`; `VerificationResult::reject_debug_builds` checks composite `secondary` quotes recursively; `verify_signed_eat` enforces `claims.exp`.
  - **Cryptographic & replay hardening**: `OpenHttpaServerBuilder::new()` generates a CSPRNG default challenge HMAC key instead of `[0u8; 32]`; `NonceManager::next_send_nonce` uses an overflow-checked CAS loop; `FileNonceStorage` adds mutex serialization, `sync_all()`, and fail-closed `load()`; `AttestSession::with_keys_for_trr` defers `StrictMonotonic` state commit until after authentication; `Rtt0ResumptionMiddleware` returns `401`/`425` immediately on invalid/replayed tickets and scopes `LocalReplayGuard` keys by `atb_id`; `ReplayGuard` fixes 32-bit truncation; `hpke` and `ticket` buffers are zeroized; `SessionKeyMaterial` redacts `Debug` output; `OpenHttpaClientBuilder` defaults `strict_attestation` to `true`.
  - **Services, FFI, DoS & supply chain**: Hardened `openhttpa-oracle` SSRF (no redirects, DNS IP validation, IPv4-mapped IPv6 checks, 10 MiB response cap), `openhttpa-zk` (fail-closed release verification without `zk` feature, 4 MiB bincode cap), `openhttpa-agent-server` (release posture/auth fail-closed), `openhttpa-fabric` (enclave-scoped AIQL cache key, full-delta quote binding), `openhttpa-server` (dynamic Rego inputs, bounded WS/rate-limiter/stream), `openhttpa-client` (16 MiB stream frame cap), `openhttpa-transport` (default timeouts), `openhttpa-llm` (no raw prompt logging), `openhttpa-telemetry` (no panics in tracing layer), `bindings/{c,java,python,nodejs}` (null checks, `catch_unwind`, `.try_build()`), `modules/{nginx,caddy}` (saved body filter chain, bounds checks, hex-decoded decrypt), `.github/workflows/{ci,release}.yml` (fork-PR self-hosted guard, env var casing), `docs/ietf/draft-openhttpa-protocol-02.md` (HKDF `0x00` delimiter and AHL `6::query` alignment), and updated 29 crates in `Cargo.lock` (resolving 15 RustSec advisories and yanked `risc0` crates).

- **⚠️ BREAKING (ADR-005): ML-DSA-65 identity signatures use FIPS 204 context strings.** The
  server signs the handshake transcript hash under `"openhttpa/v1/hs-server-transcript"`
  (`HS_SERVER_SIG_CONTEXT`) instead of the empty context, so its signatures cannot be confused with
  any other signature the same key makes. New `MlDsaKeyPair::{sign_with_context,
verify_with_context}` and `openhttpa_core::handshake::verify_server_transcript_signature`, which
  also accepts, and reports as `LegacyEmpty`, signatures from servers built before this change.
  Pinned-identity clients older than this change reject new servers: upgrade clients first. The
  Tamarin model now tags each role's signature.

### Real-silicon hardening (`enhance/real-silicon`)

- **New `tdx_dcap` feature (`openhttpa-attestation`)**: `TdxDcapVerifier`, a first-party Intel TDX
  verifier. It is pure Rust on `dcap-qvl` 0.7 and checks the quote signature, QE report and PCK chain
  up to a **pinned Intel SGX Root CA** (SHA-256 checked before every use). It enforces the PCK and
  Root CA CRLs and the Intel-signed TCB info and QE identity, with collateral freshness and no grace
  period. Only `UpToDate` TCB status is accepted unless a status is explicitly allow-listed. It also
  enforces the debug bit, the MRTD allow-list, optional RTMR pins, and the Azure paravisor
  report-data binding. The PCK platform flags are explicit policy (`TdxPolicy::cloud_host`) and are
  always reported. `verify_tdx_bundle_with_collateral` re-verifies stored evidence offline, and
  `IntelCollateral` is re-exported so collateral can be stored with the evidence.
- **New `azure_tdx_vtpm` feature (`openhttpa-tee`)**: `AzureTdxVtpmTeeProvider` collects TDX
  evidence on Azure through the OpenHCL vTPM HCL report and IMDS `/acc/tdquote`, since
  `/dev/tdx_guest` is not exposed on Azure. It emits the new `QuoteFormat::TdxBundleV1` /
  `TdxQuoteBundleV1`.
- **Fix (mutual attestation)**: `AtHsExecutor::with_required_client_quote_types` requires the client
  to present exactly the listed quote types. An empty, incomplete, duplicated or wrong-type bundle is
  rejected before any verifier runs.
- **Fix (client)**: `OpenHttpaClientBuilder` no longer silently falls back to `MockVerifier`. Only a
  debug build with the `mock` feature does so. The new `try_build()` returns `ClientBuildError`,
  `build()` panics with that error, and `build_fabric` now requires a verifier. The LLM builder
  gained `verifier()`, and `OpenHttpaMcpClient::new_with_verifier` was added.
- Fixed pre-existing pedantic clippy failures in `maa_verifier`, and updated `rustls` to 0.23.46
  (RUSTSEC-2026-0346..0349).
- Shared `azure_hcl::verify_azure_hcl_binding` between the SNP and TDX verifiers.
- Fixtures: genuine Intel TDX quotes and collateral (`dcap-qvl` samples) and a genuine Azure TDX
  HCL report (`az-cvm-vtpm`), each with PROVENANCE.md and SHA256SUMS.

### Security — P0 Audit Remediation (SA-01, SA-02, SA-03)

> See [Security Audit Report](docs/security_audit_report.md) for full findings.  
> See [ADR-001](docs/adr/ADR-001-key-schedule-wire-break.md) for the key-schedule design decision.

---

#### Security — Metadata Protection & Memory Safety

**Feature:**  
`OpenHTTPA` now features ML-KEM HPKE Encrypted Client Hello for cover-traffic metadata protection, Strict Post-Quantum Cryptographic Memory Safety using `zeroize`, and E2E tested Replay Attack Prevention.

**Changes:**

- Added `EncryptedHelloPayload` for hiding cipher suites and protocol versions during `AtHS`.
- Refactored `HpkeClient::seal` and `HpkeServer::open` to use strongly-typed `HpkeCiphertext` with `ZeroizeOnDrop` bound to it.
- Enforced `ZeroizeOnDrop` across the `openhttpa-crypto` crate on highly sensitive structures like `SessionKeys` and `ClientWriteKey`.
- Built an extensive E2E Replay Attack test (`test_replay_attack_prevention_e2e`) using a custom `RecordingTransport`.

---

#### Post-Quantum Identity — ML-DSA-65 Integration (FIPS 204)

**Affected files:** `crates/openhttpa-crypto/src/pqc.rs`, `crates/openhttpa-core/src/handshake.rs`, `openhttpa-server/src/handlers.rs`

**Feature:**  
`OpenHTTPA` now incorporates post-quantum digital signatures using **ML-DSA-65** to ensure identity assurance against quantum adversaries. The server-side identity is now bound to the handshake transcript via an ML-DSA signature, complementing the hybrid KEM (ML-KEM) and hardware attestation.

**Changes:**

- Added `MlDsaKeyPair` and `MlDsaSignature` to `openhttpa-crypto`.
- Updated `AtHsExecutor` and `execute_server` to require an optional `identity_key`.
- Updated `AtHsResult` and `AtHsResponseHeaders` to carry `server_signatures`.
- Updated all language bindings to support ML-DSA public key verification.

---

#### High-Assurance — Composite TEE Attestation (TDX + GPU)

**Affected files:** `demo/multiparty-webapp/backend/src/main.rs`, `crates/openhttpa-tee/src/provider.rs`

**Feature:**  
Enhanced the multiparty demonstration stack to support **Composite TEE Attestation**, allowing for the simultaneous verification of multiple hardware roots-of-trust (e.g., Intel TDX CPU + NVIDIA Hopper GPU) in a single unified session.

**Changes:**

- Updated `DemoState` to default to a composite `tdx + nvidia_gpu` view in mock mode.
- Improved `aths_json` handler to correctly utilize the TEE provider registry and identity keys.
- Verified transcript-binding (T-10) across heterogeneous providers.

---

#### SA-02 — ⚠️ BREAKING: Session Key Schedule Corrected (RFC 5869)

**Affected files:** `crates/openhttpa-crypto/src/hkdf.rs`  
**Breaking:** YES — all endpoints must be updated simultaneously (see migration guide below)

**Problem:**  
`SessionKeys::derive` placed the ASCII version label `b"openhttpa handshake v2"` in the
HKDF-Extract **salt** position instead of the HKDF-Expand **info** parameter. RFC 5869
§2.2 defines the salt as a random or zero-value input for whitening the IKM, not a
channel for application-level domain separation. The info parameter is the correct
location for labels and context binding.

**Fix:**  
The key schedule now follows RFC 5869 §2.2 and mirrors the TLS 1.3 §7.1 structure:

```
# Old (INCORRECT — do not use)
PRK = HKDF-Extract(salt=b"openhttpa handshake v2", IKM=combined_secret)
OKM = HKDF-Expand(PRK, info=transcript_hash ‖ b"<slot>", len)

# New (CORRECT — RFC 5869 §2.2 compliant)
PRK = HKDF-Extract(salt=[0x00; 48], IKM=combined_secret)
OKM = HKDF-Expand(PRK, info=b"openhttpa_v2" ‖ b"<slot>" ‖ 0x00 ‖ transcript_hash, len)
```

The zero-byte salt of hash-output length (48 bytes for SHA-384) is the RFC-mandated
default when no external salt is available. The `b"openhttpa v2 "` version prefix in each
Expand info string provides protocol-version domain separation, equivalent to the
`"tls13 "` prefix in TLS 1.3.

**Impact:**  
Derived session keys (`client_write_key`, `server_write_key`, `client_write_iv`,
`server_write_iv`, `client_mac_key`, `server_mac_key`, `master_secret`) are
cryptographically different from keys produced by the old code for the same inputs.
This is by design and confirmed by the regression test
`hkdf::tests::new_schedule_differs_from_old_label_as_salt`.

**Migration:**

1. **Invalidate all active sessions** before deploying updated server binaries.
2. **Update all language bindings** to the matching version that includes this fix.
3. **Force-expire all session resumption tickets** (PSK tickets embed old schedule keys).
4. **Deploy server-side first**, then clients. Mixed-version pairs will fail at the first
   `TrR` AEAD decryption (a AEAD tag mismatch error) — this is detectable and non-silent.

Full rollout procedure: [ADR-001 §3.4](docs/adr/ADR-001-key-schedule-wire-break.md#34-rollout-procedure).

---

#### SA-01 — Session Key Combiner: Length-Prefix Encoding Added

**Affected files:** `crates/openhttpa-crypto/src/key_exchange.rs`  
**Breaking:** NO — the combined hybrid secret is an internal intermediate value.
The wire format of `Attest-Key-Share` headers is unchanged.

**Problem:**  
`HybridSharedSecret::combine` concatenated variable-length public-key material
(ECDHE public keys, ML-KEM encapsulation key, ML-KEM ciphertext) without length prefixes.
This violates the injective encoding requirement of `draft-ietf-tls-hybrid-design §3.2`:
two sessions with distinct public keys that straddle field boundaries differently could
produce identical IKMs, breaking the IND-CCA2 combiner proof.

**Fix:**  
A private `encode_lengthed(buf, data)` helper now prefixes each variable-length field
with its 2-byte big-endian `u16` length before appending the data bytes. Applied to the
domain-separation label and all four public-key material fields.

**New regression tests:**

- `key_exchange::tests::encode_lengthed_format` — verifies byte-level prefix format
- `key_exchange::tests::hybrid_combiner_field_swap_changes_secret` — verifies IKM injection safety

---

#### SA-03 — Client Quote Verification: Silent Bypass Eliminated

**Affected files:** `crates/openhttpa-core/src/handshake.rs`  
**Breaking:** Configuration-level — deployments that pass client quotes but no
`QuoteVerifier` now receive `HandshakeError::AttestationRequired` instead of silently
succeeding.

**Problem:**  
`verify_client_quotes` used `if let Some(v) = verifier { … }` to gate all verification
logic. When `verifier` was `None` but the client submitted one or more quotes, the loop
body was empty and every quote passed unconditionally — a silent mutual-attestation bypass.

**Fix:**  
The function now returns `HandshakeError::AttestationRequired` immediately when quotes
are submitted but no `QuoteVerifier` is provided. Submitting zero quotes with no verifier
is still allowed (for unauthenticated modes).

**New regression test:**

- `handshake::tests::client_quotes_without_verifier_rejected`

---

### Added

- **P-384 + ML-KEM-1024 key exchange** for `P384_ML_KEM1024_AES256GCM_SHA384` (`0x0002`):
  `HybridKemPair::generate_for(suite)`, `MlKemPair::generate_1024()` and
  `OpenHttpaClientBuilder::cipher_suite(suite)`. Servers accept it by default; clients opt in.
- `openhttpa-fabric` crate for distributed memory synchronization and integration with mesh node via MCP tools.
- Auto-attestation with hardware TEE federation and optional ZAA compression support.
- Configurable policy engine with namespace, debug, and keyword intent enforcement.
- AMD SEV-SNP verifier and federated verification support.
- Comprehensive unit and integration test suites for ZK verification, gRPC attestation, and LLM error handling.
- Provenance signing to `AgentMetadata` and expanded `EatClaims` with expiry.
- Interactive version bumping and package publication wizards in Makefile.
- `docs/adr/ADR-001-key-schedule-wire-break.md` — Architecture Decision Record
  documenting the SA-02 wire-format break, security analysis, RFC alignment, formal proof
  sketches, and rollout procedure.
- `CHANGELOG.md` — this file.

### Changed

- The server picks the protocol version in its own order of preference, as it does the cipher suite.
- New demo site.
- Implemented A2A handshake logic and migrated trait definitions to use native async functions.
- Replaced `innerHTML` with DOM API elements in session list rendering to improve security and performance.
- Improved security for PSK storage and added comprehensive unit tests across transportation, attestation, and middleware modules.
- Updated `nsm-api` dependency and refined ephemeral key generation warning in backend.
- Removed `async-trait` dependency in favor of manual pinning and added `non_exhaustive` to `TicketEngineError`.
- Modularized verification targets in Makefile and excluded additional WASM artifacts from Prettier.
- Enhanced devcontainer and setup scripts with browser extension support, Trivy, Foundry, and cargo tools.
- Hardened WebSocket AAD with response size configuration.
- Added TMPDIR export to Makefile for CI environment consistency.
- `crates/openhttpa-crypto/src/hkdf.rs` — Module documentation updated to describe the
  corrected key schedule with full RFC 5869 alignment rationale.
- `crates/openhttpa-crypto/src/key_exchange.rs` — Module documentation updated to describe
  length-prefix encoding semantics per draft-ietf-tls-hybrid-design §3.2.
- `API.md` §2.4 — Key Schedule section updated to reflect the new HKDF construction.
- `CONTRIBUTING.md` — Added Wire-Format Versioning policy.

---

### Fixed

- `openhttpa-zk` and `openhttpa-oracle` build in release mode with warnings denied, which the Node, Go and
  Python binding checks need.
- The `basic_swarm` example completes its handshake again. It still hashed the old transcript.
- `make test-release` runs. Tests that need simulated hardware, unsigned manifests, loopback addresses or the
  `zk` feature are skipped in release builds, which refuse all of these, and still run in debug builds.
- `npm run lint` works again in `demo/agent-webapp`. It called `next lint`, which Next.js 16 removed, and
  typescript-eslint does not support TypeScript 7, so the demo is back on TypeScript 6.0.
- `es-toolkit`, `semver`, `minimatch` and `typescript-eslint` move to versions without known advisories. They
  are build and lint tools only.
- **The Java and .NET bindings build and have working tests (AUD-30).** Their tests, examples and README used a
  constructor argument that neither class has, and the .NET project could not be compiled.
- MCP `tools/list` returns `inputSchema`, as MCP specifies, instead of `input_schema`.
- ML-DSA-65 evidence tokens name the right COSE algorithm (-49). They said -46, which is HSS/LMS.
- `make example-*` works again for the LLM, federation, GPU, orchestration and oblivious examples, and
  mock SEV-SNP quotes verify.
- Docker images build again. Their Rust base images (1.88 and 1.91) were older than the workspace
  MSRV and than `cargo-chef` needs. `deploy/tee-ingress` moves from Debian bullseye to bookworm.
- The agent demo no longer claims that it verified the server's TEE. It waited one second and logged
  "verified against Intel PCK" for a mock quote; it now says that the quote is simulated and unchecked.
- `tests/integration/tests/tee_hardware.rs`: quote, tamper and mutual handshake tests for a real TDX or
  SEV-SNP guest (feature `tee-hardware`, ignored by default).
- Browser tests: the 0-RTT test sends the salt that ADR-006 requires, and also checks that a missing
  salt and a reused ticket are refused.
- The demo no longer shows "Hardware Verified" when it runs on mock attestation: `/api/status` and
  `/health` reported `is_mock: false` because the mock is relabelled as TDX for the composite view.
- The demo backend image starts again. It was a release build, and release builds refuse mock
  attestation; it now uses the optimized dev profile.
- `Dockerfile.prod` now starts: it ran a glibc backend on Alpine, nginx could not write its PID file
  as a non-root user, and nginx and the backend were configured for the same port.
- `openhttpa-server` compiles again with the `mesh` feature, so the `AtHS` policy-engine gate is
  usable. `make clippy` and `make test` now cover the `fabric`, `mesh` and `a2a` server features.

## [0.1.0] — 2026-05-05 (Pre-release baseline)

Initial pre-release of the `openhttpa-rs` reference implementation:

- Hybrid KEM handshake (X25519 + ML-KEM-768) with transcript binding
- TEE attestation framework supporting TDX, SGX, SEV-SNP, TPM, TrustZone, NVIDIA GPU
- AEAD session encryption (AES-256-GCM / ChaCha20-Poly1305) with nonce reuse protection
- Replay guard (sliding-window bit-map, configurable window size)
- ProVerif and Tamarin formal models with zero-warning baseline
- Language bindings: Node.js (NAPI), Python (PyO3/maturin), Go (CGO), Wasm (wasm-pack)
- CI/CD: cargo-deny, cargo-audit, Trivy image scanning, Playwright E2E tests
- Demo: `multiparty-webapp` with hardened Docker Compose stack

[Unreleased]: https://github.com/openhttpa/openhttpa-rs/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/openhttpa/openhttpa-rs/releases/tag/v0.1.0
