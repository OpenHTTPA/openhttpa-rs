# SPDX-License-Identifier: Apache-2.0 OR MIT

# Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| v0.1.x  | :white_check_mark: |
| < v0.1  | :x:                |

## Reporting a Vulnerability

As `OpenHTTPA` is a security-first protocol involving Trusted Execution Environments (TEEs) and Post-Quantum Cryptography, we take security vulnerabilities extremely seriously.

If you discover a potential security issue, please do **NOT** open a public issue. Instead, follow these steps:

1. **Email us**: Send a detailed report to security@openhttpa.org.
2. **Include Details**: Please provide a detailed description of the vulnerability, including steps to reproduce, potential impact, and any suggested remediation.
3. **PGP Encryption**: For highly sensitive reports, please encrypt with our public PGP key:

   > [!CAUTION]
   > **D-01 RELEASE GATE — PGP Key Not Yet Provisioned**
   >
   > A dedicated PGP key for `security@openhttpa.org` MUST be generated and
   > published before the first GA release. Until then, send reports via
   > plaintext email to `security@openhttpa.org` with the subject line
   > `[SECURITY] <short description>`.
   >
   > **Key Generation Checklist (for maintainers):**
   >
   > 1. Generate an Ed25519 or RSA-4096 PGP key for `security@openhttpa.org`.
   > 2. Publish the key to `keys.openpgp.org` and verify the email address.
   > 3. Replace this block with the actual Key ID, Fingerprint, and Key Server URL.
   > 4. Cross-sign the key with at least two core maintainer keys.
   > 5. Add the public key armored block to `docs/pgp/security-at-openhttpa.asc`.
   > 6. Remove this caution block and replace with the key details.
   >
   > **Note for Testing/CI Environments**: You can automate the generation of an ephemeral, test-only PGP key by running:
   >
   > ```bash
   > make test-pgp
   > ```
   >
   > This will generate a 1-day Ed25519 key and place it in `docs/pgp/security-at-openhttpa.asc`.

### Our Commitment

- **Acknowledgement**: We will acknowledge receipt of your report within 24 hours.
- **Resolution**: We aim to provide a resolution or a timeline for a fix within 5 business days.
- **Credit**: We will credit the researcher in our security advisories, unless anonymity is requested.

## Security Architecture

The `OpenHTTPA` project is built with a "Zero-Warning" policy and undergoes continuous formal verification using ProVerif and Tamarin.

### Core Guarantees

- **Secrecy**: All payload data is AEAD-encrypted with hardware-rooted keys.
- **Integrity**: Message-level authentication prevents modification by any party, including the host OS.
- **Authenticity**: Every session is bound to a TEE attestation quote, proving the identity and integrity of the remote enclave.
- **ZK Prover Isolation**: The zero-knowledge proof generation (`risc0-zkvm`) has been decoupled from `openhttpa-attestation` into `openhttpa-zk`, significantly reducing the attestation verifier's dependency footprint and attack surface (See [ADR-003](docs/adr/ADR-003-transport-zk-isolation.md)).
- **Replay Attack Prevention**: The protocol implements hardened replay protection using deterministic nonces and HMACs bound to the `Attest-Ticket`. Our internal middleware strictly rejects reused and unauthorized MAC/nonce pairs.
- **Memory Safety & Zeroization**: `OpenHTTPA` enforces PQC strictness by heavily utilizing the `zeroize` crate (`ZeroizeOnDrop`) across all cryptographic buffers, ensuring deterministic erasure of keys to eliminate cross-request leakage.
- **Handshake metadata is not hidden**: Offered versions, cipher suites, and key shares are visible to network observers unless an outer TLS layer protects them. `Attest-Encrypted-Hello` is experimental: the server accepts cover-traffic probes only and rejects any Encrypted Hello that carries inner headers.

### CI/CD Runner Provenance (CI-03)

All CI pipelines run on self-hosted GitHub Actions runners defined in the
`openhttpa-runners` repository. The following properties are enforced:

- **Isolation**: Each runner executes in an ephemeral environment (clean
  working directory, no shared mutable state between jobs).
- **Pinned toolchains**: `rust-toolchain.toml` pins the exact Rust toolchain
  version; all tool versions are locked in `Cargo.lock` / `pnpm-lock.yaml`.
- **TEE attestation (planned)**: Runner nodes are intended to run inside a
  hardware TEE (TDX or SEV-SNP) so that the build environment itself can be
  attested. Until that work lands, runners MUST NOT be shared with untrusted
  workloads on the same host.
- **Audit log**: All runner registrations and de-registrations are logged and
  reviewed by a maintainer. The registration token is rotated after each use.
- **No secrets in runner environment**: Production signing keys and deployment
  credentials are stored in GitHub Actions secrets and injected only into the
  specific jobs that require them; runner environment variables are not
  exported to pull-request workflows from forks.

Operators deploying private instances of `OpenHTTPA` are encouraged to run their
own self-hosted runners inside a TEE and to attest the build environment using
the `openhttpa-tee` crate before trusting any produced artifacts.

### `challenge_key` Operator Guidance (DOC-01)

The `AtHsHandlerState.challenge_key` (and the matching field in
`PreflightHandlerState`) is a 32-byte HMAC-SHA-256 key used to sign and verify
freshness challenges issued during the preflight phase.

**Initialization**

```rust
let challenge_key = openhttpa_server::handlers::ChallengeKey::generate()
    .expect("OS CSPRNG failure");
```

Never use an all-zero key in production. `ChallengeKey::try_new` and
`ChallengeKey::try_rotate` reject `[0u8; 32]` in all builds, and
`ChallengeKey::new` / `ChallengeKey::rotate` panic in release builds if given
an all-zero key.

**Rotation**

`ChallengeKey::try_rotate(new_key)` (or `rotate`) atomically replaces the key
without restarting the server. Challenges issued with the old key expire after
their 5-minute freshness window; no explicit revocation of in-flight challenges
is required.

Rotate the key:

- On a regular schedule (recommended: every 24 hours).
- Immediately after a suspected key compromise.
- After any deployment that changes the set of active `Preflight` nodes if
  they share the same key.

**Threat model note**: The challenge prevents replay of old `ATTEST` requests.
A compromised `challenge_key` allows an attacker to forge valid challenges, but
does NOT break session key secrecy (the session keys are bound to the ECDH/KEM
transcript, not to the challenge).

### Post-P-256 Silicon Root & Autonomous AI-Attacker Hardening (Dec 2026)

Following the December 2026 NSA/CISA/ONCD advisories on 256-bit elliptic curves
(NIST P-256 / `secp256r1`) and the rise of autonomous AI exploit agents:

- **Network Identity & Key Exchange**: `OpenHTTPA` uses **ML-DSA-65 (FIPS 204)**
  with domain-separated context strings for network identity and **hybrid
  X25519 + ML-KEM-768 (FIPS 203)** for key exchange. Legacy `EcdhePair::generate_p256`
  and `EcdsaKeyPair::generate_p256` APIs are deprecated.
- **Mitigating Unmodifiable TEE Silicon Roots**: Operators cannot change Intel
  TDX/SGX DCAP silicon (which emits ECDSA P-256 hardware quotes). Use
  `openhttpa_attestation::SimplePolicy`:
  - Set `require_composite_for_p256 = true` to require that any P-256 primary
    quote (Intel TDX/SGX) is paired with at least one verified >=384-bit
    secondary hardware quote (e.g. NVIDIA Hopper/Blackwell GPU P-384 or AMD
    SEV-SNP / AWS Nitro co-attestation).
  - Or set `min_silicon_root_bits = Some(384)` to require P-384+ silicon roots
    (AMD SEV-SNP, AWS Nitro) exclusively. Both modes fail closed on missing or
    unrecognized `hwmodel` claims.
- **0-RTT Replay & Payment Safety**: `Rtt0ResumptionMiddleware` strictly rejects
  all non-safe HTTP methods (`POST`, `PUT`, `DELETE`, `PATCH`) with `425 Too
Early` and enforces atomic nonce consumption via `DistributedReplayGuard`.

---

**The `OpenHTTPA` Foundation (openhttpa.org)**
