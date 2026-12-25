# `OpenHTTPA` FIPS 140-3 Status

| Metadata           | Value                                      |
| :----------------- | :----------------------------------------- |
| **Document ID**    | OPENHTTPA-FIPS-2026-001                    |
| **Version**        | 2.0                                        |
| **Date**           | December 2026                              |
| **Authors**        | The `OpenHTTPA` Foundation (openhttpa.org) |
| **Classification** | UNCLASSIFIED // PUBLIC                     |

---

## 1. Summary

**`OpenHTTPA` is not FIPS 140-3 validated, and can't be described as compliant.** It uses algorithms that
NIST has standardized. That is not the same as running them in a validated module: FIPS 140-3 validates
modules, not algorithms or protocols. Part of the cryptography runs in a module that has a certificate, and
part does not.

## 2. Where each algorithm runs

| Function                    | Algorithm               | Standard   | Implementation     | In a validated module |
| --------------------------- | ----------------------- | ---------- | ------------------ | --------------------- |
| Encryption                  | AES-256-GCM             | SP 800-38D | AWS-LC, FIPS build | See §3                |
| Random numbers for keys     | CTR_DRBG                | SP 800-90A | AWS-LC, FIPS build | See §3                |
| Classical key exchange      | ECDH P-384              | SP 800-56A | AWS-LC, FIPS build | See §3                |
| Classical key exchange      | X25519                  | RFC 7748   | AWS-LC, FIPS build | Not an approved curve |
| Encryption (optional suite) | ChaCha20-Poly1305       | RFC 8439   | AWS-LC, FIPS build | Not approved          |
| Post-quantum key exchange   | ML-KEM-768, ML-KEM-1024 | FIPS 203   | liboqs             | **No**                |
| Identity signatures         | ML-DSA-65               | FIPS 204   | liboqs             | **No**                |
| Transcript and other hashes | SHA-384, SHA-256        | FIPS 180-4 | RustCrypto `sha2`  | **No**                |
| Key derivation              | HKDF                    | SP 800-56C | RustCrypto `hkdf`  | **No**                |

The session keys come from RustCrypto's HKDF, so no session is protected by validated cryptography alone.

## 3. The AWS-LC module

`aws-lc-rs` is built with its `fips` feature, which links AWS-LC-FIPS 3.0.x. NIST lists certificates
[#5314](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5314) (static) and
[#5298](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5298) (dynamic) for
"AWS-LC 3 Cryptographic Module", both at overall **Level 1** (checked on 2026-12-24).

A certificate covers particular versions, platforms and build settings. Whether your build is one of them has
to be checked against the module's security policy. The certificates belong to Amazon, not to `OpenHTTPA`.

## 4. Level 3

Nothing here reaches Level 3. A TEE encrypts memory, but that is not the physical security that Level 3 asks
for, and it does not raise the level of a software module.

## 5. What is missing

1. Move SHA-2 and HKDF to the AWS-LC module.
2. Move ML-KEM to the AWS-LC module, which includes it.
3. Move ML-DSA once a validated module offers it ([ADR-002](../adr/ADR-002-mldsa-fips-conflict.md),
   [ADR-004](../adr/ADR-004-pqc-provider-migration.md)).
4. Offer a mode that refuses algorithms which are not approved.

## 6. Correction

Versions 1.0 and 1.1 said that the design "meets or exceeds Level 3", and that `openhttpa-crypto` runs
power-up self-tests, a check of its own integrity, a continuous random number test and pairwise consistency
tests. It has none of these. Only the AWS-LC module tests itself. Please don't rely on the earlier versions.

---

**References**

- [FIPS 140-3] "Security Requirements for Cryptographic Modules".
- [FIPS 203] "Module-Lattice-Based Key-Encapsulation Mechanism Standard".
- [FIPS 204] "Module-Lattice-Based Digital Signature Standard".
- [SP 800-131A] "Transitions: Recommendation for Transitioning the Use of Cryptographic Algorithms and Key Lengths".

**Revision History**

| Version | Date          | Changes                                                             |
| ------- | ------------- | ------------------------------------------------------------------- |
| 1.0     | May 2026      | Initial release.                                                    |
| 1.1     | November 2026 | ML-DSA-65 context strings and their enforcement.                    |
| 2.0     | December 2026 | Rewritten. Lists what is not validated, and withdraws wrong claims. |
