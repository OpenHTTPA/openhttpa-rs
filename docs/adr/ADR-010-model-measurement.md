# ADR-010: Name the Model in the Evidence

**Status:** Accepted
**Date:** 2026-12-24
**Authors:** OpenHTTPA maintainers
**Replaces:** N/A
**Affects:** `openhttpa-tee` (`model`, `tdx`), `openhttpa-attestation` (`TdxPolicy`). The wire format does
not change.

---

## 1. Context

A quote covers the software that a guest booted. Model weights are usually too large to be part of that, so
they are loaded from a disk later. A client could check that a server runs approved software, but not that
it serves the model it advertises (AUD-27). The `model_id` in a V-AI proof is only a hash of a name.

## 2. Decision

**Digest.** `model_digest` is SHA-384 over `"openhttpa model v1"` and then, for every file in order of its
relative path, `BE_u64(length of the path) || path || SHA-384(contents)`. A single file counts as a
directory with that file.

**Server.** Before it loads the model, the server calls `openhttpa_tee::tdx::measure_model`, which extends
the TDX register `RTMR3` with the digest. Linux 6.16 and later offer this to root at
`/sys/class/misc/tdx_guest/measurements/rtmr3:sha384`. From then on every quote contains
`RTMR3 = SHA-384(48 zero bytes || digest)`. The register can't be reset without restarting the guest. If it
already holds anything else, `measure_model` returns an error.

**Client.** `TdxPolicy::with_model(rtmr1, rtmr2, digest)` requires this value. The client gets the digest by
running `model_digest` on its own copy, or from the model's publisher.

The guest's software makes the measurement, so it is only as trustworthy as that software. `with_model`
therefore also requires the values of `RTMR1` and `RTMR2`, which cover the boot loader, kernel, initrd and
command line. There is no way to require a model without them.

With a GPU, the client also lists `QuoteType::NvidiaGpu` in `required_server_quote_types`.

## 3. Alternatives

- **A signed statement in a header.** The server would sign what it says about itself. The register can't be
  taken back, and the CPU signs it.
- **Weights in the boot image**, covered by dm-verity. This is the strongest option and works today without
  this ADR, but few deployments rebuild an image for every model.
- **vTPM PCRs and SEV-SNP.** SNP has no runtime register. On Azure a PCR would work the same way. It is not
  implemented, because it could not be tested on hardware for this decision.

## 4. Consequences

- One guest serves one model per boot. Several models can be measured together, as one directory.
- Hashing reads all weights once, at the start.
- **What it does not prove:**
  - The host can change an ordinary disk after the measurement. Copy the model into memory (tmpfs), or use a
    disk with integrity protection, and load exactly what was measured.
  - On stock cloud images the root file system is not covered by any register. Someone who controls the host
    could replace the server's binary there. Use dm-verity, or a unified kernel image that contains
    everything.
  - It names the weights. It does not prove that a given reply was computed with them. That rests on the
    measured software.

## 5. Verification

- `model::tests` show that the digest changes with any path or byte.
- `a_guest_that_measured_no_model_is_refused_when_one_is_expected` uses a recorded TDX quote.
- `tests/integration/tests/gpu_hardware.rs`, `the_client_accepts_only_the_model_it_asked_for`, passed on
  Google Cloud on 2026-12-24, on a TDX guest and on a TDX guest with an NVIDIA H100 in confidential mode
  (Linux 7.0.0-1022-gcp, driver 580.196.07). The client accepted the measured model, and refused the server
  when it expected another model or another kernel. The "model" was two small files. No inference was run.
