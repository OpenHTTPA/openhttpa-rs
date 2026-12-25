# `OpenHTTPA` Formal Models & Verification Guide

This directory contains the formal security models for the `OpenHTTPA` Attested Handshake (AtHS). Follow this guide to reproduce the mathematical verification of the protocol.

## 🚀 Quick Start: Running the Proofs

### Prerequisites

You need the following tools installed:

- **ProVerif**: [Installation Guide](https://proverif.inria.fr/)
- **Tamarin Prover**: [Installation Guide](https://tamarin-prover.github.io/)

### 1. Run ProVerif (Symbolic Verification)

ProVerif verifies core secrecy and authentication properties.

```bash
make formal            # or: formal/check.sh
```

`check.sh` runs every `formal/*.pv` model and fails unless each security query
is proven **and** each `sanity_*` reachability query is reachable, so a model
that silently stops reaching acceptance (as `handshake.pv` once did) cannot
pass. Set `PROVERIF` to use a containerised ProVerif.

### 2. Run Tamarin Prover (Temporal Verification)

Tamarin verifies stateful properties like Forward Secrecy.

**To run in CLI mode:**

```bash
tamarin-prover --prove formal/handshake.spthy
```

**To run in Interactive Mode (Web UI):**

```bash
tamarin-prover interactive formal/
```

Then open `http://127.0.0.1:3001` (default port) in your browser to visualize the attack graph exploration.

## 📂 File Structure

- `handshake.pv`: ProVerif model of AtHS, TrR, ticket issuance and 0-RTT (Dolev-Yao plus harvest-now-decrypt-later quantum adversary).
- `replay_guard.pv`: ProVerif model of guarded-nonce origin authentication.
- `check.sh`: runs the ProVerif models and enforces proven + non-vacuous results.
- `handshake.spthy`: Tamarin model (Temporal logic and state-based analysis).
- `PROVERIF.md`: Comprehensive report of ProVerif results.
- `TAMARIN.md`: Comprehensive report of Tamarin results.

## 🛡️ Security Properties Verified

1. **Secrecy**: Session keys are never exposed.
2. **Authentication**: Identity of the TEE server is cryptographically bound.
3. **Forward Secrecy**: Historical data is safe even if long-term keys leak later.
4. **Replay Protection**: Injective agreement for the handshake; at-most-once 0-RTT acceptance is enforced by the replay guard and verified by the Rust tests named in `replay_guard.pv`.

---

_Maintained by the `OpenHTTPA` Security Team_
