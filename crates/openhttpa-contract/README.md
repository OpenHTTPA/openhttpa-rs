# `OpenHTTPA` Smart Contracts

<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
<!-- Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org) -->

This directory contains the smart contract components for the `OpenHTTPA` protocol, specifically focusing on **Confidential Oracle** verification.

## Architecture

### 1. EVM Verifier (`src/OpenHttpaVerifier.sol`)

`OpenHttpaOracleVerifier` is an interface placeholder. **It accepts nothing**: every call reverts with
`VerificationUnavailable()`. On-chain verification needs either TEE quote verification on-chain or a
RISC Zero proof from a guest that verified the quote, and neither exists yet.

Do not use any earlier version. It returned `true` for payloads that anyone could construct.

### 2. Bitcoin Taproot Scripts (`bitcoin/taproot_template.ts`)

Reference scripts for bridging `OpenHTTPA` data to Bitcoin using Taproot and BitVM.

## Development

### Requirements

- [Foundry](https://book.getfoundry.sh/) (Forge, Cast, Anvil)

### Build & Test

```bash
# Build contracts
forge build

# Run tests
forge test

# Format code
forge fmt
```

## Security

Verify oracle responses off-chain, by checking the TEE quote with `openhttpa-attestation`.
