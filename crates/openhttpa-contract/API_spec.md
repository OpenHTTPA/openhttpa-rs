# openhttpa-contract — API Specification

**License**: Apache-2.0 OR MIT  
**Solidity Version**: `^0.8.20`

## `OpenHttpaOracleVerifier`

Source: [OpenHttpaVerifier.sol](src/OpenHttpaVerifier.sol)

Interface placeholder for on-chain verification of `openhttpa-oracle` payloads. It accepts nothing.

```solidity
function verifyOraclePayload(OraclePayload calldata payload) external pure returns (bool)
```

Always reverts with `VerificationUnavailable()`.

| `OraclePayload` field | Description                                                              |
| --------------------- | ------------------------------------------------------------------------ |
| `transcriptHash`      | 48 bytes, SHA-384 of the handshake transcript                            |
| `quote`               | Raw TEE quote                                                            |
| `reportData`          | `SHA-512("openhttpa oracle v1" \|\| transcriptHash \|\| data)`, 64 bytes |
| `data`                | Response fetched by the oracle                                           |
| `zkReceipt`           | Optional RISC Zero receipt                                               |

### What an Implementation Needs

1. The ZK guest verifies the quote up to a pinned vendor root, with signed TCB data and a revocation
   check, and confirms that the quote carries `reportData`.
2. The guest commits the enclave measurement, the TCB status, the time it used and the data hash, in
   an encoding that Solidity can hash.
3. The contract calls a RISC Zero verifier with a pinned image ID, then checks the measurement
   against an allow-list, the time against `block.timestamp`, and the data hash, and rejects replays.

## `Counter`

Foundry scaffolding. It has no role in the protocol and must not be deployed.
