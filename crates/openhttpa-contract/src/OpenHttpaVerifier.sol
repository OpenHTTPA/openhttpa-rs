// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The OpenHTTPA Foundation (openhttpa.org)
pragma solidity ^0.8.20;

/// @title OpenHttpaOracleVerifier
/// @notice Interface placeholder for on-chain oracle verification. It accepts nothing.
/// @dev Accepting a payload needs either on-chain TEE quote verification or a RISC Zero proof from a
/// guest that verified the quote. Neither exists yet, and the length and `reportData` checks this
/// contract used to rely on can be satisfied by anyone, so every call reverts.
contract OpenHttpaOracleVerifier {
    /// @notice The structure of an Oracle payload from an OpenHTTPA Node
    struct OraclePayload {
        bytes transcriptHash; // 48 bytes for SHA-384
        bytes quote;
        bytes reportData; // SHA-512("openhttpa oracle v1" || transcriptHash || data)
        bytes data; // the payload fetched from the Web2 server
        bytes zkReceipt; // Optional: RISC Zero ZK proof receipt
    }

    /// @notice No verifier for the quote or the proof is available.
    error VerificationUnavailable();

    /// @notice Always reverts with `VerificationUnavailable`.
    function verifyOraclePayload(OraclePayload calldata) external pure returns (bool) {
        revert VerificationUnavailable();
    }
}
