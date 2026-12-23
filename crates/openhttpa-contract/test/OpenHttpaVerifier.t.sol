// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/OpenHttpaVerifier.sol";

contract OpenHttpaOracleVerifierTest is Test {
    OpenHttpaOracleVerifier public verifier;

    function setUp() public {
        verifier = new OpenHttpaOracleVerifier();
    }

    /// A payload anyone can build without a TEE: dummy quote, no proof. An
    /// earlier version returned true for it.
    function test_RevertForgedPayload() public {
        bytes memory transcriptHash = new bytes(48);
        bytes memory reportData = new bytes(64);
        bytes memory prefix = bytes("openhttpa hs server");
        for (uint256 i = 0; i < 16; i++) {
            reportData[i] = prefix[i];
        }

        vm.expectRevert(OpenHttpaOracleVerifier.VerificationUnavailable.selector);
        verifier.verifyOraclePayload(
            OpenHttpaOracleVerifier.OraclePayload({
                transcriptHash: transcriptHash,
                quote: bytes("dummy_quote"),
                reportData: reportData,
                data: bytes("price: 100000"),
                zkReceipt: bytes("")
            })
        );
    }

    function testFuzz_AcceptsNothing(OpenHttpaOracleVerifier.OraclePayload calldata payload) public {
        vm.expectRevert(OpenHttpaOracleVerifier.VerificationUnavailable.selector);
        verifier.verifyOraclePayload(payload);
    }
}
