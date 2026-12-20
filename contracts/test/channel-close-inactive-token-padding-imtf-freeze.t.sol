// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";

import {ChannelSettlementManager} from "../src/ChannelSettlementManager.sol";
import {ChannelSettlementVerifier} from "../src/ChannelSettlementVerifier.sol";
import {CloseFundingMaterializer} from "../src/CloseFundingMaterializer.sol";
import {IPinnedMleVerifierV2} from "../src/IPinnedMleVerifierV2.sol";
import {IntmaxRollup} from "../src/IntmaxRollup.sol";
import {MockPinnedMleVerifierV2} from "./helpers/MockPinnedMleVerifierV2.sol";
import {LyingManager} from "./MaterializerTrustBoundary.t.sol";

/// @notice PoC: a member-signed state whose `channel_fund.amounts[1]` is nonzero while
/// `token_count == 1` makes the close-side `IMTF` (computed over the full 10-slot vector) differ
/// from the zero-padded `IMTF` that `CloseAssetBacking` and `CloseFundingMaterializer._materialize`
/// can produce. Consequently, `CloseFundingMaterializer.requireSignedHeadBacking` reverts
/// `BackingProofNotAttested` for the close proof's `IMTF`, and even a forced materialization
/// reverts `ChannelExitTokenFundsDigestMismatch` because `_materialize` reconstructs only the
/// active prefix with a zero tail.
///
/// Everything exercised under test is unmodified production code: `ChannelSettlementVerifier`
/// (`tokenFundsDigest`), `CloseFundingMaterializer` (`attestSignedHeadBacking`,
/// `hasSignedHeadBacking`, `requireSignedHeadBacking`, `materializeSignedHead`, `_materialize`,
/// `_tokenFundsDigest`, `freezeFromManager`), and `IntmaxRollup`. Only the external MLE proof
/// adapters (`MockPinnedMleVerifierV2`) and the Manager getters (`LyingManager`, an existing
/// Manager-shaped test stub in `MaterializerTrustBoundary.t.sol`) are stand-ins. The stub's
/// finalized close state mirrors `ChannelSettlementManager._finalizeClose`: it stores only the
/// active prefix (`tokenCount = 1`, amount `75` at token `0`) while storing the full-vector
/// `finalizedTokenFundsDigest` committed by the member-signed close state.
contract ChannelCloseInactiveTokenPaddingImtfFreezeTest is Test {
    uint32 internal constant CHANNEL_ID = 7;
    bytes32 internal constant GENESIS_ROOT = bytes32(uint256(0x1234));
    bytes32 internal constant SETTLED_CHAIN = keccak256("settled_tx_chain");
    uint256 internal constant ACTIVE_AMOUNT = 75;
    uint256 internal constant INACTIVE_PADDING_AMOUNT = 1;

    IntmaxRollup internal rollup;
    ChannelSettlementVerifier internal verifier;
    CloseFundingMaterializer internal materializer;
    LyingManager internal managerStub;
    address internal user = makeAddr("depositor");

    function setUp() public {
        verifier = new ChannelSettlementVerifier(
            IPinnedMleVerifierV2(address(new MockPinnedMleVerifierV2(block.chainid))),
            IPinnedMleVerifierV2(address(new MockPinnedMleVerifierV2(block.chainid))),
            IPinnedMleVerifierV2(address(new MockPinnedMleVerifierV2(block.chainid))),
            IPinnedMleVerifierV2(address(new MockPinnedMleVerifierV2(block.chainid)))
        );
        rollup = new IntmaxRollup(
            makeAddr("treasury"),
            IPinnedMleVerifierV2(address(new MockPinnedMleVerifierV2(block.chainid))),
            IPinnedMleVerifierV2(address(new MockPinnedMleVerifierV2(block.chainid))),
            GENESIS_ROOT,
            0.1 ether,
            0.001 ether
        );
        materializer = new CloseFundingMaterializer(
            rollup,
            IPinnedMleVerifierV2(address(new MockPinnedMleVerifierV2(block.chainid))),
            IPinnedMleVerifierV2(address(new MockPinnedMleVerifierV2(block.chainid))),
            IPinnedMleVerifierV2(address(new MockPinnedMleVerifierV2(block.chainid)))
        );
        vm.deal(user, 100 ether);
    }

    function _registerChannel() internal {
        bytes32[] memory pkGs = new bytes32[](2);
        bytes32[] memory pkBs = new bytes32[](2);
        bytes32[] memory regev = new bytes32[](2);
        address[] memory recipients = new address[](2);
        for (uint256 i = 0; i < 2; ++i) {
            pkGs[i] = bytes32(uint256(11 + i));
            pkBs[i] = bytes32(uint256(21 + i));
            regev[i] = bytes32(uint256(31 + i));
            recipients[i] = address(uint160(41 + i));
        }
        rollup.registerChannel(CHANNEL_ID, 0, 0, pkGs, pkBs, regev, recipients);
    }

    function _deposit(uint256 amount) internal {
        vm.prank(user);
        rollup.deposit{value: amount}(bytes32(uint256(0xABCD)), 0, amount, bytes32(0));
    }

    function _putBytes32(uint256[] memory pi, uint256 offset, bytes32 value) internal pure {
        uint256 v = uint256(value);
        for (uint256 i = 0; i < 8; ++i) {
            pi[offset + i] = (v >> (32 * (7 - i))) & 0xffffffff;
        }
    }

    /// @dev Builds the 35-limb CloseAssetBacking statement accepted by the mock MLE adapter.
    function _backingProof(bytes32 chain, bytes32 tokenFundsDigest) internal pure returns (bytes memory) {
        uint256[] memory pi = new uint256[](35);
        pi[0] = CHANNEL_ID;
        _putBytes32(pi, 1, chain);
        _putBytes32(pi, 9, tokenFundsDigest);
        _putBytes32(pi, 17, GENESIS_ROOT);
        pi[25] = 0;
        pi[26] = 0;
        return abi.encode(pi);
    }

    function _m() internal view returns (ChannelSettlementManager) {
        return ChannelSettlementManager(payable(address(managerStub)));
    }

    function test_inactiveTokenPaddingDivergesCloseImtfAndBricksCloseAdmission() public {
        uint32[10] memory registry; // single-token channel: token_registry = [0, zeros...]
        uint256[10] memory signedAmounts; // signed state: token_count = 1, nonzero inactive tail
        signedAmounts[0] = ACTIVE_AMOUNT;
        signedAmounts[1] = INACTIVE_PADDING_AMOUNT;
        uint256[10] memory zeroTailAmounts; // same active balance with inactive tail zeroed
        zeroTailAmounts[0] = ACTIVE_AMOUNT;

        // Real production Solidity IMTF re-hash (`ChannelSettlementVerifier.tokenFundsDigest`),
        // mirroring Rust `common::channel::token_funds_digest` over the full 92-word preimage.
        bytes32 closeImtf = verifier.tokenFundsDigest(registry, 1, signedAmounts);
        bytes32 zeroPadImtf = verifier.tokenFundsDigest(registry, 1, zeroTailAmounts);
        assertTrue(closeImtf != zeroPadImtf, "inactive padding amount must change IMTF");
        emit log_named_bytes32("close-side IMTF (full signed vector, amounts[1]=1)", closeImtf);
        emit log_named_bytes32("zero-padded backing IMTF (amounts[1]=0)", zeroPadImtf);

        // Bind a Manager-shaped stub to the real materializer before any escrow exists.
        _registerChannel();
        managerStub = new LyingManager(CHANNEL_ID, rollup, address(materializer), GENESIS_ROOT);
        rollup.registerSettlementManager(address(managerStub));
        _deposit(5 ether);

        // The only backing statement CloseAssetBackingCircuit can ever produce has a zero tail.
        // Attest it through the real materializer gate (mock MLE adapter returns the 35-limb PI).
        materializer.attestSignedHeadBacking(_m(), _backingProof(SETTLED_CHAIN, zeroPadImtf));
        assertTrue(
            materializer.hasSignedHeadBacking(address(managerStub), CHANNEL_ID, SETTLED_CHAIN, zeroPadImtf, true),
            "zero-padded backing IMTF is attested"
        );
        assertFalse(
            materializer.hasSignedHeadBacking(address(managerStub), CHANNEL_ID, SETTLED_CHAIN, closeImtf, true),
            "full-vector signed IMTF has no backing attestation"
        );

        // Real admission check that ChannelSettlementManager._checkCloseProof runs on the close
        // proof's IMTF limbs 95..102. The Manager calls requireSignedHeadBacking as itself.
        vm.prank(address(managerStub));
        vm.expectRevert(CloseFundingMaterializer.BackingProofNotAttested.selector);
        materializer.requireSignedHeadBacking(CHANNEL_ID, SETTLED_CHAIN, closeImtf);
        emit log("PASS: requireSignedHeadBacking(closeImtf) reverted BackingProofNotAttested");

        // Control: the zero-padded digest the materializer actually attests is accepted.
        vm.prank(address(managerStub));
        materializer.requireSignedHeadBacking(CHANNEL_ID, SETTLED_CHAIN, zeroPadImtf);
        emit log("PASS: requireSignedHeadBacking(zeroPadImtf) accepted");

        // Defense-in-depth check: even if a malformed close were forced through, `_finalizeClose`
        // stores only the active prefix while hashing the full-vector intent digest. Attempting
        // materialization with a hypothetical backing receipt for `closeImtf` still reverts because
        // `_materialize` recomputes `_tokenFundsDigest` from the zero-padded active prefix.
        managerStub.setFinalized(SETTLED_CHAIN, closeImtf, 0, ACTIVE_AMOUNT);
        managerStub.setStatus(ChannelSettlementManager.ChannelLifecycleStatus.ClosePending);
        managerStub.freeze(materializer, CHANNEL_ID, 1);
        managerStub.setStatus(ChannelSettlementManager.ChannelLifecycleStatus.Closed);

        bytes memory forcedBacking = _backingProof(SETTLED_CHAIN, closeImtf);
        materializer.attestSignedHeadBacking(_m(), forcedBacking);
        vm.expectRevert(CloseFundingMaterializer.ChannelExitTokenFundsDigestMismatch.selector);
        materializer.materializeSignedHead(_m(), forcedBacking);
        emit log("PASS: materializeSignedHead(forced closeImtf) reverted ChannelExitTokenFundsDigestMismatch");

        assertEq(materializer.materializedChannelExit(CHANNEL_ID), bytes32(0), "no exit recorded");
        assertEq(rollup.totalEscrowed(), 5 ether, "escrow remains locked");
        emit log_named_uint("locked rollup.totalEscrowed() wei", rollup.totalEscrowed());
    }
}
