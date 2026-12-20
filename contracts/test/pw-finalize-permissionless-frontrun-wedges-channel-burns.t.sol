// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IntmaxRollup} from "../src/IntmaxRollup.sol";
import {BlobKZGVerifierExt} from "../src/BlobKZGVerifier.sol";
import {IPinnedMleVerifierV2} from "../src/IPinnedMleVerifierV2.sol";
import {PinnedMleVerifierV2} from "@mle/PinnedMleVerifierV2.sol";
import {FixtureLib} from "../script/FixtureLib.sol";
import {WithdrawNativeE2EBase} from "./WithdrawNativeE2EBase.sol";

/// @title Permissionless `withdrawNative` front-run PoC (zero mocks)
/// @notice Drives the full fixture lifecycle against unmodified `IntmaxRollup`, real
///         `PinnedMleVerifierV2`, and real `BlobKZGVerifierExt` (with real EIP-4844 KZG
///         attestation), then shows that any zero-balance EOA can submit the relay's exact
///         `withdrawNative` calldata first: the transaction succeeds and consumes the leaf
///         nullifier, so the relay's identical transaction reverts with `WithdrawalNullifierUsed`.
contract PwFinalizePermissionlessFrontrunWedgesChannelBurnsTest is WithdrawNativeE2EBase {
    string internal constant SIDECAR_PATH =
        "/test/data/pw-finalize-permissionless-frontrun-wedges-channel-burns/kzg_sidecar.json";

    function setUp() public override {
        string memory root = string.concat(vm.projectRoot(), "/test/data/");
        string memory sidecarFile = string.concat(vm.projectRoot(), SIDECAR_PATH);
        if (!vm.exists(sidecarFile)) {
            fixturesReady = false;
            return;
        }
        payoutJson = vm.readFile(string.concat(root, "withdrawal_payout.json"));
        lifecycleJson = vm.readFile(string.concat(root, "lifecycle.json"));
        string memory validityConfigJson = vm.readFile(string.concat(root, "lifecycle_validity_mle_config.json"));
        string memory withdrawalConfigJson = vm.readFile(string.concat(root, "withdrawal_mle_config.json"));

        (, PinnedMleVerifierV2 validityAdapter) = FixtureLib.deployPinnedMleV2(validityConfigJson);
        (, PinnedMleVerifierV2 withdrawalAdapter) = FixtureLib.deployPinnedMleV2(withdrawalConfigJson);
        bytes32 genesis = vm.parseJsonBytes32(lifecycleJson, ".genesis_state_root");

        rollup = new IntmaxRollup(
            fraudTreasury,
            IPinnedMleVerifierV2(address(validityAdapter)),
            IPinnedMleVerifierV2(address(withdrawalAdapter)),
            genesis,
            0.1 ether,
            0.001 ether
        );
        rollup.setKzgVerifier(new BlobKZGVerifierExt());
        rollup.setBlockProducer(poster, true);
        fixturesReady = true;
    }

    function _runLifecycleWithRealKzg() internal {
        string memory sidecarJson = vm.readFile(string.concat(vm.projectRoot(), SIDECAR_PATH));
        bytes32[] memory blobHashes = vm.parseJsonBytes32Array(sidecarJson, ".versioned_hashes");
        bytes memory sidecars = vm.parseJsonBytes(sidecarJson, ".sidecars");

        vm.blobhashes(blobHashes);
        vm.deal(poster, 10 ether);
        bytes32 finalStateRoot = vm.parseJsonBytes32(lifecycleJson, ".final_state_root");
        bytes32 proofHash = vm.parseJsonBytes32(lifecycleJson, ".proof_hash");
        uint32 proofLength = uint32(vm.parseJsonUint(lifecycleJson, ".proof_length"));

        _registerChannel();
        _postRound(0, proofHash, proofLength, finalStateRoot);
        _depositFromFixture();
        _postRound(1, proofHash, proofLength, finalStateRoot);
        uint256 finalSubId = _postRound(2, proofHash, proofLength, finalStateRoot);

        bytes memory vproof = FixtureLib.parseCompactProofV2(_validityMleJson());
        rollup.attestProofData(finalSubId, vproof, sidecars);
        assertTrue(rollup.finalize(finalSubId, finalStateRoot, _parseVpis(), vproof), "finalize failed");
        assertEq(rollup.latestFinalizedStateRoot(), finalStateRoot, "finalized state root mismatch");
    }

    function test_permissionlessWithdrawNative_frontrun_burnsRelayNullifier() public {
        require(
            fixturesReady,
            "missing kzg_sidecar.json: run `cargo run --release --example pw-finalize-permissionless-frontrun-wedges-channel-burns`"
        );
        _runLifecycleWithRealKzg();

        (IntmaxRollup.Withdrawal[] memory ws, address prover) = _parsePayout();
        bytes memory wproof = FixtureLib.parseCompactProofV2(_withdrawalMleJson());

        address recipient = ws[0].recipient;
        uint256 amount = ws[0].amount;
        bytes32 nullifier = ws[0].nullifier;
        uint256 escrowBefore = rollup.totalEscrowed();

        address observer = makeAddr("mempoolObserver");
        address relay = makeAddr("intendedRelay");
        assertEq(observer.balance, 0, "observer needs no capital, only gas");
        assertFalse(rollup.withdrawalNullifierUsed(nullifier), "nullifier unused before front-run");

        // Attacker copies the relay's pending calldata from the public mempool and submits the
        // exact same arguments from its own EOA. `withdrawNative` has no msg.sender binding.
        vm.prank(observer);
        rollup.withdrawNative(ws, prover, wproof);

        assertTrue(rollup.withdrawalNullifierUsed(nullifier), "front-run consumes the leaf nullifier");
        assertEq(rollup.pendingWithdrawals(recipient), amount, "recipient credited by the front-run tx");
        assertEq(rollup.totalEscrowed(), escrowBefore - amount, "escrow debited exactly once");

        // The relay's identical transaction now reverts (receipt.success == false), which the
        // off-chain `validate_payout_confirmation` rejects permanently.
        vm.prank(relay);
        vm.expectRevert(IntmaxRollup.WithdrawalNullifierUsed.selector);
        rollup.withdrawNative(ws, prover, wproof);

        assertEq(rollup.pendingWithdrawals(recipient), amount, "no second credit after revert");
        assertEq(rollup.totalEscrowed(), escrowBefore - amount, "escrow unchanged by reverted relay tx");
        emit log_named_uint("credited amount", amount);
        emit log_string(
            "POC: zero-balance observer front-ran withdrawNative; relay tx reverts WithdrawalNullifierUsed"
        );
    }
}
