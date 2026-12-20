// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IntmaxRollup} from "../src/IntmaxRollup.sol";
import {BlobKZGVerifierExt} from "../src/BlobKZGVerifier.sol";
import {
    ChannelSettlementManager,
    IChannelRegistry,
    IChannelSettlementVerifier
} from "../src/ChannelSettlementManager.sol";
import {ChannelSettlementVerifier} from "../src/ChannelSettlementVerifier.sol";
import {CloseFundingMaterializer} from "../src/CloseFundingMaterializer.sol";
import {IPinnedMleVerifierV2} from "../src/IPinnedMleVerifierV2.sol";
import {PinnedMleVerifierV2} from "@mle/PinnedMleVerifierV2.sol";
import {FixtureLib} from "../script/FixtureLib.sol";

/// @notice Zero-mock PoC demonstrating that a real `IntmaxRollup.deposit` above `type(uint64).max`
///         (19 ETH) is permanently locked on a real closed channel because
///         `CloseFundingMaterializer.claimLateDeposit` reverts on any non-zero upper amount limb
///         (`pi[40..46]`), even when backed by a real cryptographically verified `LateDepositCircuit`
///         MLE/WHIR proof.
contract ExtInH02L1DepositExceedingU64MaxLockedOnClosedChannelTest is Test {
    uint64 internal constant CHALLENGE_PERIOD = 1 days;

    IntmaxRollup internal rollup;
    CloseFundingMaterializer internal materializer;
    ChannelSettlementVerifier internal settlementVerifier;
    ChannelSettlementManager internal manager;

    uint32 internal channelId;
    address internal alice;
    address internal bob;
    address internal carol;
    address internal depositor;
    bool internal fixturesReady;

    function _pocDir() internal view returns (string memory) {
        return string.concat(
            vm.projectRoot(),
            "/test/data/ext-in-h-02-l1-deposit-exceeding-u64-max-locked-on-closed-channel/"
        );
    }

    function _descJson() internal view returns (string memory) {
        return vm.readFile(string.concat(_pocDir(), "descriptor.json"));
    }

    function _closeMleJson() internal view returns (string memory) {
        return vm.readFile(string.concat(_pocDir(), "close_intent_mle.json"));
    }

    function _backingMleJson() internal view returns (string memory) {
        return vm.readFile(string.concat(_pocDir(), "backing_mle.json"));
    }

    function _lateOverflowMleJson() internal view returns (string memory) {
        return vm.readFile(string.concat(_pocDir(), "late_deposit_overflow_mle.json"));
    }

    function _lateControlMleJson() internal view returns (string memory) {
        return vm.readFile(string.concat(_pocDir(), "late_deposit_control_mle.json"));
    }

    function _deployAdapter(string memory absPath) internal returns (IPinnedMleVerifierV2) {
        (, PinnedMleVerifierV2 adapter) = FixtureLib.deployPinnedMleV2(vm.readFile(absPath));
        return IPinnedMleVerifierV2(address(adapter));
    }

    function setUp() external {
        alice = makeAddr("alice");
        bob = makeAddr("bob");
        carol = makeAddr("carol");

        string memory pocDir = _pocDir();
        if (
            !vm.exists(string.concat(pocDir, "descriptor.json"))
                || !vm.exists(string.concat(pocDir, "late_deposit_overflow_mle.json"))
                || !vm.exists(string.concat(pocDir, "late_deposit_control_mle.json"))
        ) {
            fixturesReady = false;
            return;
        }

        string memory descJson = _descJson();
        channelId = uint32(vm.parseJsonUint(descJson, ".channel_id"));
        depositor = vm.parseJsonAddress(descJson, ".depositor");
        bytes32 genesisExt = vm.parseJsonBytes32(descJson, ".genesis_ext_commitment");

        IPinnedMleVerifierV2 closeMle = _deployAdapter(string.concat(pocDir, "close_intent_mle_config.json"));
        IPinnedMleVerifierV2 backingMle = _deployAdapter(string.concat(pocDir, "backing_mle_config.json"));
        IPinnedMleVerifierV2 lateDepositMle =
            _deployAdapter(string.concat(pocDir, "late_deposit_mle_config.json"));
        IPinnedMleVerifierV2 cancelMle =
            _deployAdapter(string.concat(vm.projectRoot(), "/test/data/cancel_close_mle_config.json"));

        rollup = new IntmaxRollup(address(this), backingMle, closeMle, genesisExt, 0.1 ether, 0.001 ether);
        rollup.setKzgVerifier(new BlobKZGVerifierExt());

        settlementVerifier = new ChannelSettlementVerifier(closeMle, backingMle, lateDepositMle, cancelMle);
        materializer = new CloseFundingMaterializer(rollup, backingMle, backingMle, lateDepositMle);

        bytes32[] memory memberPkGs = vm.parseJsonBytes32Array(descJson, ".member_pk_gs");
        uint256 n = memberPkGs.length;
        bytes32[] memory pkBs = new bytes32[](n);
        bytes32[] memory regevPkDigests = new bytes32[](n);
        address[] memory recipients = new address[](n);
        recipients[0] = alice;
        recipients[1] = bob;
        recipients[2] = carol;

        ChannelSettlementManager.MemberBinding[] memory bindings =
            new ChannelSettlementManager.MemberBinding[](n);
        for (uint256 i; i < n; ++i) {
            pkBs[i] = bytes32(uint256(0x22220001 + i));
            regevPkDigests[i] = bytes32(uint256(0x33330001 + i));
            bindings[i] = ChannelSettlementManager.MemberBinding({pkG: memberPkGs[i], recipient: recipients[i]});
        }

        rollup.registerChannel(channelId, 0, 0, memberPkGs, pkBs, regevPkDigests, recipients);

        manager = new ChannelSettlementManager(
            bytes4(channelId),
            0,
            memberPkGs[0],
            0,
            bytes32(0),
            CHALLENGE_PERIOD,
            9,
            25,
            IChannelSettlementVerifier(address(settlementVerifier)),
            IChannelRegistry(address(rollup)),
            address(materializer),
            bindings
        );

        rollup.registerSettlementManager(address(manager));
        assertEq(rollup.channelExitMaterializer(), address(materializer), "materializer installed");
        assertEq(materializer.managerOfChannel(channelId), address(manager), "manager bound");
        fixturesReady = true;
    }

    /// Main PoC: real `IntmaxRollup.deposit{value: 19 ether}` succeeds, the channel closes and
    /// materializes via real `CloseAssetBacking` + `ChannelClose` MLE proofs, and `claimLateDeposit`
    /// with a real `LateDepositCircuit` MLE proof for the 19 ETH deposit reverts `InvalidLateDeposit`
    /// because upper amount limb `pi[45]` is 1. The 19 ETH stays permanently locked in L1 escrow.
    function test_depositAboveU64MaxIsPermanentlyLockedAfterChannelClose() external {
        require(
            fixturesReady,
            "missing fixtures: run `cargo run --release --features \"close-fixture-bin authenticated-tail-receive\" --example ext-in-h-02-l1-deposit-exceeding-u64-max-locked-on-closed-channel`"
        );
        string memory descJson = _descJson();
        uint256 bootstrapAmount = vm.parseUint(vm.parseJsonString(descJson, ".bootstrap_amount"));
        uint256 amount = vm.parseUint(vm.parseJsonString(descJson, ".overflow_amount"));
        bytes32 initialBalance = vm.parseJsonBytes32(descJson, ".initial_balance_commitment");
        bytes32 nullifier = vm.parseJsonBytes32(descJson, ".overflow_nullifier");

        assertGt(amount, type(uint64).max, "19 ETH exceeds uint64 max");
        emit log_named_uint("type(uint64).max (wei)", type(uint64).max);
        emit log_named_uint("deposit amount (wei)", amount);

        vm.deal(depositor, bootstrapAmount + amount);
        vm.startPrank(depositor);
        rollup.deposit{value: bootstrapAmount}(bytes32(uint256(uint160(depositor))), 0, bootstrapAmount, bytes32(0));
        rollup.deposit{value: amount}(bytes32(uint256(uint160(depositor))), 0, amount, bytes32(0));
        vm.stopPrank();
        assertEq(rollup.totalEscrowed(), bootstrapAmount + amount, "real deposits accepted into escrow");

        bytes32 closeDigest = _closeAndMaterialize(initialBalance);
        emit log_named_bytes32("materializedChannelExit", closeDigest);
        assertEq(rollup.totalEscrowed(), amount, "materialization left unimported 19 ETH in escrow");

        bytes memory overflowProof = FixtureLib.parseCompactProofV2(_lateOverflowMleJson());
        uint256[] memory authenticated =
            materializer.lateDepositMleVerifier().verifyCompactPublicInputs(overflowProof);
        emit log_named_uint("authenticated real LateDeposit PI[45] upper limb", authenticated[45]);
        assertEq(authenticated[45], 1, "real MLE proof carries non-zero upper limb pi[45] == 1");

        // The real production decoder rejects every amount whose limbs [40..46] are non-zero.
        vm.expectRevert(CloseFundingMaterializer.InvalidLateDeposit.selector);
        materializer.claimLateDeposit(manager, overflowProof);

        // No recovery path ran: escrow, pending ledger, cursor, anchor and nullifier are untouched.
        assertEq(rollup.totalEscrowed(), amount, "19 ETH permanently locked in escrow");
        assertEq(rollup.pendingWithdrawals(depositor), 0, "depositor was not credited");
        assertEq(materializer.lateBalanceStateCommitment(channelId), initialBalance, "cursor untouched");
        assertEq(materializer.lateBalanceAnchorBlock(channelId), 0, "anchor untouched");
        assertFalse(materializer.lateReceiveNullifierUsed(channelId, nullifier), "nullifier unused");
        vm.expectRevert(IntmaxRollup.NothingToWithdraw.selector);
        vm.prank(depositor);
        rollup.withdraw(1);
        emit log_string("claimLateDeposit reverted InvalidLateDeposit on real 19 ETH MLE proof");
    }

    /// Control: the exact same channel/close/materializer flow refunds a sub-`uint64` deposit
    /// (1_000_000 wei) using a real `LateDepositCircuit` MLE proof and pays out via `rollup.withdraw`.
    function test_controlSubU64DepositIsRefundableThroughSameLane() external {
        require(
            fixturesReady,
            "missing fixtures: run `cargo run --release --features \"close-fixture-bin authenticated-tail-receive\" --example ext-in-h-02-l1-deposit-exceeding-u64-max-locked-on-closed-channel`"
        );
        string memory descJson = _descJson();
        uint256 bootstrapAmount = vm.parseUint(vm.parseJsonString(descJson, ".bootstrap_amount"));
        uint256 amount = vm.parseUint(vm.parseJsonString(descJson, ".control_amount"));
        bytes32 initialBalance = vm.parseJsonBytes32(descJson, ".initial_balance_commitment");
        bytes32 nullifier = vm.parseJsonBytes32(descJson, ".control_nullifier");
        bytes32 nextCommitment = vm.parseJsonBytes32(descJson, ".control_next_commitment");

        assertLe(amount, type(uint64).max, "control amount fits uint64");
        vm.deal(depositor, 1 ether);
        vm.startPrank(depositor);
        rollup.deposit{value: bootstrapAmount}(bytes32(uint256(uint160(depositor))), 0, bootstrapAmount, bytes32(0));
        rollup.deposit{value: amount}(bytes32(uint256(uint160(depositor))), 0, amount, bytes32(0));
        vm.stopPrank();

        _closeAndMaterialize(initialBalance);
        assertEq(rollup.totalEscrowed(), amount);

        bytes memory controlProof = FixtureLib.parseCompactProofV2(_lateControlMleJson());
        materializer.claimLateDeposit(manager, controlProof);

        assertEq(rollup.pendingWithdrawals(depositor), amount, "depositor credited by real late-deposit proof");
        assertEq(materializer.lateBalanceStateCommitment(channelId), nextCommitment, "cursor advanced");
        assertTrue(materializer.lateReceiveNullifierUsed(channelId, nullifier), "nullifier consumed");
        assertEq(rollup.totalEscrowed(), 0, "escrow debited by the refund");

        uint256 balanceBefore = depositor.balance;
        vm.prank(depositor);
        rollup.withdraw(amount);
        assertEq(depositor.balance, balanceBefore + amount, "depositor recovered the control deposit");
        emit log_named_uint("control refunded amount (wei)", amount);
    }

    function _closeAndMaterialize(bytes32 expectedInitialBalance) internal returns (bytes32 closeDigest) {
        bytes memory backingProof = FixtureLib.parseCompactProofV2(_backingMleJson());
        bytes memory closeProof = FixtureLib.parseCompactProofV2(_closeMleJson());

        materializer.attestSignedHeadBacking(manager, backingProof);

        uint64 fn = manager.currentCloseFreezeNonce();
        uint64 fv = manager.highestCancelledRevivedStateVersion();
        vm.prank(alice);
        manager.requestClose(fn, fv);
        vm.warp(block.timestamp + manager.GRACE_BEFORE_PROCESS_SECS() + 1);

        ChannelSettlementManager.CloseIntent memory intent = _parseIntent();
        manager.submitCloseIntent(intent, closeProof);

        ChannelSettlementManager.PendingClose memory pending = manager.getPendingClose();
        vm.warp(block.timestamp + manager.CHALLENGE_PERIOD_SECS() + 1);
        manager.finalizeCloseGuarded(pending.closeIntentDigest, manager.closeRequestGeneration());
        assertEq(
            uint8(manager.channelStatus()),
            uint8(ChannelSettlementManager.ChannelLifecycleStatus.Closed),
            "manager closed"
        );

        materializer.materializeSignedHead(manager, backingProof);
        closeDigest = manager.finalizedCloseIntentDigest();
        assertEq(materializer.materializedChannelExit(channelId), closeDigest, "channel exit materialized");
        assertEq(materializer.lateBalanceStateCommitment(channelId), expectedInitialBalance, "late cursor initialized");
        assertEq(materializer.lateBalanceAnchorBlock(channelId), 0, "late anchor initialized");
    }

    function _parseIntent() internal view returns (ChannelSettlementManager.CloseIntent memory intent) {
        string memory descJson = _descJson();
        string[] memory rawAmounts = vm.parseJsonStringArray(descJson, ".channel_fund_amounts");
        uint256[] memory rawReg = vm.parseJsonUintArray(descJson, ".token_registry");
        uint256[10] memory amounts;
        uint32[10] memory reg;
        for (uint256 i; i < 10; ++i) {
            amounts[i] = vm.parseUint(rawAmounts[i]);
            reg[i] = uint32(rawReg[i]);
        }
        intent = ChannelSettlementManager.CloseIntent({
            closeNonce: uint64(vm.parseJsonUint(descJson, ".close_nonce")),
            finalEpoch: uint64(vm.parseJsonUint(descJson, ".final_epoch")),
            finalSmallBlockNumber: uint64(vm.parseJsonUint(descJson, ".final_small_block_number")),
            closeFreezeNonce: uint64(vm.parseJsonUint(descJson, ".close_freeze_nonce")),
            finalChannelStateDigest: vm.parseJsonBytes32(descJson, ".final_channel_state_digest"),
            finalBalanceStateH1: vm.parseJsonBytes32(descJson, ".final_balance_state_h1"),
            channelFundAmounts: amounts,
            tokenRegistry: reg,
            tokenCount: uint8(vm.parseJsonUint(descJson, ".token_count")),
            channelFundIntmaxStateRoot: vm.parseJsonBytes32(descJson, ".channel_fund_intmax_state_root"),
            burnTxHash: vm.parseJsonBytes32(descJson, ".burn_tx_hash"),
            closeWithdrawalDigest: vm.parseJsonBytes32(descJson, ".close_withdrawal_digest"),
            snapshotMediumBlockNumber: uint64(vm.parseJsonUint(descJson, ".snapshot_medium_block_number")),
            finalStateVersion: uint64(vm.parseJsonUint(descJson, ".final_state_version")),
            finalSettledTxChain: vm.parseJsonBytes32(descJson, ".final_settled_tx_chain"),
            finalSettledTxAccumulatorRoot: vm.parseJsonBytes32(descJson, ".final_settled_tx_accumulator_root")
        });
    }
}
