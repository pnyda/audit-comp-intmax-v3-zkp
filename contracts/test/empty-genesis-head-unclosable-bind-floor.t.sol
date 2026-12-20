// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IntmaxRollup} from "../src/IntmaxRollup.sol";
import {BlobKZGVerifierExt} from "../src/BlobKZGVerifier.sol";
import {CloseFundingMaterializer} from "../src/CloseFundingMaterializer.sol";
import {
    ChannelSettlementManager,
    IChannelRegistry,
    IChannelSettlementVerifier
} from "../src/ChannelSettlementManager.sol";
import {ChannelSettlementVerifier} from "../src/ChannelSettlementVerifier.sol";
import {IPinnedMleVerifierV2} from "../src/IPinnedMleVerifierV2.sol";
import {PinnedMleVerifierV2} from "@mle/PinnedMleVerifierV2.sol";
import {FixtureLib} from "../script/FixtureLib.sol";

/// @notice Zero-mock PoC for `empty-genesis-head-unclosable-bind-floor`.
///         Uses 100% unmodified `IntmaxRollup`, `BlobKZGVerifierExt`, `PinnedMleVerifierV2`,
///         `ChannelSettlementVerifier`, `CloseFundingMaterializer`, and `ChannelSettlementManager`
///         with real validity, `CloseAssetBacking`, and `ChannelClose` MLE/WHIR proofs.
contract EmptyGenesisHeadUnclosableBindFloorTest is Test {
    uint32 internal constant CHANNEL_2 = 2;
    uint64 internal constant CHALLENGE_PERIOD = 1 days;
    uint256 internal constant STAKE = 1 ether;

    address internal poster = makeAddr("poster");
    address internal treasury = makeAddr("treasury");
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address internal carol = makeAddr("carol");
    address internal depositor = makeAddr("stranded_depositor");

    IPinnedMleVerifierV2 internal validityAdapter;
    IPinnedMleVerifierV2 internal backingAdapter;
    IPinnedMleVerifierV2 internal closeAdapter;
    IPinnedMleVerifierV2 internal cancelAdapter;

    bool internal fixturesReady;

    function _root() internal view returns (string memory) {
        return string.concat(vm.projectRoot(), "/test/data/");
    }

    function _pocDir() internal view returns (string memory) {
        return string.concat(_root(), "empty-genesis-head-unclosable-bind-floor/");
    }

    function _lifecycleJson() internal view returns (string memory) {
        return vm.readFile(string.concat(_root(), "close_lifecycle.json"));
    }

    function _validityMleJson() internal view returns (string memory) {
        return vm.readFile(string.concat(_root(), "close_lifecycle_validity_mle.json"));
    }

    function _sidecarJson() internal view returns (string memory) {
        return vm.readFile(string.concat(_pocDir(), "kzg_sidecar.json"));
    }

    function _closeIntentJson() internal view returns (string memory) {
        return vm.readFile(string.concat(_pocDir(), "close_intent.json"));
    }

    function _closeMleJson() internal view returns (string memory) {
        return vm.readFile(string.concat(_pocDir(), "close_intent_mle.json"));
    }

    function _backingMleJson() internal view returns (string memory) {
        return vm.readFile(string.concat(_pocDir(), "backing_mle.json"));
    }

    function _deployAdapter(string memory absPath) internal returns (IPinnedMleVerifierV2) {
        (, PinnedMleVerifierV2 adapter) = FixtureLib.deployPinnedMleV2(vm.readFile(absPath));
        return IPinnedMleVerifierV2(address(adapter));
    }

    function setUp() public {
        string memory root = _root();
        string memory pocDir = _pocDir();
        if (
            !vm.exists(string.concat(pocDir, "backing_mle.json"))
                || !vm.exists(string.concat(pocDir, "close_intent_mle.json"))
                || !vm.exists(string.concat(pocDir, "kzg_sidecar.json"))
        ) {
            fixturesReady = false;
            return;
        }

        validityAdapter = _deployAdapter(string.concat(root, "close_lifecycle_validity_mle_config.json"));
        backingAdapter = _deployAdapter(string.concat(pocDir, "backing_mle_config.json"));
        closeAdapter = _deployAdapter(string.concat(pocDir, "close_intent_mle_config.json"));
        cancelAdapter = _deployAdapter(string.concat(root, "cancel_close_mle_config.json"));

        fixturesReady = true;
    }

    function _deployStack()
        internal
        returns (
            IntmaxRollup rollup,
            ChannelSettlementVerifier settlementVerifier,
            CloseFundingMaterializer materializer
        )
    {
        bytes32 genesis = vm.parseJsonBytes32(_lifecycleJson(), ".genesis_state_root");
        rollup = new IntmaxRollup(treasury, validityAdapter, backingAdapter, genesis, 0.1 ether, 0.001 ether);
        rollup.setKzgVerifier(new BlobKZGVerifierExt());
        rollup.setBlockProducer(poster, true);
        settlementVerifier =
            new ChannelSettlementVerifier(closeAdapter, validityAdapter, backingAdapter, cancelAdapter);
        materializer = new CloseFundingMaterializer(rollup, backingAdapter, backingAdapter, backingAdapter);
    }

    function _registerChannel1AndBind(
        IntmaxRollup rollup,
        ChannelSettlementVerifier settlementVerifier,
        CloseFundingMaterializer materializer
    ) internal returns (ChannelSettlementManager manager1) {
        string memory lifecycleJson = _lifecycleJson();
        uint32 cid = uint32(vm.parseJsonUint(lifecycleJson, ".registration.channel_id"));
        uint8 bpSlot = uint8(vm.parseJsonUint(lifecycleJson, ".registration.bp_member_slot"));
        bytes32[] memory pkGs = vm.parseJsonBytes32Array(lifecycleJson, ".registration.member_pk_gs");
        bytes32[] memory pkBs = vm.parseJsonBytes32Array(lifecycleJson, ".registration.member_pk_bs");
        bytes32[] memory regevs = vm.parseJsonBytes32Array(lifecycleJson, ".registration.regev_pk_digests");
        address[] memory recips = vm.parseJsonAddressArray(lifecycleJson, ".registration.recipients");
        rollup.registerChannel(cid, bpSlot, 0, pkGs, pkBs, regevs, recips);

        ChannelSettlementManager.MemberBinding[] memory bindings =
            new ChannelSettlementManager.MemberBinding[](pkGs.length);
        for (uint256 i; i < pkGs.length; ++i) {
            bindings[i] = ChannelSettlementManager.MemberBinding({pkG: pkGs[i], recipient: recips[i]});
        }
        manager1 = new ChannelSettlementManager(
            bytes4(cid),
            bpSlot,
            pkGs[bpSlot],
            0,
            bytes32(0),
            CHALLENGE_PERIOD,
            0.1 ether,
            0,
            IChannelSettlementVerifier(address(settlementVerifier)),
            IChannelRegistry(address(rollup)),
            address(materializer),
            bindings
        );
        rollup.registerSettlementManager(address(manager1));
    }

    function _registerChannel2AndBind(
        IntmaxRollup rollup,
        ChannelSettlementVerifier settlementVerifier,
        CloseFundingMaterializer materializer
    ) internal returns (ChannelSettlementManager manager2) {
        bytes32[] memory pkGs = vm.parseJsonBytes32Array(_closeIntentJson(), ".member_pk_gs");
        uint256 n = pkGs.length;
        bytes32[] memory pkBs = new bytes32[](n);
        bytes32[] memory regevs = new bytes32[](n);
        address[] memory recips = new address[](n);
        recips[0] = alice;
        recips[1] = bob;
        recips[2] = carol;
        ChannelSettlementManager.MemberBinding[] memory bindings =
            new ChannelSettlementManager.MemberBinding[](n);
        for (uint256 i; i < n; ++i) {
            pkBs[i] = bytes32(uint256(0x2000 + i));
            regevs[i] = bytes32(uint256(0x3000 + i));
            bindings[i] = ChannelSettlementManager.MemberBinding({pkG: pkGs[i], recipient: recips[i]});
        }
        rollup.registerChannel(CHANNEL_2, 0, 0, pkGs, pkBs, regevs, recips);

        manager2 = new ChannelSettlementManager(
            bytes4(CHANNEL_2),
            0,
            pkGs[0],
            0,
            bytes32(0),
            CHALLENGE_PERIOD,
            0.1 ether,
            0,
            IChannelSettlementVerifier(address(settlementVerifier)),
            IChannelRegistry(address(rollup)),
            address(materializer),
            bindings
        );
        rollup.registerSettlementManager(address(manager2));
    }

    function _advanceChannel1ToFinalizedBlock3(IntmaxRollup rollup) internal {
        string memory lifecycleJson = _lifecycleJson();
        string memory sidecarJson = _sidecarJson();
        bytes32[] memory blobHashes = vm.parseJsonBytes32Array(sidecarJson, ".versioned_hashes");
        bytes memory sidecars = vm.parseJsonBytes(sidecarJson, ".sidecars");
        vm.blobhashes(blobHashes);
        vm.deal(poster, 10 ether);

        bytes32 finalRoot = vm.parseJsonBytes32(lifecycleJson, ".final_state_root");
        bytes memory vproof = FixtureLib.parseCompactProofV2(_validityMleJson());
        bytes32 proofHash = keccak256(vproof);
        uint32 proofLength = uint32(vproof.length);

        _postRound(rollup, 0, proofHash, proofLength, finalRoot);

        {
            address dep = vm.parseJsonAddress(lifecycleJson, ".deposit.depositor");
            bytes32 recip = vm.parseJsonBytes32(lifecycleJson, ".deposit.recipient");
            uint32 tok = uint32(vm.parseJsonUint(lifecycleJson, ".deposit.token_index"));
            uint256 amt = vm.parseUint(vm.parseJsonString(lifecycleJson, ".deposit.amount"));
            bytes32 aux = vm.parseJsonBytes32(lifecycleJson, ".deposit.aux_data");
            vm.deal(dep, amt);
            vm.prank(dep);
            rollup.deposit{value: amt}(recip, tok, amt, aux);
        }

        _postRound(rollup, 1, proofHash, proofLength, finalRoot);
        uint256 finalSubId = _postRound(rollup, 2, proofHash, proofLength, finalRoot);

        rollup.attestProofData(finalSubId, vproof, sidecars);
        IntmaxRollup.ValidityPublicInputs memory vpis = IntmaxRollup.ValidityPublicInputs({
            initialBlockNumber: uint64(vm.parseJsonUint(lifecycleJson, ".vpis.initial_block_number")),
            initialBlockChain: vm.parseJsonBytes32(lifecycleJson, ".vpis.initial_block_chain"),
            initialExtCommitment: vm.parseJsonBytes32(lifecycleJson, ".vpis.initial_ext_commitment"),
            finalBlockNumber: uint64(vm.parseJsonUint(lifecycleJson, ".vpis.final_block_number")),
            finalBlockChain: vm.parseJsonBytes32(lifecycleJson, ".vpis.final_block_chain"),
            finalExtCommitment: vm.parseJsonBytes32(lifecycleJson, ".vpis.final_ext_commitment"),
            prover: vm.parseJsonAddress(lifecycleJson, ".vpis.prover")
        });
        assertTrue(rollup.finalize(finalSubId, finalRoot, vpis, vproof), "real finalize failed");
        assertEq(rollup.blockNumber(), 3, "rollup head == 3");
        assertEq(rollup.latestFinalizedBlockNumber(), 3, "finalized head == 3");
    }

    function _postRound(IntmaxRollup rollup, uint256 i, bytes32 proofHash, uint32 proofLength, bytes32 stateRoot)
        internal
        returns (uint256 subId)
    {
        string memory lifecycleJson = _lifecycleJson();
        string memory base = string.concat(".blocks[", vm.toString(i), "]");
        uint256[] memory keyIdsU = FixtureLib.parseUintArray(lifecycleJson, string.concat(base, ".key_ids"));
        uint32[] memory keyIds = new uint32[](keyIdsU.length);
        for (uint256 j; j < keyIdsU.length; ++j) {
            keyIds[j] = uint32(keyIdsU[j]);
        }
        IntmaxRollup.SubBlock[] memory subBlocks = new IntmaxRollup.SubBlock[](1);
        subBlocks[0] = IntmaxRollup.SubBlock({
            channelId: uint32(vm.parseJsonUint(lifecycleJson, string.concat(base, ".channel_id"))),
            timestamp: uint64(vm.parseJsonUint(lifecycleJson, string.concat(base, ".timestamp"))),
            txTreeRoot: vm.parseJsonBytes32(lifecycleJson, string.concat(base, ".tx_tree_root")),
            keyIds: keyIds
        });
        subId = rollup.nextSubmissionId();
        bytes32 pin = rollup.pendingChainsPin();
        vm.prank(poster);
        rollup.postBlockAndSubmit{value: STAKE}(subBlocks, proofHash, proofLength, stateRoot, pin);
    }

    function _parseGenesisIntent() internal view returns (ChannelSettlementManager.CloseIntent memory intent) {
        string memory j = _closeIntentJson();
        string[] memory rawAmounts = vm.parseJsonStringArray(j, ".channel_fund_amounts");
        uint256[] memory rawReg = vm.parseJsonUintArray(j, ".token_registry");
        for (uint256 i; i < 10; ++i) {
            intent.channelFundAmounts[i] = vm.parseUint(rawAmounts[i]);
            intent.tokenRegistry[i] = uint32(rawReg[i]);
        }
        intent.closeNonce = uint64(vm.parseJsonUint(j, ".close_nonce"));
        intent.finalEpoch = uint64(vm.parseJsonUint(j, ".final_epoch"));
        intent.finalSmallBlockNumber = uint64(vm.parseJsonUint(j, ".final_small_block_number"));
        intent.closeFreezeNonce = uint64(vm.parseJsonUint(j, ".close_freeze_nonce"));
        intent.finalChannelStateDigest = vm.parseJsonBytes32(j, ".final_channel_state_digest");
        intent.finalBalanceStateH1 = vm.parseJsonBytes32(j, ".final_balance_state_h1");
        intent.tokenCount = uint8(vm.parseJsonUint(j, ".token_count"));
        intent.channelFundIntmaxStateRoot = vm.parseJsonBytes32(j, ".channel_fund_intmax_state_root");
        intent.burnTxHash = vm.parseJsonBytes32(j, ".burn_tx_hash");
        intent.closeWithdrawalDigest = vm.parseJsonBytes32(j, ".close_withdrawal_digest");
        intent.snapshotMediumBlockNumber = uint64(vm.parseJsonUint(j, ".snapshot_medium_block_number"));
        intent.finalStateVersion = uint64(vm.parseJsonUint(j, ".final_state_version"));
        intent.finalSettledTxChain = vm.parseJsonBytes32(j, ".final_settled_tx_chain");
        intent.finalSettledTxAccumulatorRoot = vm.parseJsonBytes32(j, ".final_settled_tx_accumulator_root");
    }

    /// Control: channel 2 bound at head 0. The real empty-genesis `CloseAssetBacking` (`block_r = 0`)
    /// and real `ChannelClose` MLE proofs close and materialize the channel cleanly.
    function test_control_boundAtZero_genesisClosesAndMaterializes() external {
        require(
            fixturesReady,
            "missing fixtures: run `cargo run --release --features \"close-fixture-bin authenticated-tail-receive\" --example empty-genesis-head-unclosable-bind-floor`"
        );
        (IntmaxRollup rollup, ChannelSettlementVerifier sv, CloseFundingMaterializer materializer) = _deployStack();
        ChannelSettlementManager manager2 = _registerChannel2AndBind(rollup, sv, materializer);
        assertEq(materializer.lastPostedBlock(CHANNEL_2), 0, "bound at head 0");

        bytes memory backingProof = FixtureLib.parseCompactProofV2(_backingMleJson());
        bytes memory closeProof = FixtureLib.parseCompactProofV2(_closeMleJson());
        ChannelSettlementManager.CloseIntent memory g = _parseGenesisIntent();

        materializer.attestSignedHeadBacking(manager2, backingProof);
        uint64 fn0 = manager2.currentCloseFreezeNonce();
        uint64 fv0 = manager2.highestCancelledRevivedStateVersion();
        vm.prank(alice);
        manager2.requestClose(fn0, fv0);
        vm.warp(block.timestamp + manager2.GRACE_BEFORE_PROCESS_SECS() + 1);

        manager2.submitCloseIntent(g, closeProof);
        vm.warp(block.timestamp + CHALLENGE_PERIOD + 1);
        manager2.finalizeCloseGuarded(
            manager2.getPendingClose().closeIntentDigest, manager2.closeRequestGeneration()
        );
        assertEq(
            uint8(manager2.channelStatus()),
            uint8(ChannelSettlementManager.ChannelLifecycleStatus.Closed),
            "channel 2 closed"
        );
        materializer.materializeSignedHead(manager2, backingProof);
        assertEq(
            materializer.materializedChannelExit(CHANNEL_2),
            manager2.finalizedCloseIntentDigest(),
            "channel 2 exit materialized"
        );
    }

    /// Bug: channel 1 advances the real `IntmaxRollup` to finalized block 3 via real validity MLE +
    /// real KZG attestation. Channel 2 is then bound on the shared materializer at head 3. The exact
    /// same real empty-genesis `CloseAssetBacking` and `ChannelClose` MLE proofs deadlock channel 2
    /// permanently in `ClosePending`, trapping a real 5 ETH L1 deposit in `rollup.totalEscrowed()`.
    function test_bug_boundAtThree_closePendingForeverDepositFrozen() external {
        require(
            fixturesReady,
            "missing fixtures: run `cargo run --release --features \"close-fixture-bin authenticated-tail-receive\" --example empty-genesis-head-unclosable-bind-floor`"
        );
        (IntmaxRollup rollup, ChannelSettlementVerifier sv, CloseFundingMaterializer materializer) = _deployStack();
        _registerChannel1AndBind(rollup, sv, materializer);
        _advanceChannel1ToFinalizedBlock3(rollup);

        // Channel 2 is the second channel on the shared rollup, bound at finalized head 3.
        ChannelSettlementManager manager2 = _registerChannel2AndBind(rollup, sv, materializer);
        assertEq(materializer.lastPostedBlock(CHANNEL_2), 3, "bindManager seeded floor to global head 3");

        // Real 5 ETH L1 deposit into rollup escrow for channel 2, never imported.
        uint256 escrowBefore = rollup.totalEscrowed();
        vm.deal(depositor, 5 ether);
        vm.prank(depositor);
        rollup.deposit{value: 5 ether}(bytes32(uint256(uint160(depositor))), 0, 5 ether, bytes32(0));
        assertEq(rollup.totalEscrowed(), escrowBefore + 5 ether, "5 ETH escrowed in real rollup");

        bytes memory backingProof = FixtureLib.parseCompactProofV2(_backingMleJson());
        bytes memory closeProof = FixtureLib.parseCompactProofV2(_closeMleJson());
        ChannelSettlementManager.CloseIntent memory g = _parseGenesisIntent();

        // Backing receipt is accepted at attestation time (`processedSend = 0`).
        materializer.attestSignedHeadBacking(manager2, backingProof);

        // Request close -> manager enters ClosePending.
        uint64 fn1 = manager2.currentCloseFreezeNonce();
        uint64 fv1 = manager2.highestCancelledRevivedStateVersion();
        vm.prank(alice);
        manager2.requestClose(fn1, fv1);
        vm.warp(block.timestamp + manager2.GRACE_BEFORE_PROCESS_SECS() + 1);
        assertEq(
            uint8(manager2.channelStatus()),
            uint8(ChannelSettlementManager.ChannelLifecycleStatus.ClosePending)
        );

        // Real ChannelClose MLE proof passes cryptographic verification, then `requireSignedHeadBacking`
        // reverts `BackingProofNotAttested` because `processedSend (0) < lastPostedBlock (3)`.
        vm.expectRevert(CloseFundingMaterializer.BackingProofNotAttested.selector);
        manager2.submitCloseIntent(g, closeProof);

        // Permanent deadlock: no pending close -> no cancel, no finalize, no second request.
        ChannelSettlementManager.CancelCloseRequest memory req;
        vm.expectRevert(ChannelSettlementManager.CloseNotActive.selector);
        manager2.cancelClose(req, "");
        uint64 gen = manager2.closeRequestGeneration();
        vm.expectRevert(ChannelSettlementManager.CloseNotActive.selector);
        manager2.finalizeCloseGuarded(bytes32(0), gen);
        uint64 n = manager2.currentCloseFreezeNonce();
        uint64 f = manager2.highestCancelledRevivedStateVersion();
        vm.prank(alice);
        vm.expectRevert(ChannelSettlementManager.ChannelAlreadyFrozen.selector);
        manager2.requestClose(n, f);

        // A year later nothing has changed; the late-deposit refund lane is unreachable.
        vm.warp(block.timestamp + 365 days);
        vm.expectRevert(CloseFundingMaterializer.BackingProofNotAttested.selector);
        manager2.submitCloseIntent(g, closeProof);
        vm.expectRevert(CloseFundingMaterializer.ChannelExitManagerNotClosed.selector);
        materializer.claimLateDeposit(manager2, "");
        assertEq(rollup.totalEscrowed(), escrowBefore + 5 ether, "5 ETH permanently trapped in escrow");
        assertEq(
            uint8(manager2.channelStatus()),
            uint8(ChannelSettlementManager.ChannelLifecycleStatus.ClosePending)
        );
    }
}
