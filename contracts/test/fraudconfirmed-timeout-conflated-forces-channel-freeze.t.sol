// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {IntmaxRollup} from "../src/IntmaxRollup.sol";
import {IPinnedMleVerifierV2} from "../src/IPinnedMleVerifierV2.sol";
import {BlobKZGVerifierExt} from "../src/BlobKZGVerifier.sol";
import {CloseFundingMaterializer} from "../src/CloseFundingMaterializer.sol";
import {
    ChannelSettlementManager,
    IChannelRegistry,
    IChannelSettlementVerifier
} from "../src/ChannelSettlementManager.sol";
import {ChannelSettlementVerifier} from "../src/ChannelSettlementVerifier.sol";
import {PinnedMleVerifierV2} from "@mle/PinnedMleVerifierV2.sol";
import {FixtureLib} from "../script/FixtureLib.sol";
import {WithdrawNativeE2EBase} from "./WithdrawNativeE2EBase.sol";

/// @notice Zero-mock PoC attacking the unmodified `IntmaxRollup`, `CloseFundingMaterializer`,
///         `ChannelSettlementManager`, `PinnedMleVerifierV2`, and `BlobKZGVerifierExt`:
///         proof-free timeout removal via `fraudProof` after `FINALIZE_DEADLINE_BLOCKS` (3600)
///         forfeits nothing yet emits the exact same unscoped `FraudConfirmed(id, prover)` event
///         (no fraud flag, no channel discriminator) as a proven fraud. Paired with `main.js`,
///         which feeds this event shape into the unmodified `node/` watcher and classifiers.
contract FraudConfirmedTimeoutConflatedTest is WithdrawNativeE2EBase {
    bytes32 internal constant FRAUD_CONFIRMED_TOPIC = keccak256("FraudConfirmed(uint256,address)");
    uint256 internal constant BASE_STAKE = 0.1 ether;
    uint256 internal constant POST_STAKE = 0.001 ether;
    uint256 internal constant FINALIZE_DEADLINE_BLOCKS = 3600;

    address internal producer = makeAddr("producer");
    address internal reporter = makeAddr("reporter");
    address internal treasury = makeAddr("treasury");

    IPinnedMleVerifierV2 internal validityAdapter;
    IPinnedMleVerifierV2 internal withdrawalAdapter;
    IPinnedMleVerifierV2 internal backingAdapter;
    IPinnedMleVerifierV2 internal lateInAdapter;
    IPinnedMleVerifierV2 internal lateDepAdapter;
    ChannelSettlementVerifier internal settlementVerifier;
    string internal sidecarJson;

    function _deployAdapter(string memory relPath) internal returns (IPinnedMleVerifierV2) {
        string memory json = vm.readFile(string.concat(vm.projectRoot(), "/test/data/", relPath));
        (, PinnedMleVerifierV2 adapter) = FixtureLib.deployPinnedMleV2(json);
        return IPinnedMleVerifierV2(address(adapter));
    }

    function setUp() public override {
        vm.deal(producer, 20 ether);
        vm.deal(reporter, 20 ether);

        string memory root = string.concat(vm.projectRoot(), "/test/data/");
        string memory sidecarPath = string.concat(
            root, "fraudconfirmed-timeout-conflated-forces-channel-freeze/kzg_sidecar.json"
        );
        if (!vm.exists(sidecarPath)) {
            fixturesReady = false;
            return;
        }
        sidecarJson = vm.readFile(sidecarPath);
        payoutJson = vm.readFile(string.concat(root, "withdrawal_payout.json"));
        lifecycleJson = vm.readFile(string.concat(root, "lifecycle.json"));

        validityAdapter = _deployAdapter("lifecycle_validity_mle_config.json");
        withdrawalAdapter = _deployAdapter("withdrawal_mle_config.json");
        backingAdapter = _deployAdapter("close_asset_backing_mle_config.json");
        lateInAdapter = _deployAdapter("post_close_claim_mle_config.json");
        lateDepAdapter = _deployAdapter("withdrawal_claim_mle_config.json");

        IPinnedMleVerifierV2 closeV = _deployAdapter("close_intent_mle_config.json");
        IPinnedMleVerifierV2 cancelV = _deployAdapter("cancel_close_mle_config.json");
        settlementVerifier = new ChannelSettlementVerifier(closeV, lateDepAdapter, lateInAdapter, cancelV);

        fixturesReady = true;
    }

    /// @dev Deploy an unmodified `IntmaxRollup` with real `PinnedMleVerifierV2` adapters and real
    ///      `BlobKZGVerifierExt`, register channels 7 and 9 via `registerChannel`, and bind real
    ///      `ChannelSettlementManager` instances on a real `CloseFundingMaterializer`.
    function _deployRollupWithMaterializer()
        internal
        returns (IntmaxRollup r, CloseFundingMaterializer materializer)
    {
        r = new IntmaxRollup(treasury, validityAdapter, withdrawalAdapter, bytes32(0), BASE_STAKE, POST_STAKE);
        r.setKzgVerifier(new BlobKZGVerifierExt());
        r.setBlockProducer(producer, true);

        materializer = new CloseFundingMaterializer(r, backingAdapter, lateInAdapter, lateDepAdapter);

        ChannelSettlementManager m7 = _registerAndDeployManager(r, materializer, 7, 100);
        ChannelSettlementManager m9 = _registerAndDeployManager(r, materializer, 9, 200);
        r.registerSettlementManager(address(m7));
        r.registerSettlementManager(address(m9));
        assertEq(materializer.managerOfChannel(7), address(m7), "channel 7 bound");
        assertEq(materializer.managerOfChannel(9), address(m9), "channel 9 bound");
    }

    function _registerAndDeployManager(
        IntmaxRollup r,
        CloseFundingMaterializer materializer,
        uint32 channelId,
        uint256 seed
    ) internal returns (ChannelSettlementManager mgr) {
        bytes32[] memory memberPkGs = new bytes32[](2);
        bytes32[] memory pkBs = new bytes32[](2);
        bytes32[] memory regevPkDigests = new bytes32[](2);
        address[] memory recipients = new address[](2);
        ChannelSettlementManager.MemberBinding[] memory bindings =
            new ChannelSettlementManager.MemberBinding[](2);
        for (uint256 i = 0; i < 2; i++) {
            uint256 s = seed + i + 1;
            memberPkGs[i] = bytes32(s);
            pkBs[i] = bytes32(s + 10);
            regevPkDigests[i] = bytes32(s + 20);
            recipients[i] = address(uint160(s + 30));
            bindings[i] = ChannelSettlementManager.MemberBinding({pkG: memberPkGs[i], recipient: recipients[i]});
        }
        r.registerChannel(channelId, 0, 0, memberPkGs, pkBs, regevPkDigests, recipients);

        mgr = new ChannelSettlementManager(
            bytes4(channelId),
            0,
            memberPkGs[0],
            0,
            bytes32(seed),
            1 days,
            0.1 ether,
            0,
            IChannelSettlementVerifier(address(settlementVerifier)),
            IChannelRegistry(address(r)),
            address(materializer),
            bindings
        );
    }

    function _postBatch(IntmaxRollup r, address prod, bytes32 pin, IntmaxRollup.SubBlock[] memory batch) internal {
        vm.blobhashes(vm.parseJsonBytes32Array(sidecarJson, ".invalid_versioned_hashes"));
        vm.prank(prod);
        r.postBlockAndSubmit(batch, bytes32(0), 0, bytes32(0), pin);
    }

    function _sb(uint32 ch, uint32 keyId, uint64 ts) private pure returns (IntmaxRollup.SubBlock memory) {
        uint32[] memory ids = new uint32[](1);
        ids[0] = keyId;
        return IntmaxRollup.SubBlock({channelId: ch, timestamp: ts, txTreeRoot: bytes32(uint256(ts)), keyIds: ids});
    }

    function _batchSigned7() private pure returns (IntmaxRollup.SubBlock[] memory b) {
        b = new IntmaxRollup.SubBlock[](1);
        b[0] = _sb(7, 1, 1);
    }

    function _batchMixed() private pure returns (IntmaxRollup.SubBlock[] memory b) {
        b = new IntmaxRollup.SubBlock[](3);
        b[0] = _sb(7, 1, 2);
        b[1] = _sb(9, 0, 3); // unsigned: must not advance channel 9's journal
        b[2] = _sb(7, 1, 4);
    }

    function _batchSigned9() private pure returns (IntmaxRollup.SubBlock[] memory b) {
        b = new IntmaxRollup.SubBlock[](1);
        b[0] = _sb(9, 1, 5);
    }

    function _extractFraudLogs(Vm.Log[] memory logs) internal pure returns (Vm.Log[] memory matched) {
        uint256 count;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics.length > 0 && logs[i].topics[0] == FRAUD_CONFIRMED_TOPIC) count++;
        }
        matched = new Vm.Log[](count);
        uint256 idx;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics.length > 0 && logs[i].topics[0] == FRAUD_CONFIRMED_TOPIC) {
                matched[idx++] = logs[i];
            }
        }
    }

    /// @notice At `+3600` blocks the submission survives; at `+3601` empty-proof `fraudProof`
    ///         rolls back target and later submissions, restores materializer journals, forfeits
    ///         nothing, and still emits unscoped `FraudConfirmed(1, reporter)`.
    function test_timeoutDeadlineRollbackJournalAndFraudConfirmedEvent() public {
        require(
            fixturesReady,
            "missing kzg_sidecar.json: run `cargo run --release --example fraudconfirmed-timeout-conflated-forces-channel-freeze`"
        );
        (IntmaxRollup r, CloseFundingMaterializer materializer) = _deployRollupWithMaterializer();

        vm.prank(producer);
        r.depositBond{value: 1 ether}();
        bytes32 pin = r.pendingChainsPin();

        // id 0: block 1 signed by channel 7
        _postBatch(r, producer, pin, _batchSigned7());
        // id 1: block 2 signed 7, block 3 unsigned 9, block 4 signed 7
        _postBatch(r, producer, pin, _batchMixed());
        // id 2: block 5 signed by channel 9
        _postBatch(r, producer, pin, _batchSigned9());

        assertEq(r.blockNumber(), 5, "five blocks posted");
        assertEq(materializer.lastPostedBlock(7), 4, "channel 7 journal");
        assertEq(materializer.lastPostedBlock(9), 5, "channel 9 journal");
        uint64 submittedAt = r.getSubmission(1).submittedAtBlock;

        // Exactly +3600 blocks: not timed out yet.
        vm.roll(uint256(submittedAt) + FINALIZE_DEADLINE_BLOCKS);
        IntmaxRollup.ValidityPublicInputs memory emptyPis;
        vm.prank(reporter);
        assertFalse(r.fraudProof(1, bytes32(0), emptyPis, ""), "still live at +3600");
        assertEq(r.nextSubmissionId(), 3, "nothing truncated at boundary");
        assertEq(r.blockNumber(), 5, "no rollback at boundary");

        // At +3601 blocks: proof-free timeout truncates ids 1 and 2, forfeits nothing, emits FraudConfirmed.
        vm.roll(uint256(submittedAt) + FINALIZE_DEADLINE_BLOCKS + 1);
        vm.recordLogs();
        vm.prank(reporter);
        bool removed = r.fraudProof(1, bytes32(0), emptyPis, "");
        Vm.Log[] memory fraudLogs = _extractFraudLogs(vm.getRecordedLogs());

        assertTrue(removed, "timeout removal succeeds");
        assertEq(r.nextSubmissionId(), 1, "ids 1 and 2 truncated");
        assertEq(r.blockNumber(), 1, "chain rolled back before target");
        assertTrue(r.blockHashChainAt(1) != bytes32(0), "block 1 kept");
        assertEq(r.blockHashChainAt(2), bytes32(0), "block 2 cleared");
        assertEq(r.blockHashChainAt(3), bytes32(0), "block 3 cleared");
        assertEq(r.blockHashChainAt(4), bytes32(0), "block 4 cleared");
        assertEq(r.blockHashChainAt(5), bytes32(0), "block 5 cleared");
        assertEq(materializer.lastPostedBlock(7), 1, "channel 7 journal restored to 1");
        assertEq(materializer.lastPostedBlock(9), 0, "channel 9 journal restored to 0");
        (, uint48 posted,) = r.bonds(producer);
        assertEq(posted, 1, "only surviving post counted");
        assertEq(r.pendingWithdrawals(reporter), 0, "timeout removal pays nothing");
        assertEq(r.pendingWithdrawals(treasury), 0, "timeout removal forfeits nothing");
        assertTrue(r.getSubmission(0).commitment != bytes32(0), "id 0 survives");
        assertEq(r.getSubmission(1).commitment, bytes32(0), "id 1 deleted");
        assertEq(r.getSubmission(2).commitment, bytes32(0), "id 2 deleted");

        assertEq(fraudLogs.length, 1, "timeout removal emits FraudConfirmed");
        assertEq(fraudLogs[0].topics.length, 3, "only id and prover topics");
        assertEq(uint256(fraudLogs[0].topics[1]), 1, "submission id");
        assertEq(address(uint160(uint256(fraudLogs[0].topics[2]))), reporter, "caller named as prover");
        assertEq(fraudLogs[0].data.length, 0, "no channel id or fraud flag in data");
        emit log_named_uint("FraudConfirmed emitted on proof-free timeout removal", fraudLogs.length);
    }

    /// @notice A real proven fraud (attested malformed compact proof convicted by real
    ///         `PinnedMleVerifierV2.fraudVerdictCompact` -> `ENCODED_INVALID`, bond forfeited 90/10)
    ///         and a proof-free timeout removal (zero forfeiture) emit byte-identical
    ///         `FraudConfirmed(id, caller)` event layouts.
    function test_provenFraudAndTimeoutEmitIndistinguishableEventShape() public {
        require(
            fixturesReady,
            "missing kzg_sidecar.json: run `cargo run --release --example fraudconfirmed-timeout-conflated-forces-channel-freeze`"
        );

        // Instance A: real proven fraud via real BlobKZGVerifierExt + real PinnedMleVerifierV2.
        (IntmaxRollup rFraud,) = _deployRollupWithMaterializer();
        vm.prank(producer);
        rFraud.depositBond{value: 1 ether}();

        bytes memory invalidProof = vm.parseJsonBytes(sidecarJson, ".invalid_proof");
        bytes32[] memory invalidVhs = vm.parseJsonBytes32Array(sidecarJson, ".invalid_versioned_hashes");
        bytes memory invalidSidecars = vm.parseJsonBytes(sidecarJson, ".invalid_sidecars");

        vm.blobhashes(invalidVhs);
        bytes32 pinFraud = rFraud.pendingChainsPin();
        vm.prank(producer);
        rFraud.postBlockAndSubmit(
            _batchSigned7(), keccak256(invalidProof), uint32(invalidProof.length), bytes32(0), pinFraud
        );

        // Attest the malformed proof bytes against the real EIP-4844 KZG commitment.
        rFraud.attestProofData(0, invalidProof, invalidSidecars);

        IntmaxRollup.ValidityPublicInputs memory fraudPis = IntmaxRollup.ValidityPublicInputs({
            initialBlockNumber: 0,
            initialBlockChain: rFraud.blockHashChainAt(0),
            initialExtCommitment: rFraud.latestFinalizedStateRoot(),
            finalBlockNumber: 1,
            finalBlockChain: rFraud.blockHashChainAt(1),
            finalExtCommitment: bytes32(0),
            prover: address(0)
        });

        vm.recordLogs();
        vm.prank(reporter);
        assertTrue(rFraud.fraudProof(0, bytes32(0), fraudPis, invalidProof), "real proven fraud convicts");
        Vm.Log[] memory provenLogs = _extractFraudLogs(vm.getRecordedLogs());

        uint256 expectedForfeited = BASE_STAKE + POST_STAKE;
        uint256 expectedReward = (expectedForfeited * 90) / 100;
        assertEq(rFraud.pendingWithdrawals(reporter), expectedReward, "proven fraud pays 90%");
        assertEq(rFraud.pendingWithdrawals(treasury), expectedForfeited - expectedReward, "proven fraud pays 10%");

        // Instance B: proof-free timeout removal on an identical real rollup deployment.
        (IntmaxRollup rTimeout,) = _deployRollupWithMaterializer();
        vm.prank(producer);
        rTimeout.depositBond{value: 1 ether}();
        bytes32 pinTimeout = rTimeout.pendingChainsPin();
        _postBatch(rTimeout, producer, pinTimeout, _batchSigned7());
        uint64 submittedAt = rTimeout.getSubmission(0).submittedAtBlock;

        IntmaxRollup.ValidityPublicInputs memory emptyPis;
        vm.roll(uint256(submittedAt) + FINALIZE_DEADLINE_BLOCKS + 1);
        vm.recordLogs();
        vm.prank(reporter);
        assertTrue(rTimeout.fraudProof(0, bytes32(0), emptyPis, ""), "timeout removes");
        Vm.Log[] memory timeoutLogs = _extractFraudLogs(vm.getRecordedLogs());

        assertEq(rTimeout.pendingWithdrawals(reporter), 0, "timeout pays 0");
        assertEq(rTimeout.pendingWithdrawals(treasury), 0, "timeout forfeits 0");

        // Event shape is identical: same topic0, same topic count, same indexed args, empty data.
        assertEq(provenLogs.length, 1);
        assertEq(timeoutLogs.length, 1);
        assertEq(provenLogs[0].topics.length, timeoutLogs[0].topics.length);
        assertEq(provenLogs[0].topics[0], timeoutLogs[0].topics[0]);
        assertEq(provenLogs[0].topics[1], timeoutLogs[0].topics[1]);
        assertEq(provenLogs[0].topics[2], timeoutLogs[0].topics[2]);
        assertEq(provenLogs[0].data.length, 0);
        assertEq(timeoutLogs[0].data.length, 0);
    }

    /// @notice Attack scenario A: an allow-listed block producer posts an unsigned sub-block batch
    ///         (`keyIds = [0]`, bypassing `recordPost`) with unattested proof bytes so `_verifyFraud`
    ///         cannot convict during the 3600-block window, then triggers empty-proof timeout removal
    ///         at `+3601`, emits `FraudConfirmed`, and withdraws 100% of its bond.
    function test_unsignedBatchTimesOutForfeitsNothingAndProducerRecoversFullBond() public {
        require(
            fixturesReady,
            "missing kzg_sidecar.json: run `cargo run --release --example fraudconfirmed-timeout-conflated-forces-channel-freeze`"
        );
        (IntmaxRollup r,) = _deployRollupWithMaterializer();
        uint256 bondAmount = BASE_STAKE + POST_STAKE;
        bytes memory unattestedProof = hex"deadbeef";

        IntmaxRollup.SubBlock[] memory batch = new IntmaxRollup.SubBlock[](1);
        batch[0] = _sb(7, 0, 1); // unsigned sub-block

        bytes32 pin = r.pendingChainsPin();
        uint256 prodBalBefore = producer.balance;
        vm.blobhashes(vm.parseJsonBytes32Array(sidecarJson, ".invalid_versioned_hashes"));
        vm.prank(producer);
        r.postBlockAndSubmit{value: bondAmount}(
            batch, keccak256(unattestedProof), uint32(unattestedProof.length), bytes32(0), pin
        );

        // During the 3600-block window, unattested proof bytes cannot be convicted.
        IntmaxRollup.ValidityPublicInputs memory emptyPis;
        vm.prank(reporter);
        assertFalse(r.fraudProof(0, bytes32(0), emptyPis, unattestedProof), "unattested proof cannot convict");

        // After +3601 blocks, anyone (here the producer itself) triggers empty-proof timeout removal.
        uint64 submittedAt = r.getSubmission(0).submittedAtBlock;
        vm.roll(uint256(submittedAt) + FINALIZE_DEADLINE_BLOCKS + 1);
        vm.recordLogs();
        vm.prank(producer);
        assertTrue(r.fraudProof(0, bytes32(0), emptyPis, ""), "timeout removal succeeds");
        Vm.Log[] memory fraudLogs = _extractFraudLogs(vm.getRecordedLogs());
        assertEq(fraudLogs.length, 1, "emits FraudConfirmed");
        assertEq(uint256(fraudLogs[0].topics[1]), 0, "submission id 0");
        assertEq(address(uint160(uint256(fraudLogs[0].topics[2]))), producer, "producer named as prover");

        // Full bond is unlocked and withdrawable (zero forfeiture).
        (uint96 bondLeft, uint48 posted, uint48 released) = r.bonds(producer);
        assertEq(bondLeft, bondAmount, "bond completely intact");
        assertEq(posted, 0, "posted decremented");
        assertEq(released, 0, "released unchanged");

        vm.prank(producer);
        r.withdrawBond(bondAmount);
        assertEq(producer.balance, prodBalBefore, "producer recovers 100% of bond");
    }

    /// @notice Finalized-height guard: empty-proof timeout removal cannot reach at or below
    ///         `latestFinalizedBlockNumber` (established via a real 3-block validity MLE proof
    ///         and real EIP-4844 KZG attestation), and a later timed-out submission stops at F.
    function test_finalizedGuardBlocksAtOrBelowFinalized() public {
        require(
            fixturesReady,
            "missing kzg_sidecar.json: run `cargo run --release --example fraudconfirmed-timeout-conflated-forces-channel-freeze`"
        );

        bytes32 genesis = vm.parseJsonBytes32(lifecycleJson, ".genesis_state_root");
        rollup = new IntmaxRollup(
            fraudTreasury, validityAdapter, withdrawalAdapter, genesis, BASE_STAKE, POST_STAKE
        );
        rollup.setKzgVerifier(new BlobKZGVerifierExt());
        rollup.setBlockProducer(poster, true);
        rollup.setBlockProducer(producer, true);
        vm.deal(poster, 10 ether);

        bytes memory vproof = FixtureLib.parseCompactProofV2(_validityMleJson());
        bytes32[] memory validVhs = vm.parseJsonBytes32Array(sidecarJson, ".valid_versioned_hashes");
        bytes memory validSidecars = vm.parseJsonBytes(sidecarJson, ".valid_sidecars");

        vm.blobhashes(validVhs);
        bytes32 finalStateRoot = vm.parseJsonBytes32(lifecycleJson, ".final_state_root");
        bytes32 proofHash = vm.parseJsonBytes32(lifecycleJson, ".proof_hash");
        uint32 proofLength = uint32(vm.parseJsonUint(lifecycleJson, ".proof_length"));

        _registerChannel();
        _postRound(0, proofHash, proofLength, finalStateRoot);
        _depositFromFixture();
        _postRound(1, proofHash, proofLength, finalStateRoot);
        uint256 finalSubId = _postRound(2, proofHash, proofLength, finalStateRoot);

        rollup.attestProofData(finalSubId, vproof, validSidecars);
        assertTrue(rollup.finalize(finalSubId, finalStateRoot, _parseVpis(), vproof), "real finalize succeeds");
        assertEq(rollup.latestFinalizedBlockNumber(), 3, "F = 3");

        IntmaxRollup.ValidityPublicInputs memory emptyPis;
        vm.roll(block.number + FINALIZE_DEADLINE_BLOCKS + 1);
        vm.expectRevert(IntmaxRollup.SubmissionBeforeFinalizedBlock.selector);
        rollup.fraudProof(0, bytes32(0), emptyPis, "");
        vm.expectRevert(IntmaxRollup.SubmissionAlreadyFinalized.selector);
        rollup.fraudProof(finalSubId, bytes32(0), emptyPis, "");

        // Post a later submission above F = 3 and verify timeout removal stops at F.
        vm.prank(producer);
        rollup.depositBond{value: 1 ether}();
        IntmaxRollup.SubBlock[] memory b4 = new IntmaxRollup.SubBlock[](1);
        b4[0] = _sb(1, 0, uint64(block.timestamp));
        bytes32 pin = rollup.pendingChainsPin();
        uint256 laterSubId = rollup.nextSubmissionId();
        vm.prank(producer);
        rollup.postBlockAndSubmit(b4, bytes32(0), 0, bytes32(0), pin);

        uint64 laterAt = rollup.getSubmission(laterSubId).submittedAtBlock;
        vm.roll(uint256(laterAt) + FINALIZE_DEADLINE_BLOCKS + 1);
        bytes32 chainAt3 = rollup.blockHashChainAt(3);
        vm.prank(reporter);
        assertTrue(rollup.fraudProof(laterSubId, bytes32(0), emptyPis, ""), "later submission removable");
        assertEq(rollup.blockNumber(), 3, "rollback stops at F");
        assertEq(rollup.blockHashChainAt(3), chainAt3, "finalized hash chain intact");
        assertEq(rollup.blockHashChainAt(4), bytes32(0), "block 4 cleared");
        assertTrue(rollup.isFinalizedStateRoot(finalStateRoot), "finalized root intact");
    }
}
