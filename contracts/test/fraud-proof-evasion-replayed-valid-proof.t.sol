// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IntmaxRollup} from "../src/IntmaxRollup.sol";
import {BlobKZGVerifierExt} from "../src/BlobKZGVerifier.sol";
import {IPinnedMleVerifierV2} from "../src/IPinnedMleVerifierV2.sol";
import {PinnedMleVerifierV2} from "@mle/PinnedMleVerifierV2.sol";
import {FixtureLib} from "../script/FixtureLib.sol";
import {WithdrawNativeE2EBase} from "./WithdrawNativeE2EBase.sol";

/// @title FraudProofEvasionReplayedValidProofTest (zero mocks)
/// @notice Uses unmodified `IntmaxRollup`, real `PinnedMleVerifierV2` + `MleVerifierV2`,
///         real `BlobKZGVerifierExt` (real EIP-4844 `0x0a` point-evaluation precompile),
///         and the real compact validity proof from `lifecycle_validity_mle.json` to demonstrate
///         that a malicious authorized block producer can replay a previously finalized valid
///         compact proof onto an unprovable batch, pass real KZG attestation, completely evade
///         `fraudProof` conviction (real `PinnedMleVerifierV2.fraudVerdictCompact` returns
///         `ENCODED_PI_MISMATCH = 4`), stall finalization for 3,600 L1 blocks (~12h), and recover
///         100% of its bond at timeout.
contract FraudProofEvasionReplayedValidProofTest is WithdrawNativeE2EBase {
    address public maliciousProducer = makeAddr("maliciousProducer");
    address public challenger = makeAddr("challenger");

    uint256 internal constant BASE_STAKE = 0.1 ether;
    uint256 internal constant POST_STAKE = 0.001 ether;
    uint256 internal constant FINALIZE_DEADLINE_BLOCKS = 3600;

    function setUp() public override {
        string memory root = string.concat(vm.projectRoot(), "/test/data/");
        string memory sidecarPath = string.concat(
            root, "fraud-proof-evasion-replayed-valid-proof/kzg_sidecar.json"
        );
        if (!vm.exists(sidecarPath)) {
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
            BASE_STAKE,
            POST_STAKE
        );
        // Real unmodified BlobKZGVerifierExt (no TestProofDaVerifier mock).
        rollup.setKzgVerifier(new BlobKZGVerifierExt());
        rollup.setBlockProducer(poster, true);
        rollup.setBlockProducer(maliciousProducer, true);
        vm.deal(maliciousProducer, 10 ether);
        vm.deal(challenger, 10 ether);
        fixturesReady = true;
    }

    function test_maliciousProducerEvadesFraudProofByReplayingPriorValidProof() public {
        require(
            fixturesReady,
            "missing kzg_sidecar.json: run `cargo run --release --example fraud-proof-evasion-replayed-valid-proof`"
        );

        // 1. Honest producer executes and finalizes the real 3-block lifecycle using the real
        //    compact validity MLE proof `vproof` and real EIP-4844 KZG attestation.
        bytes memory vproof = FixtureLib.parseCompactProofV2(_validityMleJson());
        string memory sidecarJson = vm.readFile(
            string.concat(
                vm.projectRoot(),
                "/test/data/fraud-proof-evasion-replayed-valid-proof/kzg_sidecar.json"
            )
        );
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

        // Real KZG attestation for the honest submission before finalizing.
        rollup.attestProofData(finalSubId, vproof, sidecars);
        assertTrue(
            rollup.finalize(finalSubId, finalStateRoot, _parseVpis(), vproof),
            "honest finalize failed (real validity MLE + real KZG)"
        );

        uint64 finalizedBn = rollup.latestFinalizedBlockNumber();
        bytes32 finalizedRoot = rollup.latestFinalizedStateRoot();
        assertEq(finalizedBn, 3, "honest 3-block lifecycle finalized");

        // 2. Malicious authorized producer posts an unprovable signed sub-block (block 4, bogus
        //    txTreeRoot, no N-of-N Falcon signature), arbitrary bogus stateRoot, and REPLAYS the
        //    real prior valid proof `vproof` in the EIP-4844 blob.
        IntmaxRollup.SubBlock[] memory batch = new IntmaxRollup.SubBlock[](1);
        uint32[] memory keyIds = new uint32[](1);
        keyIds[0] = 1; // non-zero signer -> unprovable without N-of-N Falcon sig
        batch[0] = IntmaxRollup.SubBlock({
            channelId: 1,
            timestamp: uint64(block.timestamp),
            txTreeRoot: keccak256("forged_tx_tree_root"),
            keyIds: keyIds
        });

        bytes32 bogusRoot = keccak256("unprovable_bogus_root");
        uint256 maliciousSubId = rollup.nextSubmissionId();
        bytes32 pin = rollup.pendingChainsPin();
        uint64 headBn = rollup.blockNumber();
        bytes32 headHash = rollup.blockHashChain();

        vm.blobhashes(blobHashes);
        vm.prank(maliciousProducer);
        rollup.postBlockAndSubmitGuarded{value: BASE_STAKE + POST_STAKE}(
            batch,
            keccak256(vproof),
            uint32(vproof.length),
            bogusRoot,
            pin,
            headBn,
            headHash
        );

        // Real KZG attestation against unmodified BlobKZGVerifierExt (calls EIP-4844 0x0a precompile).
        rollup.attestProofData(maliciousSubId, vproof, sidecars);

        (uint96 bondBefore, uint48 postedBefore, uint48 releasedBefore) = rollup.bonds(maliciousProducer);
        assertEq(bondBefore, BASE_STAKE + POST_STAKE);
        assertEq(postedBefore, 1);
        assertEq(releasedBefore, 0);

        // 3. The malicious submission CANNOT finalize with `vproof` (PIs belong to blocks 0..3).
        IntmaxRollup.ValidityPublicInputs memory pisMalicious = IntmaxRollup.ValidityPublicInputs({
            initialBlockNumber: finalizedBn,
            initialBlockChain: rollup.blockHashChainAt(finalizedBn),
            initialExtCommitment: finalizedRoot,
            finalBlockNumber: finalizedBn + 1,
            finalBlockChain: rollup.blockHashChainAt(finalizedBn + 1),
            finalExtCommitment: bogusRoot,
            prover: maliciousProducer
        });
        assertFalse(
            rollup.finalize(maliciousSubId, bogusRoot, pisMalicious, vproof),
            "malicious submission cannot finalize with replayed proof"
        );

        // 4. Challenger submits `fraudProof` with the attested `vproof` before the 3,600-block
        //    timeout. Real `PinnedMleVerifierV2.fraudVerdictCompact` verifies `vproof` in full
        //    and returns `ENCODED_PI_MISMATCH` (4), so `_verifyFraud` returns `false` — NO CONVICTION!
        vm.prank(challenger);
        bool convicted = rollup.fraudProof(maliciousSubId, bogusRoot, pisMalicious, vproof);
        assertFalse(convicted, "real PinnedMleVerifierV2 returns ENCODED_PI_MISMATCH -> no conviction");
        assertEq(rollup.nextSubmissionId(), maliciousSubId + 1, "malicious submission remains stuck on-chain");
        assertEq(rollup.pendingWithdrawals(challenger), 0, "no reporter reward");
        assertEq(rollup.pendingWithdrawals(fraudTreasury), 0, "no treasury forfeiture");

        // 5. Rollup remains stuck for 3,600 L1 blocks (~12 hours). Only timeout removal clears it,
        //    forfeiting ZERO bond.
        vm.roll(block.number + FINALIZE_DEADLINE_BLOCKS + 1);
        vm.prank(challenger);
        bool removedByTimeout = rollup.fraudProof(maliciousSubId, bytes32(0), pisMalicious, "");
        assertTrue(removedByTimeout, "removed only after 3,600-block timeout");
        assertEq(rollup.nextSubmissionId(), maliciousSubId);

        // 6. Malicious producer recovers 100% of its bond with zero slashing.
        (uint96 bondAfter, uint48 postedAfter, uint48 releasedAfter) = rollup.bonds(maliciousProducer);
        assertEq(bondAfter, BASE_STAKE + POST_STAKE, "zero bond forfeited");
        assertEq(postedAfter, 0);
        assertEq(releasedAfter, 0);

        uint256 ethBefore = maliciousProducer.balance;
        vm.prank(maliciousProducer);
        rollup.withdrawBond(BASE_STAKE + POST_STAKE);
        assertEq(maliciousProducer.balance, ethBefore + BASE_STAKE + POST_STAKE, "full bond recovered");
    }
}
