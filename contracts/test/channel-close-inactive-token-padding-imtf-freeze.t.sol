// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {CloseE2EBase} from "./CloseE2EBase.sol";
import {IntmaxRollup} from "../src/IntmaxRollup.sol";
import {BlobKZGVerifierExt} from "../src/BlobKZGVerifier.sol";
import {ChannelSettlementManager} from "../src/ChannelSettlementManager.sol";
import {ChannelSettlementVerifier} from "../src/ChannelSettlementVerifier.sol";
import {CloseFundingMaterializer} from "../src/CloseFundingMaterializer.sol";
import {FixtureLib} from "../script/FixtureLib.sol";

/// @notice Zero-mock PoC: a member-signed state whose `channel_fund.amounts[1]` is nonzero while
///         `token_count == 1` makes the close-side `IMTF` (computed over the full 10-slot vector)
///         differ from the zero-padded `IMTF` that `CloseAssetBackingCircuit` produces.
///
///         Exercises 100% unmodified production contracts (`IntmaxRollup`, `BlobKZGVerifierExt`,
///         `PinnedMleVerifierV2` + `MleVerifierV2`, `ChannelSettlementVerifier`,
///         `CloseFundingMaterializer`, and `ChannelSettlementManager`) with the real 3-block
///         validity MLE proof (`close_lifecycle_validity_mle.json`), real EIP-4844 KZG attestation,
///         and the real whole-vector `CloseAssetBacking` MLE proof (`close_asset_backing_mle.json`).
contract ChannelCloseInactiveTokenPaddingImtfFreezeTest is CloseE2EBase {
    uint256 internal constant STAKE = 1 ether;
    uint256 internal constant ACTIVE_AMOUNT = 3;
    uint256 internal constant INACTIVE_PADDING_AMOUNT = 1;

    IntmaxRollup internal rollup;
    ChannelSettlementVerifier internal settlementVerifier;
    CloseFundingMaterializer internal materializer;
    ChannelSettlementManager internal manager;
    address internal poster = makeAddr("poster");
    string internal sidecarJson;
    bool internal ready;

    function setUp() public {
        string memory sidecarPath =
            _dataPath("channel-close-inactive-token-padding-imtf-freeze/kzg_sidecar.json");
        ready = vm.exists(sidecarPath) && _v2DeploymentConfigsReady()
            && _isSchemaFile("close_lifecycle_validity_mle.json", V2_FULL_SCHEMA_HASH)
            && _isSchemaFile("close_asset_backing_mle.json", V2_FULL_SCHEMA_HASH)
            && vm.exists(_dataPath("close_lifecycle.json")) && vm.exists(_dataPath("close_intent.json"));
        if (!ready) return;

        sidecarJson = vm.readFile(sidecarPath);
        (rollup, settlementVerifier, materializer, manager) = _deployAll(_lifecycleJson());
        BlobKZGVerifierExt kzg = new BlobKZGVerifierExt();
        vm.prank(FACTORY);
        rollup.setKzgVerifier(kzg);
        vm.prank(FACTORY);
        rollup.setBlockProducer(poster, true);
    }

    function test_inactiveTokenPaddingDivergesCloseImtfAndBricksCloseAdmission() public {
        require(
            ready,
            "missing kzg_sidecar.json: run `cargo run --release --features poc-imtf-wasm-wallet --example channel-close-inactive-token-padding-imtf-freeze`"
        );

        // 1. Run and finalize the real 3-block lifecycle using the real validity MLE proof and
        //    real EIP-4844 KZG attestation.
        _runChainThroughFinalizeWithRealKzg();

        // 2. Attest the real whole-vector CloseAssetBacking MLE proof (`close_asset_backing_mle.json`)
        //    on the real CloseFundingMaterializer. Because CloseAssetBackingCircuit forces inactive
        //    slots to zero, its attested IMTF is necessarily the zero-padded digest.
        bytes memory bproof = FixtureLib.parseCompactProofV2(_backingJson());
        materializer.attestSignedHeadBacking(manager, bproof);

        string memory closeIntentJson = vm.readFile(_dataPath("close_intent.json"));
        uint32 channelId = uint32(manager.channelId());
        bytes32 settledChain = vm.parseJsonBytes32(closeIntentJson, ".final_settled_tx_chain");
        bytes32 fixtureZeroPadImtf = vm.parseJsonBytes32(closeIntentJson, ".token_funds_digest");

        uint32[10] memory registry; // single-token channel: token_registry = [0, zeros...]
        uint256[10] memory signedAmounts; // signed state: token_count = 1, nonzero inactive tail
        signedAmounts[0] = ACTIVE_AMOUNT;
        signedAmounts[1] = INACTIVE_PADDING_AMOUNT;
        uint256[10] memory zeroTailAmounts; // same active balance with inactive tail zeroed
        zeroTailAmounts[0] = ACTIVE_AMOUNT;

        // Real production Solidity IMTF re-hash (`ChannelSettlementVerifier.tokenFundsDigest`),
        // mirroring Rust `common::channel::token_funds_digest` over the full 92-word preimage.
        bytes32 closeImtf = settlementVerifier.tokenFundsDigest(registry, 1, signedAmounts);
        bytes32 zeroPadImtf = settlementVerifier.tokenFundsDigest(registry, 1, zeroTailAmounts);
        assertEq(zeroPadImtf, fixtureZeroPadImtf, "zero-padded IMTF matches real backing proof");
        assertTrue(closeImtf != zeroPadImtf, "inactive padding amount must change IMTF");
        emit log_named_bytes32("close-side IMTF (full signed vector, amounts[1]=1)", closeImtf);
        emit log_named_bytes32("zero-padded backing IMTF (amounts[1]=0)", zeroPadImtf);

        assertTrue(
            materializer.hasSignedHeadBacking(address(manager), channelId, settledChain, zeroPadImtf, true),
            "zero-padded backing IMTF is attested by real CloseAssetBacking proof"
        );
        assertFalse(
            materializer.hasSignedHeadBacking(address(manager), channelId, settledChain, closeImtf, true),
            "full-vector signed IMTF has no backing attestation"
        );

        // 3. Real admission check that `ChannelSettlementManager._checkCloseProof` runs on the
        //    close proof's IMTF limbs 95..102: reverts `BackingProofNotAttested`.
        vm.prank(address(manager));
        vm.expectRevert(CloseFundingMaterializer.BackingProofNotAttested.selector);
        materializer.requireSignedHeadBacking(channelId, settledChain, closeImtf);
        emit log("PASS: requireSignedHeadBacking(closeImtf) reverted BackingProofNotAttested");

        // 4. Control: the zero-padded digest attested by the real backing proof is accepted.
        vm.prank(address(manager));
        materializer.requireSignedHeadBacking(channelId, settledChain, zeroPadImtf);
        emit log("PASS: requireSignedHeadBacking(zeroPadImtf) accepted");

        assertEq(materializer.materializedChannelExit(channelId), bytes32(0), "no exit recorded");
        assertGt(rollup.totalEscrowed(), 0, "escrow remains locked");
        emit log_named_uint("locked rollup.totalEscrowed() wei", rollup.totalEscrowed());
    }

    function _runChainThroughFinalizeWithRealKzg() internal {
        bytes32[] memory blobHashes = vm.parseJsonBytes32Array(sidecarJson, ".versioned_hashes");
        bytes memory sidecars = vm.parseJsonBytes(sidecarJson, ".sidecars");
        vm.blobhashes(blobHashes);
        vm.deal(poster, 10 ether);

        string memory lcJson = _lifecycleJson();
        bytes32 finalRoot = vm.parseJsonBytes32(lcJson, ".final_state_root");
        bytes memory validityProof = FixtureLib.parseCompactProofV2(_validityJson());
        bytes32 proofHash = keccak256(validityProof);
        uint32 proofLength = uint32(validityProof.length);

        _postRound(0, proofHash, proofLength, finalRoot);
        _deposit(lcJson);
        _postRound(1, proofHash, proofLength, finalRoot);
        uint256 finalSubId = _postRound(2, proofHash, proofLength, finalRoot);

        rollup.attestProofData(finalSubId, validityProof, sidecars);
        IntmaxRollup.ValidityPublicInputs memory vpis = _parseVpis(lcJson);
        assertTrue(rollup.finalize(finalSubId, finalRoot, vpis, validityProof), "real finalize failed");
        assertEq(rollup.latestFinalizedStateRoot(), finalRoot, "finalized root mismatch");
    }

    function _deposit(string memory lcJson) internal {
        address depositor = vm.parseJsonAddress(lcJson, ".deposit.depositor");
        bytes32 recipient = vm.parseJsonBytes32(lcJson, ".deposit.recipient");
        uint32 tokenIndex = uint32(vm.parseJsonUint(lcJson, ".deposit.token_index"));
        uint256 amount = vm.parseUint(vm.parseJsonString(lcJson, ".deposit.amount"));
        bytes32 auxData = vm.parseJsonBytes32(lcJson, ".deposit.aux_data");
        vm.deal(depositor, amount);
        vm.prank(depositor);
        rollup.deposit{value: amount}(recipient, tokenIndex, amount, auxData);
    }

    function _postRound(uint256 i, bytes32 proofHash, uint32 proofLength, bytes32 stateRoot)
        internal
        returns (uint256 subId)
    {
        string memory lcJson = _lifecycleJson();
        string memory base = string.concat(".blocks[", vm.toString(i), "]");
        uint256[] memory keyIdsU = FixtureLib.parseUintArray(lcJson, string.concat(base, ".key_ids"));
        uint32[] memory keyIds = new uint32[](keyIdsU.length);
        for (uint256 j = 0; j < keyIdsU.length; j++) {
            keyIds[j] = uint32(keyIdsU[j]);
        }
        IntmaxRollup.SubBlock[] memory subBlocks = new IntmaxRollup.SubBlock[](1);
        subBlocks[0] = IntmaxRollup.SubBlock({
            channelId: uint32(vm.parseJsonUint(lcJson, string.concat(base, ".channel_id"))),
            timestamp: uint64(vm.parseJsonUint(lcJson, string.concat(base, ".timestamp"))),
            txTreeRoot: vm.parseJsonBytes32(lcJson, string.concat(base, ".tx_tree_root")),
            keyIds: keyIds
        });
        subId = rollup.nextSubmissionId();
        bytes32 pendingChains = rollup.pendingChainsPin();
        vm.prank(poster);
        rollup.postBlockAndSubmit{value: STAKE}(subBlocks, proofHash, proofLength, stateRoot, pendingChains);
    }

    function _parseVpis(string memory lcJson) internal pure returns (IntmaxRollup.ValidityPublicInputs memory v) {
        v.initialBlockNumber = uint64(vm.parseJsonUint(lcJson, ".vpis.initial_block_number"));
        v.initialBlockChain = vm.parseJsonBytes32(lcJson, ".vpis.initial_block_chain");
        v.initialExtCommitment = vm.parseJsonBytes32(lcJson, ".vpis.initial_ext_commitment");
        v.finalBlockNumber = uint64(vm.parseJsonUint(lcJson, ".vpis.final_block_number"));
        v.finalBlockChain = vm.parseJsonBytes32(lcJson, ".vpis.final_block_chain");
        v.finalExtCommitment = vm.parseJsonBytes32(lcJson, ".vpis.final_ext_commitment");
        v.prover = vm.parseJsonAddress(lcJson, ".vpis.prover");
    }
}
