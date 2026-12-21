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
import {SimpleERC20} from "./tokens/TestTokens.sol";

/// @notice Zero-mock PoC demonstrating permanent fund freeze when a closed channel receives a
///         finalized inter-channel transfer of an L1-registered ERC-20 token absent from its
///         `finalizedTokenRegistry`.
///         Uses 100% unmodified `IntmaxRollup`, `BlobKZGVerifierExt`, `PinnedMleVerifierV2`,
///         `ChannelSettlementVerifier`, `CloseFundingMaterializer`, and `ChannelSettlementManager`
///         with real Validity, `ChannelClose`, `CloseAssetBacking`, and `LateIncoming` MLE/WHIR
///         proofs and real EIP-4844 KZG sidecars.
contract PoC_LateIncomingUnregisteredTokenFreeze is Test {
    uint64 internal constant CHALLENGE_PERIOD = 1 days;
    uint256 internal constant STAKE = 1 ether;

    address internal poster = makeAddr("poster");
    address internal treasury = makeAddr("treasury");

    IntmaxRollup internal rollup;
    ChannelSettlementVerifier internal settlementVerifier;
    CloseFundingMaterializer internal materializer;
    ChannelSettlementManager internal manager;
    SimpleERC20 internal token;
    SimpleERC20 internal otherToken;

    uint32 internal channelId;
    uint32 internal tokenIdx;
    uint32 internal otherTokenIdx;
    uint64 internal transferAmount;
    address internal alice;
    bool internal fixturesReady;

    function _pocDir() internal view returns (string memory) {
        return string.concat(vm.projectRoot(), "/test/data/late-incoming-unregistered-token-freeze/");
    }

    function _descJson() internal view returns (string memory) {
        return vm.readFile(string.concat(_pocDir(), "descriptor.json"));
    }

    function _deployAdapter(string memory absPath) internal returns (IPinnedMleVerifierV2) {
        (, PinnedMleVerifierV2 adapter) = FixtureLib.deployPinnedMleV2(vm.readFile(absPath));
        return IPinnedMleVerifierV2(address(adapter));
    }

    function setUp() public {
        string memory pocDir = _pocDir();
        if (
            !vm.exists(string.concat(pocDir, "descriptor.json"))
                || !vm.exists(string.concat(pocDir, "late_incoming_other_mle.json"))
                || !vm.exists(string.concat(pocDir, "late_incoming_reg_mle.json"))
        ) {
            fixturesReady = false;
            return;
        }

        string memory desc = _descJson();
        channelId = uint32(vm.parseJsonUint(desc, ".channel_id"));
        tokenIdx = uint32(vm.parseJsonUint(desc, ".token_index"));
        otherTokenIdx = uint32(vm.parseJsonUint(desc, ".other_token_index"));
        transferAmount = uint64(vm.parseJsonUint(desc, ".amount"));
        alice = vm.parseJsonAddress(desc, ".alice");
        bytes32 genesis = vm.parseJsonBytes32(desc, ".genesis_state_root");

        IPinnedMleVerifierV2 validityMle = _deployAdapter(string.concat(pocDir, "validity_mle_config.json"));
        IPinnedMleVerifierV2 closeMle = _deployAdapter(string.concat(pocDir, "close_intent_mle_config.json"));
        IPinnedMleVerifierV2 backingMle = _deployAdapter(string.concat(pocDir, "backing_mle_config.json"));
        IPinnedMleVerifierV2 lateIncomingMle = _deployAdapter(string.concat(pocDir, "late_incoming_mle_config.json"));

        rollup = new IntmaxRollup(treasury, validityMle, closeMle, genesis, 0.1 ether, 0.001 ether);
        rollup.setKzgVerifier(new BlobKZGVerifierExt());
        rollup.setBlockProducer(poster, true);

        settlementVerifier = new ChannelSettlementVerifier(closeMle, validityMle, lateIncomingMle, backingMle);
        materializer = new CloseFundingMaterializer(rollup, backingMle, lateIncomingMle, backingMle);

        // Register real ERC-20 tokens TOKEN (55) and OTHER_TOKEN (99) on the real rollup
        // after installing the materializer, then advance through blocks 1..=5 in the exact
        // order proven by the real Validity MLE circuit:
        //   Block 1: registerChannel(1)
        //   Block 2: registerChannel(2)
        //   Block 3: deposit TOKEN (55)
        //   Block 4: deposit OTHER_TOKEN (99)
        //   Block 5: ch1 -> ch2 transfer
        token = new SimpleERC20("Registered Channel Token");
        otherToken = new SimpleERC20("Unregistered In Channel Token");

        // Advance the real rollup through blocks 1..=5 and finalize with real Validity MLE + KZG.
        _postAndFinalizeLifecycle(desc, pocDir);

        // Close and materialize channel 2 using real CloseAssetBacking + ChannelClose MLE proofs.
        _closeAndMaterialize(desc, pocDir);

        fixturesReady = true;
    }

    function _registerChannel(string memory desc, string memory prefix) internal {
        uint32 cid = uint32(vm.parseJsonUint(desc, string.concat(prefix, ".channel_id")));
        uint8 bpSlot = uint8(vm.parseJsonUint(desc, string.concat(prefix, ".bp_member_slot")));
        bytes32[] memory pkGs = vm.parseJsonBytes32Array(desc, string.concat(prefix, ".member_pk_gs"));
        bytes32[] memory pkBs = vm.parseJsonBytes32Array(desc, string.concat(prefix, ".member_pk_bs"));
        bytes32[] memory regevs = vm.parseJsonBytes32Array(desc, string.concat(prefix, ".regev_pk_digests"));
        address[] memory recips = vm.parseJsonAddressArray(desc, string.concat(prefix, ".recipients"));
        rollup.registerChannel(cid, bpSlot, 0, pkGs, pkBs, regevs, recips);
    }

    function _deployManager(string memory desc, string memory prefix)
        internal
        returns (ChannelSettlementManager m)
    {
        uint32 cid = uint32(vm.parseJsonUint(desc, string.concat(prefix, ".channel_id")));
        uint8 bpSlot = uint8(vm.parseJsonUint(desc, string.concat(prefix, ".bp_member_slot")));
        bytes32[] memory pkGs = vm.parseJsonBytes32Array(desc, string.concat(prefix, ".member_pk_gs"));
        address[] memory recips = vm.parseJsonAddressArray(desc, string.concat(prefix, ".recipients"));
        ChannelSettlementManager.MemberBinding[] memory bindings =
            new ChannelSettlementManager.MemberBinding[](pkGs.length);
        for (uint256 i; i < pkGs.length; ++i) {
            bindings[i] = ChannelSettlementManager.MemberBinding({pkG: pkGs[i], recipient: recips[i]});
        }
        m = new ChannelSettlementManager(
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
    }

    function _postAndFinalizeLifecycle(string memory desc, string memory pocDir) internal {
        string memory sidecarJson = vm.readFile(string.concat(pocDir, "kzg_sidecar.json"));
        bytes32[] memory blobHashes = vm.parseJsonBytes32Array(sidecarJson, ".versioned_hashes");
        bytes memory sidecars = vm.parseJsonBytes(sidecarJson, ".sidecars");
        vm.blobhashes(blobHashes);
        vm.deal(poster, 10 ether);

        bytes32 finalRoot = vm.parseJsonBytes32(desc, ".final_state_root");
        bytes memory vproof = FixtureLib.parseCompactProofV2(vm.readFile(string.concat(pocDir, "validity_mle.json")));
        bytes32 proofHash = keccak256(vproof);
        uint32 proofLength = uint32(vproof.length);

        // Block 1 (reg ch2 + bind ch2's manager at genesis head 0 so materializer installs
        // before any tokens are registered and lastPostedBlock[2] == 0)
        _registerChannel(desc, ".registration2");
        manager = _deployManager(desc, ".registration2");
        rollup.registerSettlementManager(address(manager));
        assertEq(materializer.lastPostedBlock(channelId), 0, "channel 2 bound at head 0");
        _postRound(desc, 0, proofHash, proofLength, finalRoot);

        // Block 2 (reg ch1)
        _registerChannel(desc, ".registration1");
        _postRound(desc, 1, proofHash, proofLength, finalRoot);

        // Register real ERC-20 tokens TOKEN (55) and OTHER_TOKEN (99), then deposit into Blocks 3 & 4.
        rollup.registerToken(tokenIdx, address(token));
        rollup.registerToken(otherTokenIdx, address(otherToken));

        // Real ERC-20 deposit of TOKEN (55) -> Block 3
        _depositErc20(desc, ".deposit_reg", token);
        _postRound(desc, 2, proofHash, proofLength, finalRoot);

        // Real ERC-20 deposit of OTHER_TOKEN (99) -> Block 4
        _depositErc20(desc, ".deposit_other", otherToken);
        _postRound(desc, 3, proofHash, proofLength, finalRoot);

        // Block 5 (ch1 -> ch2 C2C transfer carrying OTHER_TOKEN=99 and TOKEN=55)
        uint256 finalSubId = _postRound(desc, 4, proofHash, proofLength, finalRoot);

        rollup.attestProofData(finalSubId, vproof, sidecars);
        IntmaxRollup.ValidityPublicInputs memory vpis = IntmaxRollup.ValidityPublicInputs({
            initialBlockNumber: uint64(vm.parseJsonUint(desc, ".vpis.initial_block_number")),
            initialBlockChain: vm.parseJsonBytes32(desc, ".vpis.initial_block_chain"),
            initialExtCommitment: vm.parseJsonBytes32(desc, ".vpis.initial_ext_commitment"),
            finalBlockNumber: uint64(vm.parseJsonUint(desc, ".vpis.final_block_number")),
            finalBlockChain: vm.parseJsonBytes32(desc, ".vpis.final_block_chain"),
            finalExtCommitment: vm.parseJsonBytes32(desc, ".vpis.final_ext_commitment"),
            prover: vm.parseJsonAddress(desc, ".vpis.prover")
        });
        assertTrue(rollup.finalize(finalSubId, finalRoot, vpis, vproof), "real validity finalize failed");
        assertEq(rollup.latestFinalizedBlockNumber(), 5, "finalized head == 5");
    }

    function _depositErc20(string memory desc, string memory prefix, SimpleERC20 erc20) internal {
        address dep = vm.parseJsonAddress(desc, string.concat(prefix, ".depositor"));
        bytes32 recip = vm.parseJsonBytes32(desc, string.concat(prefix, ".recipient"));
        uint32 tok = uint32(vm.parseJsonUint(desc, string.concat(prefix, ".token_index")));
        uint256 amt = vm.parseUint(vm.parseJsonString(desc, string.concat(prefix, ".amount")));
        bytes32 aux = vm.parseJsonBytes32(desc, string.concat(prefix, ".aux_data"));
        erc20.mint(dep, amt);
        vm.startPrank(dep);
        erc20.approve(address(rollup), amt);
        rollup.deposit(recip, tok, amt, aux);
        vm.stopPrank();
    }

    function _postRound(string memory desc, uint256 i, bytes32 proofHash, uint32 proofLength, bytes32 stateRoot)
        internal
        returns (uint256 subId)
    {
        string memory base = string.concat(".blocks[", vm.toString(i), "]");
        uint256[] memory keyIdsU = FixtureLib.parseUintArray(desc, string.concat(base, ".key_ids"));
        uint32[] memory keyIds = new uint32[](keyIdsU.length);
        for (uint256 j; j < keyIdsU.length; ++j) {
            keyIds[j] = uint32(keyIdsU[j]);
        }
        IntmaxRollup.SubBlock[] memory subBlocks = new IntmaxRollup.SubBlock[](1);
        subBlocks[0] = IntmaxRollup.SubBlock({
            channelId: uint32(vm.parseJsonUint(desc, string.concat(base, ".channel_id"))),
            timestamp: uint64(vm.parseJsonUint(desc, string.concat(base, ".timestamp"))),
            txTreeRoot: vm.parseJsonBytes32(desc, string.concat(base, ".tx_tree_root")),
            keyIds: keyIds
        });
        subId = rollup.nextSubmissionId();
        bytes32 pin = rollup.pendingChainsPin();
        vm.prank(poster);
        rollup.postBlockAndSubmit{value: STAKE}(subBlocks, proofHash, proofLength, stateRoot, pin);
    }

    function _closeAndMaterialize(string memory desc, string memory pocDir) internal {
        bytes memory backingProof = FixtureLib.parseCompactProofV2(vm.readFile(string.concat(pocDir, "backing_mle.json")));
        bytes memory closeProof =
            FixtureLib.parseCompactProofV2(vm.readFile(string.concat(pocDir, "close_intent_mle.json")));

        materializer.attestSignedHeadBacking(manager, backingProof);
        uint64 fn = manager.currentCloseFreezeNonce();
        uint64 fv = manager.highestCancelledRevivedStateVersion();
        vm.prank(alice);
        manager.requestClose(fn, fv);
        vm.warp(block.timestamp + manager.GRACE_BEFORE_PROCESS_SECS() + 1);

        ChannelSettlementManager.CloseIntent memory intent = _parseIntent(desc);
        manager.submitCloseIntent(intent, closeProof);
        vm.warp(block.timestamp + CHALLENGE_PERIOD + 1);
        manager.finalizeCloseGuarded(
            manager.getPendingClose().closeIntentDigest, manager.closeRequestGeneration()
        );
        materializer.materializeSignedHead(manager, backingProof);
    }

    function _parseIntent(string memory j) internal pure returns (ChannelSettlementManager.CloseIntent memory intent) {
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

    function _key(bytes32 nf) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(bytes4(0x494d4c43), channelId, manager.finalizedCloseIntentDigest(), nf));
    }

    function test_poc_lateIncomingRevertsForRollupRegisteredTokenNotInChannelRegistry() external {
        require(
            fixturesReady,
            "missing fixtures: run `cargo run --release --features \"close-fixture-bin authenticated-tail-receive\" --example late-incoming-unregistered-token-freeze`"
        );
        string memory desc = _descJson();
        string memory pocDir = _pocDir();

        // Sanity: channel 2's finalizedTokenRegistry contains only [0, 55] (NOT 99).
        assertEq(manager.finalizedTokenCount(), 2);
        assertEq(manager.finalizedTokenRegistry(0), 0);
        assertEq(manager.finalizedTokenRegistry(1), tokenIdx);

        // Sanity: BOTH tokens are registered on the real rollup and escrowed via real deposits.
        assertEq(address(rollup.tokenAddressOf(tokenIdx)), address(token));
        assertEq(address(rollup.tokenAddressOf(otherTokenIdx)), address(otherToken));
        assertEq(rollup.escrowedByToken(tokenIdx), transferAmount);
        assertEq(rollup.escrowedByToken(otherTokenIdx), transferAmount);

        // 1. Real LateIncoming MLE proof for OTHER_TOKEN (99) passes real cryptographic verification!
        bytes memory otherProof =
            FixtureLib.parseCompactProofV2(vm.readFile(string.concat(pocDir, "late_incoming_other_mle.json")));
        uint256[] memory otherPi = materializer.lateIncomingMleVerifier().verifyCompactPublicInputs(otherProof);
        assertEq(otherPi[55], otherTokenIdx, "real MLE proof commits OTHER_TOKEN=99");

        // CloseFundingMaterializer.claimLateIncoming reverts with InvalidLateIncoming() solely
        // because OTHER_TOKEN (99) is absent from manager.finalizedTokenRegistry.
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(manager, otherProof);

        // Funds remain permanently trapped in rollup escrow and alice cannot claim.
        assertEq(rollup.escrowedByToken(otherTokenIdx), transferAmount);
        assertEq(manager.lateIncomingFundAmount(otherTokenIdx), 0);
        assertEq(otherToken.balanceOf(alice), 0);

        // 2. Contrast: real LateIncoming MLE proof for TOKEN (55, present in finalizedTokenRegistry) succeeds!
        bytes memory regProof =
            FixtureLib.parseCompactProofV2(vm.readFile(string.concat(pocDir, "late_incoming_reg_mle.json")));
        bytes32 nfOk = vm.parseJsonBytes32(desc, ".reg_nullifier");
        materializer.claimLateIncoming(manager, regProof);
        manager.pullChannelTokenFunds(tokenIdx);
        bytes32 claimKey = _key(nfOk);
        vm.prank(alice);
        manager.claimWithdrawalCredit(claimKey);
        assertEq(token.balanceOf(alice), transferAmount, "alice received real registered ERC-20");
        assertEq(rollup.escrowedByToken(tokenIdx), 0, "registered token escrow drained");
    }
}
