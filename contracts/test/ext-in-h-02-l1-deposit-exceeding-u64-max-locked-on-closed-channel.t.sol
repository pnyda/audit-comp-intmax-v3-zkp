// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IntmaxRollup} from "../src/IntmaxRollup.sol";
import {
    ChannelSettlementManager,
    CloseProofFields,
    IChannelRegistry,
    IChannelSettlementVerifier
} from "../src/ChannelSettlementManager.sol";
import {ChannelSettlementVerifier} from "../src/ChannelSettlementVerifier.sol";
import {CloseFundingMaterializer} from "../src/CloseFundingMaterializer.sol";
import {IPinnedMleVerifierV2} from "../src/IPinnedMleVerifierV2.sol";
import {MockPinnedMleVerifierV2} from "./helpers/MockPinnedMleVerifierV2.sol";
import {CloseTestLib} from "./CloseTestLib.sol";

/// @notice PoC demonstrating that a real `IntmaxRollup.deposit` above `type(uint64).max` (19 ETH)
///         is permanently locked on a real closed channel because `CloseFundingMaterializer.claimLateDeposit`
///         reverts on any non-zero upper amount limb (`pi[40..46]`).
/// @dev Only the MLE cryptographic verifier adapters are mocked (`MockPinnedMleVerifierV2`, the
///      repository's standard test surrogate whose compact proof is `abi.encode(uint256[])`).
///      The rollup, escrow accounting, settlement manager, verifier limb binding, and materializer
///      close/exit and late-deposit decoder are all the unmodified production contracts.
contract ExtInH02L1DepositExceedingU64MaxLockedOnClosedChannelTest is Test {
    uint32 internal constant CHANNEL = 9;
    bytes4 internal constant CHANNEL_ID = hex"00000009";
    uint8 internal constant BP_MEMBER_SLOT = 0;
    uint64 internal constant CHALLENGE_PERIOD = 1 days;

    bytes32 internal constant GENESIS_EXT = keccak256("poc genesis extended state root");
    bytes32 internal constant INITIAL_BALANCE = keccak256("poc initial balance state commitment");
    bytes32 internal constant SETTLED_TX_CHAIN = keccak256("poc settled tx chain");
    bytes32 internal constant FINAL_CHANNEL_STATE = keccak256("poc final channel state");
    bytes32 internal constant FINAL_BALANCE_H1 = keccak256("poc final balance state h1");
    bytes32 internal constant CLOSE_WITHDRAWAL_DIGEST = keccak256("poc close withdrawal digest");
    bytes32 internal constant SETTLED_ACCUMULATOR = keccak256("poc settled accumulator root");

    IntmaxRollup internal rollup;
    CloseFundingMaterializer internal materializer;
    ChannelSettlementVerifier internal settlementVerifier;
    ChannelSettlementManager internal manager;

    address internal alice;
    address internal bob;
    address internal carol;
    address internal depositor;

    function setUp() external {
        alice = makeAddr("alice");
        bob = makeAddr("bob");
        carol = makeAddr("carol");
        depositor = makeAddr("l1 depositor");

        uint256 chainId = block.chainid;
        MockPinnedMleVerifierV2 validityMle = new MockPinnedMleVerifierV2(chainId);
        MockPinnedMleVerifierV2 withdrawalMle = new MockPinnedMleVerifierV2(chainId);
        rollup = new IntmaxRollup(
            address(this),
            IPinnedMleVerifierV2(address(validityMle)),
            IPinnedMleVerifierV2(address(withdrawalMle)),
            GENESIS_EXT,
            0.1 ether,
            0.001 ether
        );

        settlementVerifier = new ChannelSettlementVerifier(
            IPinnedMleVerifierV2(address(new MockPinnedMleVerifierV2(chainId))),
            IPinnedMleVerifierV2(address(new MockPinnedMleVerifierV2(chainId))),
            IPinnedMleVerifierV2(address(new MockPinnedMleVerifierV2(chainId))),
            IPinnedMleVerifierV2(address(new MockPinnedMleVerifierV2(chainId)))
        );

        MockPinnedMleVerifierV2 backingMle = new MockPinnedMleVerifierV2(chainId);
        MockPinnedMleVerifierV2 lateIncomingMle = new MockPinnedMleVerifierV2(chainId);
        MockPinnedMleVerifierV2 lateDepositMle = new MockPinnedMleVerifierV2(chainId);
        materializer = new CloseFundingMaterializer(
            rollup,
            IPinnedMleVerifierV2(address(backingMle)),
            IPinnedMleVerifierV2(address(lateIncomingMle)),
            IPinnedMleVerifierV2(address(lateDepositMle))
        );

        bytes32[] memory memberPkGs = new bytes32[](3);
        bytes32[] memory pkBs = new bytes32[](3);
        bytes32[] memory regevPkDigests = new bytes32[](3);
        address[] memory recipients = new address[](3);
        memberPkGs[0] = bytes32(uint256(0x11110001));
        memberPkGs[1] = bytes32(uint256(0x11110002));
        memberPkGs[2] = bytes32(uint256(0x11110003));
        pkBs[0] = bytes32(uint256(0x22220001));
        pkBs[1] = bytes32(uint256(0x22220002));
        pkBs[2] = bytes32(uint256(0x22220003));
        regevPkDigests[0] = bytes32(uint256(0x33330001));
        regevPkDigests[1] = bytes32(uint256(0x33330002));
        regevPkDigests[2] = bytes32(uint256(0x33330003));
        recipients[0] = alice;
        recipients[1] = bob;
        recipients[2] = carol;

        rollup.registerChannel(CHANNEL, BP_MEMBER_SLOT, 0, memberPkGs, pkBs, regevPkDigests, recipients);

        ChannelSettlementManager.MemberBinding[] memory bindings =
            new ChannelSettlementManager.MemberBinding[](3);
        for (uint256 i; i < 3; ++i) {
            bindings[i] = ChannelSettlementManager.MemberBinding({pkG: memberPkGs[i], recipient: recipients[i]});
        }
        manager = new ChannelSettlementManager(
            CHANNEL_ID,
            BP_MEMBER_SLOT,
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

        // The real rollup installs the real materializer and binds the manager/channel.
        rollup.registerSettlementManager(address(manager));
        assertEq(rollup.channelExitMaterializer(), address(materializer), "materializer installed");
        assertEq(materializer.managerOfChannel(CHANNEL), address(manager), "manager bound");
    }

    /// Main PoC: real `IntmaxRollup.deposit{value: 19 ether}` succeeds, the channel closes with the
    /// deposit still unimported, and the only late-deposit refund lane rejects the full 256-bit
    /// amount because PI limb 45 (an upper amount limb) is 1. The 19 ETH stays in L1 escrow.
    function test_depositAboveU64MaxIsPermanentlyLockedAfterChannelClose() external {
        uint256 amount = 19 ether;
        assertGt(amount, type(uint64).max, "19 ETH exceeds uint64 max");
        emit log_named_uint("type(uint64).max (wei)", type(uint64).max);
        emit log_named_uint("deposit amount (wei)", amount);

        vm.deal(depositor, amount);
        vm.prank(depositor);
        rollup.deposit{value: amount}(bytes32(uint256(uint160(depositor))), 0, amount, bytes32(0));
        assertEq(rollup.totalEscrowed(), amount, "real deposit accepted full amount into escrow");
        assertEq(address(rollup).balance, amount, "rollup holds the deposited ETH");

        bytes32 closeDigest = _closeAndMaterialize();
        emit log_named_bytes32("materializedChannelExit", closeDigest);
        assertEq(rollup.totalEscrowed(), amount, "materialization did not touch the unimported deposit");

        bytes32 nullifier = keccak256("poc-late-deposit-u64-overflow");
        bytes32 next = keccak256(abi.encode(INITIAL_BALANCE, "next"));
        uint256[] memory pi =
            _depositPi(INITIAL_BALANCE, next, GENESIS_EXT, 0, nullifier, depositor, 0, amount);
        emit log_named_uint("late-deposit PI[45] upper amount limb", pi[45]);
        assertTrue(pi[45] != 0, "amount > uint64 spills into an upper PI limb");

        // The real production decoder rejects every amount whose limbs [40..46] are non-zero.
        vm.expectRevert(CloseFundingMaterializer.InvalidLateDeposit.selector);
        materializer.claimLateDeposit(manager, abi.encode(pi));

        // No recovery path ran: escrow, pending ledger, cursor, anchor and nullifier are untouched.
        assertEq(rollup.totalEscrowed(), amount, "escrow permanently locked");
        assertEq(address(rollup).balance, amount, "ETH remains in IntmaxRollup");
        assertEq(rollup.pendingWithdrawals(depositor), 0, "depositor was not credited");
        assertEq(materializer.lateBalanceStateCommitment(CHANNEL), INITIAL_BALANCE, "cursor untouched");
        assertEq(materializer.lateBalanceAnchorBlock(CHANNEL), 0, "anchor untouched");
        assertFalse(materializer.lateReceiveNullifierUsed(CHANNEL, nullifier), "nullifier unused");
        vm.expectRevert(IntmaxRollup.NothingToWithdraw.selector);
        vm.prank(depositor);
        rollup.withdraw(1);
        emit log_string("claimLateDeposit reverted InvalidLateDeposit; 19 ETH permanently in escrow");
    }

    /// Control: the exact same channel/close/materializer flow refunds a sub-`uint64` deposit
    /// through the same late-deposit lane and lets the depositor pull it via `IntmaxRollup.withdraw`.
    function test_controlSubU64DepositIsRefundableThroughSameLane() external {
        uint256 amount = 1_000_000;
        assertLe(amount, type(uint64).max, "control amount fits uint64");
        vm.deal(depositor, 1 ether);
        vm.prank(depositor);
        rollup.deposit{value: amount}(bytes32(uint256(uint160(depositor))), 0, amount, bytes32(0));
        assertEq(rollup.totalEscrowed(), amount);

        _closeAndMaterialize();
        assertEq(rollup.totalEscrowed(), amount);

        bytes32 nullifier = keccak256("poc-late-deposit-control");
        bytes32 next = keccak256(abi.encode(INITIAL_BALANCE, "control-next"));
        uint256[] memory pi =
            _depositPi(INITIAL_BALANCE, next, GENESIS_EXT, 0, nullifier, depositor, 0, amount);
        assertEq(pi[45], 0, "upper amount limbs are zero for a sub-uint64 amount");
        materializer.claimLateDeposit(manager, abi.encode(pi));

        assertEq(rollup.pendingWithdrawals(depositor), amount, "depositor credited by late-deposit lane");
        assertEq(materializer.lateBalanceStateCommitment(CHANNEL), next, "cursor advanced");
        assertTrue(materializer.lateReceiveNullifierUsed(CHANNEL, nullifier), "nullifier consumed");
        assertEq(rollup.totalEscrowed(), 0, "escrow debited by the refund");

        uint256 balanceBefore = depositor.balance;
        vm.prank(depositor);
        rollup.withdraw(amount);
        assertEq(depositor.balance, balanceBefore + amount, "depositor recovered the deposit");
        assertEq(address(rollup).balance, 0, "rollup paid the control deposit out");
        emit log_named_uint("control refunded amount (wei)", amount);
    }

    // ── real close + signed-head materialization ──

    function _closeAndMaterialize() internal returns (bytes32 closeDigest) {
        uint256[10] memory amounts;
        uint32[10] memory registry; // slot 0 = native ETH (0), tokenCount = 1
        bytes32 tfd = settlementVerifier.tokenFundsDigest(registry, 1, amounts);

        uint256[] memory backingPi = new uint256[](35);
        backingPi[0] = CHANNEL;
        _putBytes32(backingPi, 1, SETTLED_TX_CHAIN);
        _putBytes32(backingPi, 9, tfd);
        _putBytes32(backingPi, 17, GENESIS_EXT);
        // anchorBlockNumber (25) = 0, processedSendBlockNumber (26) = 0
        _putBytes32(backingPi, 27, INITIAL_BALANCE);
        bytes memory backingProof = abi.encode(backingPi);

        materializer.attestSignedHeadBacking(manager, backingProof);
        assertTrue(
            materializer.hasSignedHeadBacking(address(manager), CHANNEL, SETTLED_TX_CHAIN, tfd, false),
            "signed-head backing attested"
        );

        uint64 expectedFreezeNonce = manager.currentCloseFreezeNonce();
        uint64 cancellationFloor = manager.highestCancelledRevivedStateVersion();
        vm.prank(alice);
        manager.requestClose(expectedFreezeNonce, cancellationFloor);
        vm.warp(block.timestamp + manager.GRACE_BEFORE_PROCESS_SECS() + 1);

        ChannelSettlementManager.CloseIntent memory intent = _intent(1);
        manager.submitCloseIntent(intent, this._closeProofCd(intent));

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
        assertEq(materializer.materializedChannelExit(CHANNEL), closeDigest, "channel exit materialized");
        assertEq(materializer.lateBalanceStateCommitment(CHANNEL), INITIAL_BALANCE, "late cursor initialized");
        assertEq(materializer.lateBalanceAnchorBlock(CHANNEL), 0, "late anchor initialized");
    }

    function _intent(uint64 freezeNonce)
        internal
        pure
        returns (ChannelSettlementManager.CloseIntent memory intent)
    {
        uint256[10] memory amounts;
        uint32[10] memory registry;
        intent = ChannelSettlementManager.CloseIntent({
            closeNonce: freezeNonce,
            finalEpoch: 9,
            finalSmallBlockNumber: 22,
            closeFreezeNonce: freezeNonce,
            finalChannelStateDigest: FINAL_CHANNEL_STATE,
            finalBalanceStateH1: FINAL_BALANCE_H1,
            channelFundAmounts: amounts,
            tokenRegistry: registry,
            tokenCount: 1,
            channelFundIntmaxStateRoot: GENESIS_EXT,
            burnTxHash: bytes32(0),
            closeWithdrawalDigest: CLOSE_WITHDRAWAL_DIGEST,
            snapshotMediumBlockNumber: 0,
            finalStateVersion: 12,
            finalSettledTxChain: SETTLED_TX_CHAIN,
            finalSettledTxAccumulatorRoot: SETTLED_ACCUMULATOR
        });
    }

    /// External calldata frame keeps the 21-field CloseProofFields build off the via-IR stack.
    function _closeProofCd(ChannelSettlementManager.CloseIntent calldata intent)
        external
        view
        returns (bytes memory)
    {
        uint32 delegateCount = uint32(manager.activeDelegateCount());
        uint256[] memory limbs = settlementVerifier.expectedCloseLimbs(
            CloseProofFields({
                channelId: CHANNEL_ID,
                closeNonce: intent.closeNonce,
                finalEpoch: intent.finalEpoch,
                finalSmallBlockNumber: intent.finalSmallBlockNumber,
                closeFreezeNonce: intent.closeFreezeNonce,
                finalChannelStateDigest: intent.finalChannelStateDigest,
                finalBalanceStateH1: intent.finalBalanceStateH1,
                channelFundAmounts: intent.channelFundAmounts,
                tokenRegistry: intent.tokenRegistry,
                tokenCount: intent.tokenCount,
                channelFundIntmaxStateRoot: intent.channelFundIntmaxStateRoot,
                burnTxHash: intent.burnTxHash,
                closeWithdrawalDigest: intent.closeWithdrawalDigest,
                snapshotMediumBlockNumber: intent.snapshotMediumBlockNumber,
                finalStateVersion: intent.finalStateVersion,
                finalSettledTxChain: intent.finalSettledTxChain,
                finalSettledTxAccumulatorRoot: intent.finalSettledTxAccumulatorRoot,
                memberSetCommitment: manager.registeredMemberSetCommitment(),
                memberCount: manager.activeMemberCount(),
                minDelegateCount: delegateCount
            }),
            delegateCount
        );
        return CloseTestLib.proofWithLimbs(limbs);
    }

    // ── 49-limb late-deposit statement with full uint256 amount ──

    function _depositPi(
        bytes32 previous,
        bytes32 next,
        bytes32 ext,
        uint64 anchor,
        bytes32 nullifier,
        address payee,
        uint32 asset,
        uint256 amount
    ) internal pure returns (uint256[] memory pi) {
        pi = new uint256[](49);
        pi[0] = CHANNEL;
        _putBytes32(pi, 1, previous);
        _putBytes32(pi, 9, next);
        _putBytes32(pi, 17, ext);
        pi[25] = anchor;
        _putBytes32(pi, 26, nullifier);
        for (uint256 i; i < 5; ++i) {
            pi[34 + i] = uint32(uint160(payee) >> (128 - 32 * i));
        }
        pi[39] = asset;
        for (uint256 i; i < 8; ++i) {
            pi[40 + i] = uint32(amount >> (224 - 32 * i));
        }
        pi[48] = 1;
    }

    function _putBytes32(uint256[] memory limbs, uint256 offset, bytes32 value) internal pure {
        uint256 v = uint256(value);
        for (uint256 i; i < 8; ++i) {
            limbs[offset + i] = uint32(v >> (224 - 32 * i));
        }
    }
}
