// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {CloseSettlementBase} from "./CloseSettlementBase.sol";
import {LateReceiptRollup} from "./LateIncomingLifecycle.t.sol";
import {ChannelSettlementManager, IChannelSettlementVerifier} from "../src/ChannelSettlementManager.sol";
import {CloseFundingMaterializer} from "../src/CloseFundingMaterializer.sol";
import {IntmaxRollup} from "../src/IntmaxRollup.sol";
import {MockPinnedMleVerifierV2} from "./helpers/MockPinnedMleVerifierV2.sol";
import {IERC20} from "../src/SafeERC20.sol";
import {SimpleERC20} from "./tokens/TestTokens.sol";

/// @notice PoC demonstrating permanent fund freeze when a closed channel receives a finalized
///         inter-channel transfer of an L1-registered ERC-20 token absent from its `finalizedTokenRegistry`.
/// @dev Exercises the unmodified production `CloseFundingMaterializer` and `ChannelSettlementManager`
///      contracts; only the unrelated rollup ledger (`LateReceiptRollup`) and MLE verifier adapter
///      (`MockPinnedMleVerifierV2`) are mocked.
contract PoC_LateIncomingUnregisteredTokenFreeze is CloseSettlementBase {
    uint32 constant TOKEN = 55;
    uint32 constant OTHER_TOKEN = 99;
    bytes32 constant INITIAL = keccak256("full closing Balance commitment");
    bytes32 constant EXT = keccak256("finalized extended state");

    LateReceiptRollup rollup;
    CloseFundingMaterializer materializer;
    MockPinnedMleVerifierV2 backingVerifier;
    MockPinnedMleVerifierV2 lateVerifier;
    SimpleERC20 token;

    function setUp() public override {
        super.setUp();
        rollup = new LateReceiptRollup(IChannelSettlementVerifier(address(verifier)));
        registry = rollup;
        bytes32[] memory members = new bytes32[](3);
        members[0] = USER_A;
        members[1] = USER_B;
        members[2] = USER_C;
        registry.register(uint32(CHANNEL_ID), BP_MEMBER_SLOT, members);
        backingVerifier = new MockPinnedMleVerifierV2(block.chainid);
        lateVerifier = new MockPinnedMleVerifierV2(block.chainid);
        materializer = new CloseFundingMaterializer(
            IntmaxRollup(payable(address(rollup))), backingVerifier, lateVerifier, lateVerifier
        );
        manager = _deployManagerWithMaterializer(registry, alice, bob, carol, address(materializer));
        rollup.bind(materializer, address(manager));
        token = new SimpleERC20("Late receipt token");
        registry.setToken(TOKEN, IERC20(address(token)));
        vm.deal(address(rollup), 1e30);
        token.mint(address(rollup), 1e30);
        rollup.setEscrow(0, 1e30);
        rollup.setEscrow(TOKEN, 1e30);
        uint256[10] memory funds;
        funds[0] = 75;
        funds[1] = 40;
        uint32[10] memory tokens;
        tokens[1] = TOKEN;
        ChannelSettlementManager.CloseIntent memory intent = _intentWithTokens(1, 9, 22, 1, funds, tokens, 2);
        uint256[] memory pi = new uint256[](35);
        pi[0] = uint32(CHANNEL_ID);
        _word(pi, 1, intent.finalSettledTxChain);
        _word(pi, 9, verifier.tokenFundsDigest(tokens, 2, funds));
        _word(pi, 17, EXT);
        pi[25] = 10;
        pi[26] = 10;
        _word(pi, 27, INITIAL);
        bytes memory backing = abi.encode(pi);
        materializer.attestSignedHeadBacking(manager, backing);
        _requestCloseAndElapseGrace();
        manager.submitCloseIntent(intent, _closeProof(intent));
        vm.warp(block.timestamp + CHALLENGE_PERIOD + 1);
        manager.finalizeCloseGuarded(manager.getPendingClose().closeIntentDigest, manager.closeRequestGeneration());
        materializer.materializeSignedHead(manager, backing);
    }

    function _word(uint256[] memory pi, uint256 offset, bytes32 value) internal pure {
        for (uint256 i; i < 8; ++i) pi[offset + i] = uint32(uint256(value) >> (224 - 32 * i));
    }

    function _proof(bytes32 previous, bytes32 next, bytes32 nf, address recipient, uint32 asset, uint64 amount)
        internal
        view
        returns (bytes memory)
    {
        uint256[] memory pi = new uint256[](59);
        pi[0] = uint32(CHANNEL_ID);
        _word(pi, 1, manager.finalizedCloseIntentDigest());
        _word(pi, 9, manager.finalizedBalanceStateH1());
        _word(pi, 17, previous);
        _word(pi, 25, next);
        _word(pi, 33, EXT);
        pi[41] = 10;
        _word(pi, 42, nf);
        for (uint256 i; i < 5; ++i) pi[50 + i] = uint32(uint160(recipient) >> (128 - 32 * i));
        pi[55] = asset;
        pi[56] = amount >> 32;
        pi[57] = uint32(amount);
        pi[58] = 1;
        return abi.encode(pi);
    }

    function _key(bytes32 nf) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(bytes4(0x494d4c43), uint32(CHANNEL_ID), manager.finalizedCloseIntentDigest(), nf));
    }

    function test_poc_lateIncomingRevertsForRollupRegisteredTokenNotInChannelRegistry() external {
        // Register OTHER_TOKEN (e.g., USDC) on the rollup with real escrowed balance.
        // The closed channel's finalizedTokenRegistry is [0, 55] (tokenCount = 2) and does NOT contain 99.
        SimpleERC20 otherToken = new SimpleERC20("Unregistered In Channel Token");
        registry.setToken(OTHER_TOKEN, IERC20(address(otherToken)));
        otherToken.mint(address(rollup), 1e30);
        rollup.setEscrow(OTHER_TOKEN, 1e30);

        // Sanity: channel's finalizedTokenRegistry contains only [0, 55].
        assertEq(manager.finalizedTokenCount(), 2);
        assertEq(manager.finalizedTokenRegistry(0), 0);
        assertEq(manager.finalizedTokenRegistry(1), TOKEN);

        // Sanity: OTHER_TOKEN is registered on the rollup and escrowed.
        assertEq(address(registry.tokenAddressOf(OTHER_TOKEN)), address(otherToken));
        assertEq(rollup.escrow(OTHER_TOKEN), 1e30);

        // Build a valid 59-limb LateIncoming proof for OTHER_TOKEN (99) addressed to alice.
        // LateIncomingCircuit + PostCloseClaimCircuit::new_late_binding() do NOT constrain token_index
        // to H1.token_registry, so this proof is legitimately producible on-chain.
        bytes32 previous = materializer.lateBalanceStateCommitment(uint32(CHANNEL_ID));
        bytes32 next = keccak256(abi.encode(previous, "other-token-late-incoming"));
        bytes32 nf = keccak256("other-token-receive-nullifier");
        uint64 amount = 1_000_000;
        bytes memory proof = _proof(previous, next, nf, alice, OTHER_TOKEN, amount);

        // CloseFundingMaterializer.claimLateIncoming reverts with InvalidLateIncoming() solely
        // because OTHER_TOKEN is absent from manager.finalizedTokenRegistry.
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(manager, proof);

        // Verify the funds remain permanently trapped in rollup escrow and alice cannot claim.
        assertEq(rollup.escrow(OTHER_TOKEN), 1e30);
        assertEq(manager.lateIncomingFundAmount(OTHER_TOKEN), 0);
        assertEq(otherToken.balanceOf(alice), 0);

        // Contrast: identical proof structure for TOKEN (55, present in finalizedTokenRegistry) succeeds.
        bytes32 nfOk = keccak256("registered-token-receive-nullifier");
        bytes32 nextOk = keccak256(abi.encode(previous, "registered-token-late-incoming"));
        materializer.claimLateIncoming(manager, _proof(previous, nextOk, nfOk, alice, TOKEN, amount));
        manager.pullChannelTokenFunds(TOKEN);
        bytes32 keyOk = _key(nfOk);
        vm.prank(alice);
        manager.claimWithdrawalCredit(keyOk);
        assertEq(token.balanceOf(alice), amount);
    }
}
