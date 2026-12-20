# Severity

Critical

# Kind of Vulnerability

Smart Contract

# User story

Suppose Bob is part of a payment channel that only holds ETH (or a small subset of supported ERC-20 tokens), and Alice sends him USDC from another channel where USDC is enabled. Alice's channel permanently deducts the USDC when her transfer is finalized on-chain.

Bob's channel cannot accept the USDC transfer while open unless every co-signer agrees to add USDC to the channel's fixed 10-token list—and once Bob's channel closes (for example, because a co-signer is offline, the channel already has 10 other tokens, or the close finishes while Alice's transfer is in flight), that token list can never be changed again. Normally, the protocol provides a post-close recovery path so Bob can still claim incoming transfers that arrived too late. However, that recovery contract rejects any token not already listed in Bob's closed channel, even though the rollup already tracks and escrows the token. As a result, Alice no longer has the USDC, Bob can never claim it, and the funds are permanently locked inside the rollup contract.

# Eligibility

This vulnerability causes permanent freezing of user ERC-20 funds in the `IntmaxRollup` L1 escrow contract (`escrowedByToken[tokenIndex]`), which is a Critical impact in scope for the INTMAX V3 audit competition. It affects the production L1 settlement contract `contracts/src/CloseFundingMaterializer.sol` and can occur during normal multi-token operation without privileged access, cryptographic breaks, or assumptions outside the protocol's documented multi-channel design. It is distinct from known issues and prior findings (in particular, it is unrelated to concurrent-claim cursor stalling).

# What

`CloseFundingMaterializer.claimLateIncoming` (`contracts/src/CloseFundingMaterializer.sol:506-511`) is the sole L1 recovery lane for finalized inter-channel (C2C) transfers that were not imported into a channel's signed state before closure. Before crediting the exit, it rejects any transfer whose base `tokenIndex` (`pi[55]`) is not present in the closed channel's immutable `manager.finalizedTokenRegistry`:

```solidity
// contracts/src/CloseFundingMaterializer.sol:506-511
uint32 tokenIndex = uint32(pi[55]);
bool registered;
for (uint256 i; i < manager.finalizedTokenCount(); ++i) {
    if (manager.finalizedTokenRegistry(i) == tokenIndex) registered = true;
}
if (!registered) revert InvalidLateIncoming();
```

In INTMAX3's multi-token architecture, each channel's `token_registry` holds at most `MAX_CHANNEL_TOKENS = 10` base token indices, stays immutable across ordinary state transitions (`src/circuits/channel/state_update_verifier.rs:1723-1739`), and becomes permanently immutable once the channel closes. This creates an irrecoverable mismatch across the L2/L1 stack:

1. **Sender side does not check recipient's token registry:** `InterChannelSendUpdateWitness::verify` (`src/circuits/channel/state_update_verifier.rs:744-750`) resolves `inter_channel_tx.token_index` only against the sender channel's `prev_state.balance_state` via `resolve_token_slot`. Once the sender's `TxV2` finalizes on `IntmaxRollup`, the sender's balance and `channel_fund` are permanently debited.
2. **Receiver side may be unable to import the token while open:** `InterChannelFundImportUpdateWitness::verify` (`src/circuits/channel/state_update_verifier.rs:902-905`) rejects tokens absent from the receiving channel's `token_registry`. Adding a token requires an N-of-N `TokenRegister` transition while open and below the 10-token cap; closing before import permanently freezes `finalizedTokenRegistry`.
3. **The ZK proof itself allows unregistered tokens:** Neither `LateIncomingCircuit` (`src/circuits/channel/late_incoming_circuit.rs:110-188`, binding `q[56]` directly to `receive.transfer_witness.transfer.token_index` at line 133) nor `PostCloseClaimCircuit::new_late_binding()` (`src/circuits/channel/post_close_claim_circuit.rs:420-505`) constrains `token_index` to appear in `H1.token_registry`.
4. **Downstream L1 accounting already supports any rollup-registered token:** `CloseFundingMaterializer.claimLateDeposit` (`contracts/src/CloseFundingMaterializer.sol:535-573`) omits the `finalizedTokenRegistry` check, and `IntmaxRollup.creditChannelExit` (`contracts/src/IntmaxRollup.sol:862-879`), `ChannelSettlementManager.creditLateIncoming` (`contracts/src/ChannelSettlementManager.sol:1656-1661`), `ChannelSettlementManager.pullChannelTokenFunds` / `_pullChannelFunds` (`contracts/src/ChannelSettlementManager.sol:1700-1738`), and `ChannelSettlementManager.claimWithdrawalCredit` (`contracts/src/ChannelSettlementManager.sol:1744-1770`) all resolve `tokenAddressOf(tokenIndex)` directly against the rollup registry.
5. **No alternative exit path exists:** `submitPostCloseClaim` (`ChannelSettlementManager.sol:1629-1652`) only handles already-imported `IMUI` accumulator leaves and also checks `finalizedTokenRegistry`; `submitWithdrawalClaim` (`ChannelSettlementManager.sol:1589-1592`) only claims signed `H1` slot balances; `claimLateDeposit` only refunds L1 deposits (`ReceiveDeposit`); `cancelClose` (`ChannelSettlementManager.sol:1298-1299`) requires `pendingClose.active`, so a `Closed` channel cannot be reopened; and `withdrawERC20` requires a burn `SendTx` from a live channel.

The check in `claimLateIncoming` appears to have been copied from `ChannelSettlementManager.submitPostCloseClaim`, where requiring membership in `finalizedTokenRegistry` is valid because only already-imported state is claimed—whereas `claimLateIncoming` exists specifically for unimported transfers.

**Proof of Concept:**

`contracts/test/late-incoming-unregistered-token-freeze.t.sol` exercises the unmodified production `CloseFundingMaterializer` and `ChannelSettlementManager` contracts (mocking only the unrelated rollup ledger `LateReceiptRollup` and MLE verifier adapter `MockPinnedMleVerifierV2`). It registers `OTHER_TOKEN = 99` on the rollup with escrowed ERC-20 balance while the closed channel has `finalizedTokenRegistry = [0, 55]`, submits a valid 59-limb `LateIncoming` proof for `OTHER_TOKEN = 99`, verifies `claimLateIncoming` reverts with `CloseFundingMaterializer.InvalidLateIncoming()` leaving the escrow trapped, and contrasts this with an identical proof for `TOKEN = 55` succeeding end-to-end through `claimLateIncoming` → `pullChannelTokenFunds` → `claimWithdrawalCredit`.

Run from `contracts/`:

```bash
forge test --match-path test/late-incoming-unregistered-token-freeze.t.sol -vv
```

# When

This vulnerability holds whenever:

- A rollup has at least one ERC-20 token `T` (`tokenIndex != 0`) registered and escrowed in `IntmaxRollup.escrowedByToken[T]`.
- Channel A holds token `T` in its `token_registry` and finalizes an inter-channel transfer of `T` to a participant in Channel B.
- Channel B does not include `T` in its `finalizedTokenRegistry` when it closes (because Channel B never registered `T`, already had `MAX_CHANNEL_TOKENS = 10` other tokens, co-signers were unavailable/uncooperative to sign a `TokenRegister` transition, or Channel B closed while the transfer was in flight).

# Who

Any participant in any channel that has token `T` registered can trigger this—either inadvertently during normal multi-token operation or maliciously to grieve/freeze funds sent to a target channel whose token registry lacks `T`. No privileged role, collusion, or cryptographic attack is required.

# Recommendation

In `CloseFundingMaterializer.claimLateIncoming` (`contracts/src/CloseFundingMaterializer.sol:506-511`), replace the `manager.finalizedTokenRegistry` membership loop with a check against the rollup's canonical token registry:

```solidity
uint32 tokenIndex = uint32(pi[55]);
if (tokenIndex != 0 && address(rollup.tokenAddressOf(tokenIndex)) == address(0)) {
    revert InvalidLateIncoming();
}
```

This aligns `claimLateIncoming` with `claimLateDeposit`, `IntmaxRollup.creditChannelExit`, and `ChannelSettlementManager.pullChannelTokenFunds` / `claimWithdrawalCredit`, allowing recipients in closed channels to recover any valid finalized inter-channel transfer of a rollup-registered token even when that token was absent from the channel's local `finalizedTokenRegistry`.
