# Severity

Medium

# Kind of Vulnerability

Smart Contract

# User story

Suppose Bob is part of a payment channel that only holds ETH (or a small subset of supported ERC-20 tokens), and Alice sends him USDC from another channel where USDC is enabled. Alice's channel permanently deducts the USDC when her transfer is finalized on-chain.

Bob's channel cannot accept the USDC transfer while open unless every co-signer agrees to add USDC to the channel's fixed 10-token list—and once Bob's channel closes (for example, because a co-signer is offline, the channel already has 10 other tokens, or the close finishes while Alice's transfer is in flight), that token list can never be changed again. Normally, the protocol provides a post-close recovery path so Bob can still claim incoming transfers that arrived too late. However, that recovery contract rejects any token not already listed in Bob's closed channel, even though the rollup already tracks and escrows the token. As a result, Alice no longer has the USDC, Bob can never claim it, and the funds are permanently locked inside the rollup contract.

# Eligibility

This vulnerability causes permanent freezing of user ERC-20 funds in the `IntmaxRollup` L1 escrow contract (`escrowedByToken[tokenIndex]`), which is a Critical impact in scope for the INTMAX V3 audit competition. It affects the production L1 settlement contract `contracts/src/CloseFundingMaterializer.sol` and can occur during normal multi-token operation without privileged access, cryptographic breaks, or assumptions outside the protocol's documented multi-channel design. It is distinct from known issues and prior findings (in particular, it is unrelated to concurrent-claim cursor stalling).

# Vulnerability

`CloseFundingMaterializer.claimLateIncoming` (`contracts/src/CloseFundingMaterializer.sol:482-525`) is the sole L1 recovery lane for finalized inter-channel (C2C) transfers that were not imported into a channel's signed state before closure. Before crediting the exit, lines 506-511 reject any transfer whose base `tokenIndex` (`pi[55]`) is not present in the closed channel's immutable `manager.finalizedTokenRegistry`:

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
3. **The ZK proof itself allows unregistered tokens:** Neither `LateIncomingCircuit::new` (`src/circuits/channel/late_incoming_circuit.rs:110-188`, binding `q[56]` directly to `receive.transfer_witness.transfer.token_index` at line 133) nor `PostCloseClaimCircuit::new_late_binding()` / `Self::build(true)` (`src/circuits/channel/post_close_claim_circuit.rs:355-620`, binding `token_index` at line 430 and `token_count`/`token_registry` at lines 469-496 without linking them) constrains `token_index` to appear in `H1.token_registry`.
4. **Downstream L1 accounting already supports any rollup-registered token:** `CloseFundingMaterializer.claimLateDeposit` (`contracts/src/CloseFundingMaterializer.sol:535-573`) omits the `finalizedTokenRegistry` check, `IntmaxRollup.creditChannelExit` (`contracts/src/IntmaxRollup.sol:862-879`) and `ChannelSettlementManager.creditLateIncoming` (`contracts/src/ChannelSettlementManager.sol:1656-1661`) operate directly on the base `tokenIndex` without reading `finalizedTokenRegistry`, and `ChannelSettlementManager.pullChannelTokenFunds` / `_pullChannelFunds` (`contracts/src/ChannelSettlementManager.sol:1700-1738`) and `ChannelSettlementManager.claimWithdrawalCredit` (`contracts/src/ChannelSettlementManager.sol:1744-1780`) resolve `registry.tokenAddressOf(tokenIndex)` directly against the rollup's canonical registry (`IntmaxRollup.sol:590`).
5. **No alternative exit path exists:** `submitPostCloseClaim` (`contracts/src/ChannelSettlementManager.sol:1629-1652`) only handles already-imported `IMUI` accumulator leaves and also checks `finalizedTokenRegistry` (lines 1634-1638); `submitWithdrawalClaim` (`contracts/src/ChannelSettlementManager.sol:1589-1592`) only claims signed `H1` slot balances; `claimLateDeposit` (`contracts/src/CloseFundingMaterializer.sol:535-573`) only refunds L1 deposits (`ReceiveDeposit`); `cancelClose` (`contracts/src/ChannelSettlementManager.sol:1298-1299`) requires `pendingClose.active`, so a `Closed` channel cannot be reopened; and `IntmaxRollup.withdrawERC20` (`contracts/src/IntmaxRollup.sol:1856`) requires a burn `SendTx` from a live channel.

The check in `claimLateIncoming` appears to have been copied from `ChannelSettlementManager.submitPostCloseClaim`, where requiring membership in `finalizedTokenRegistry` is valid because only already-imported state is claimed—whereas `claimLateIncoming` exists specifically for unimported transfers.

# Exploit

Any participant in any channel that has token `T` registered can trigger this—either inadvertently during normal multi-token operation or maliciously to grieve/freeze funds sent to a target channel whose token registry lacks `T`. No privileged role, collusion, or cryptographic break is required.

Preconditions:

- A rollup has at least one ERC-20 token `T` (`tokenIndex != 0`) registered via `registerToken` and escrowed in `IntmaxRollup.escrowedByToken[T]`.
- Channel A holds token `T` in its `token_registry` (e.g., `[0, T]`).
- Channel B does not include `T` in its `finalizedTokenRegistry` when it closes (e.g., `[0]` or `[0, U]` with `U != T`, because Channel B never registered `T`, already had `MAX_CHANNEL_TOKENS = 10` other tokens, co-signers were unavailable/uncooperative to sign a `TokenRegister` transition, or Channel B closed while the transfer was in flight).

Step-by-step mechanics:

1. A participant in Channel A constructs and gets co-signers to sign an inter-channel transfer of `amount` units of token `T` addressed to a participant slot in Channel B (using Channel B's `channel_id` and recipient slot credentials). Because `InterChannelSendUpdateWitness::verify` only checks Channel A's `token_registry`, the transfer is valid even though Channel B lacks `T`.
2. The block producer posts and finalizes Channel A's `TxV2` on `IntmaxRollup`, permanently debiting `amount` of token `T` from Channel A's `channel_fund` and L2 `asset_tree_root`.
3. Channel B cannot import the transfer while open (`InterChannelFundImportUpdateWitness::verify` rejects `T`) or closes before importing it. Once `finalizeCloseGuarded` and `materializeSignedHead` complete, `managerB.finalizedTokenRegistry` is permanently immutable without `T`, and `lateBalanceStateCommitment[channelB]` is initialized.
4. The recipient in Channel B generates a valid 59-limb `LateIncomingCircuit` proof consuming the finalized transfer of token `T` (with `pi[55] = T` and `pi[56..57] = amount`). This proof is legitimately producible because neither `LateIncomingCircuit` nor `PostCloseClaimCircuit::new_late_binding()` checks membership of `token_index` in `H1.token_registry`.
5. Calling `CloseFundingMaterializer.claimLateIncoming(managerB, proof)` unconditionally reverts at `contracts/src/CloseFundingMaterializer.sol:511` with `InvalidLateIncoming()` because `T` is absent from `managerB.finalizedTokenRegistry`.
6. With Channel A permanently debited on L2, Channel B permanently `Closed`, and no other L1 exit path for unimported C2C transfers, `amount` units of token `T` remain permanently frozen in `IntmaxRollup.escrowedByToken[T]`.

# Reproduction

The Foundry PoC is at `contracts/test/late-incoming-unregistered-token-freeze.t.sol` (symlinked at `examples/late-incoming-unregistered-token-freeze/late-incoming-unregistered-token-freeze.t.sol`), backed by the zero-mock fixture generator at `examples/late-incoming-unregistered-token-freeze/main.rs`.

`PoC_LateIncomingUnregisteredTokenFreeze` deploys the unmodified production `IntmaxRollup`, `BlobKZGVerifierExt`, `PinnedMleVerifierV2`, `ChannelSettlementVerifier`, `CloseFundingMaterializer`, and `ChannelSettlementManager` contracts with zero mocks. It:

- Registers real ERC-20 tokens `TOKEN = 55` and `OTHER_TOKEN = 99` on `IntmaxRollup`, deposits `1,000,000` units of each, finalizes a real 5-block `Validity` MLE proof + KZG sidecar (including a channel-1 → channel-2 inter-channel transfer carrying both tokens), and closes/materializes channel 2 with `finalizedTokenRegistry = [0, 55]` (`finalizedTokenCount = 2`) using real `CloseAssetBacking` and `ChannelClose` MLE proofs.
- Verifies a real 59-limb `LateIncoming` MLE proof for `OTHER_TOKEN = 99` (`pi[55] = 99`) addressed to `alice`, asserts `claimLateIncoming` reverts with `CloseFundingMaterializer.InvalidLateIncoming()`, and confirms `rollup.escrowedByToken(99)` remains `1,000,000`, `manager.lateIncomingFundAmount(99)` remains `0`, and `otherToken.balanceOf(alice)` remains `0`.
- Contrasts this with a real 59-limb `LateIncoming` MLE proof for `TOKEN = 55` (present in `finalizedTokenRegistry`), which succeeds end-to-end through `claimLateIncoming` → `pullChannelTokenFunds` → `claimWithdrawalCredit`.

Optionally regenerate the fixtures from the repo root (requires ~33 GiB RAM):

```bash
cargo run --release --features "close-fixture-bin authenticated-tail-receive" --example late-incoming-unregistered-token-freeze
```

Run from `contracts/`:

```bash
forge test --match-path test/late-incoming-unregistered-token-freeze.t.sol -vv
```

Verified output:

```text
Ran 1 test for test/late-incoming-unregistered-token-freeze.t.sol:PoC_LateIncomingUnregisteredTokenFreeze
[PASS] test_poc_lateIncomingRevertsForRollupRegisteredTokenNotInChannelRegistry() (gas: 78327928)
Suite result: ok. 1 passed; 0 failed; 0 skipped; finished in 3.56s (171.05ms CPU time)

Ran 1 test suite in 3.56s (3.56s CPU time): 1 tests passed, 0 failed, 0 skipped (1 total tests)
```

# Fix

In `CloseFundingMaterializer.claimLateIncoming` (`contracts/src/CloseFundingMaterializer.sol:506-511`), replace the `manager.finalizedTokenRegistry` membership loop with a check against the rollup's canonical token registry:

```solidity
uint32 tokenIndex = uint32(pi[55]);
if (tokenIndex != 0 && address(rollup.tokenAddressOf(tokenIndex)) == address(0)) {
    revert InvalidLateIncoming();
}
```

This aligns `claimLateIncoming` with `claimLateDeposit`, `IntmaxRollup.creditChannelExit`, and `ChannelSettlementManager.pullChannelTokenFunds` / `claimWithdrawalCredit`, allowing recipients in closed channels to recover any valid finalized inter-channel transfer of a rollup-registered token even when that token was absent from the channel's local `finalizedTokenRegistry`.
