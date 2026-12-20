# Severity

Medium

# Kind of Vulnerability

Smart Contract

# User story

INTMAX3 includes a built-in safety guarantee so that even if a privileged deployment key is compromised after users deposit funds, a rogue channel contract added to the live rollup should only be able to withdraw the exact amount backed by a valid cryptographic proof for its own channel—not steal everyone else's money or tamper with other channels.

Because the contract that handles channel closing asks the channel contract for its ID three separate times during a single close instead of remembering the ID verified inside the proof, a rogue channel contract can give different answers at each step. If it is attached to multiple channels, it can reuse one valid proof over and over to drain all user funds held in the rollup. Even if it is attached to only a single channel, it can overwrite the recovery bookmark of any honest closed channel, permanently blocking those users from claiming late deposits or incoming transfers.

# Eligibility

This finding is a direct bypass of an explicit, documented on-chain security boundary (the pass-3 H2 fix) described in `contracts/src/CloseFundingMaterializer.sol:588-594`, `doc/design_spec.md:829-841`, and tested in `contracts/test/MaterializerTrustBoundary.t.sol:93-98`. Under that threat model, even a compromised `IntmaxRollup.deployer` key that binds a malicious `ChannelSettlementManager` on a live rollup with the genuine set-once `CloseFundingMaterializer` installed must not be able to credit funds beyond what a verified `CloseAssetBacking` proof attests or corrupt other channels' state.

In transparency, exploitation strictly requires a compromised `IntmaxRollup.deployer` Timelock to register a malicious manager via `IntmaxRollup.registerSettlementManager()` (`contracts/src/IntmaxRollup.sol:800-801`). No unprivileged attacker can trigger this when `deployer` only registers authentic `ChannelSettlementManager` contracts, because real managers declare `bytes4 public immutable channelId` (`contracts/src/ChannelSettlementManager.sol:632`). Because standard Immunefi competition rules exclude or downgrade findings requiring a compromised privileged key (Timelock), competition eligibility is contested and carries a real risk of being triaged as Out of Scope. For the same reason, severity is calibrated to Medium rather than Critical, even though under the protocol's stated pass-3 H2 threat model the impact is a full escrow drain and permanent freezing of honest channels' late recovery lanes.

# What

In `contracts/src/CloseFundingMaterializer.sol`, `materializeSignedHead()` validates a `CloseAssetBacking` proof against `manager.channelId()`, but `BackingStatement` (`CloseFundingMaterializer.sol:178-191`) omits `channelId`. As a result, `materializeSignedHead()` does not bind either the one-time exit latch (`materializedChannelExit[channelId]`) or the late-lane recovery cursor (`lateBalanceStateCommitment[channelId]`, `lateBalanceAnchorBlock[channelId]`) to the proof-authenticated `channelId = uint32(pi[0])`. Instead, it re-queries the untrusted `manager.channelId()` view function three separate times in one transaction:

1. **Proof validation (`_validateBackingPublicInputs`, `contracts/src/CloseFundingMaterializer.sol:657-685`):** Line 667 reads `uint32 channelId = uint32(manager.channelId())`, verifies `managerOfChannel[channelId] == address(manager)` (line 668) and `pi[0] == channelId` (line 669), and then discards `channelId` when building `BackingStatement`.
2. **Exit latch and escrow credit (`_materialize`, `contracts/src/CloseFundingMaterializer.sol:595-647`):** Line 602 discards the proof's `pi[0]` and calls `uint32(m.channelId())` a second time to check `managerOfChannel[channelId] == manager` (line 603), `frozenGeneration[channelId]` (lines 604–605), and `materializedChannelExit[channelId] == 0` (line 606), record `materializedChannelExit[channelId] = digest` (line 641), and invoke `rollup.creditChannelExit(manager, registry[i], amount)` (line 644).
3. **Late-lane cursor update (`materializeSignedHead`, `contracts/src/CloseFundingMaterializer.sol:458-477`):** After `_materialize()` returns—having just mutated `materializedChannelExit[channelId]` from zero to `digest`—line 474 calls `uint32(manager.channelId())` a third time with no `managerOfChannel[channelId] == address(manager)` check at all, and overwrites `lateBalanceStateCommitment[channelId]` (line 475) and `lateBalanceAnchorBlock[channelId]` (line 476).

Additionally, `bindManager()` (`contracts/src/CloseFundingMaterializer.sol:303-325`) only checks `managerOfChannel[channelId]` (lines 312–313) and never enforces a 1-to-1 bijection (e.g., `channelOfManager[manager] == 0`), so the same malicious manager contract can be bound to arbitrarily many channel IDs.

Because a `view` function (`STATICCALL`) can branch on both `gasleft()` and updated storage in `CloseFundingMaterializer` (`materializedChannelExit`), a malicious manager can defeat the pass-3 H2 fix in two ways:

1. **Complete rollup escrow drain (multi-channel binding):** Bound to channels `A, B, ...`, the manager attests one valid `CloseAssetBacking` proof `P` for channel `A` covering amount `X`. After materializing channel `A` (crediting `X`), it calls `materializeSignedHead(mgr, P)` again with a tuned gas stipend so `channelId()` returns `A` at line 667 (passing `pi[0] == A` and `attestedBackingProof[proofId]`, which keys on `(address(manager), keccak256(proof))` at lines 706–710 rather than `channelId`) and returns `B` at line 602 (passing `managerOfChannel[B] == mgr` and `materializedChannelExit[B] == 0`, while `_tokenFundsDigest` matches `P`'s `tokenFundsDigest`). `rollup.creditChannelExit` pays `X` a second time. Repeating across `k` bound channels drains `k * X`, up to the entire `IntmaxRollup` ETH and ERC-20 escrow.
2. **Cross-channel late-cursor poisoning / permanent freeze (single-channel binding):** Even when bound to only channel `A`, `channelId()` returns `victimChannelId` whenever `materializer.materializedChannelExit(A) != bytes32(0)`, with no `gasleft()` trick needed. Line 474 receives `victimChannelId` and lines 475–476 overwrite `lateBalanceStateCommitment[victimChannelId]` and `lateBalanceAnchorBlock[victimChannelId]` with channel `A`'s values. All subsequent `claimLateIncoming` (`contracts/src/CloseFundingMaterializer.sol:482-525`) and `claimLateDeposit` (`contracts/src/CloseFundingMaterializer.sol:535-573`) proofs for `victimChannelId` permanently revert with `InvalidLateIncoming()` or `InvalidLateDeposit()` because their `prev_balance_commitment` can never equal channel `A`'s commitment. (This cannot escalate to cross-channel late-claim theft because both `claimLateIncoming` at line 495 and `claimLateDeposit` at line 549 query `manager.channelId()` once and verify `pi[0] == channelId`.)

A related minor re-query also exists in `attestSignedHeadBacking()` (`contracts/src/CloseFundingMaterializer.sol:392`), which calls `manager.channelId()` after `_validateBackingPublicInputs()`, though its `statementKey` still includes `address(manager)` so it does not affect other managers.

**Proof of Concept:**

`contracts/test/materializer-re-queried-channel-id-escrow-drain-and-cursor-hijack.t.sol` attacks the unmodified `CloseFundingMaterializer` and `IntmaxRollup` contracts (using `MockPinnedMleVerifierV2` just like `contracts/test/MaterializerTrustBoundary.t.sol`):

- `test_maliciousManagerDrainsEscrowByReplayingSingleBackingProofAcrossChannels` replays a single 5 ETH `CloseAssetBacking` proof for `CHANNEL_A` across `CHANNEL_A` and `CHANNEL_B`, draining all 10 ETH from `IntmaxRollup` escrow (`totalEscrowed == 0`, `address(mgr).balance == 10 ether`).
- `test_maliciousManagerOverwritesVictimLateBalanceCursor` uses a single-channel manager (without `gasleft()`) to overwrite `CHANNEL_VICTIM`'s `lateBalanceStateCommitment` with `CHANNEL_A`'s commitment.

Run from `contracts/`:

```bash
forge test --match-path test/materializer-re-queried-channel-id-escrow-drain-and-cursor-hijack.t.sol -vv
```

# When

This vulnerability holds whenever:

- The genuine `CloseFundingMaterializer` is installed as the set-once exit materializer on `IntmaxRollup` and users hold ETH/ERC-20 deposits in escrow (for the drain path), or at least one honest channel has closed and initialized its `lateBalanceStateCommitment` / `lateBalanceAnchorBlock` (for the late-cursor freeze path).
- A malicious contract implementing mutable `channelId()` behavior is registered and bound via `IntmaxRollup.registerSettlementManager()` (`contracts/src/IntmaxRollup.sol:800-801`) at a finalized rollup head.
- For the escrow drain, the malicious manager is bound to two or more channel IDs and possesses one valid `CloseAssetBacking` proof for one of those channels with finalized state matching the proof's `settledTxChain` and `tokenFundsDigest`.
- For the late-cursor freeze, the malicious manager only needs to be bound to a single channel with one valid `CloseAssetBacking` proof.

# Who

Under normal operation, only a compromised `IntmaxRollup.deployer` Timelock (the pass-3 H2 threat model) can bind a malicious `ChannelSettlementManager` contract capable of returning different values from `channelId()` across calls. Authentic `ChannelSettlementManager` deployments store `channelId` as an `immutable` (`contracts/src/ChannelSettlementManager.sol:632`), so unprivileged users cannot trigger this bug when `deployer` only registers authentic managers. Once a malicious manager is bound, its operator (or any caller invoking the permissionless `materializeSignedHead()`) can execute both attacks.

# Recommendation

1. **Pin `channelId` inside `BackingStatement` and eliminate all post-validation re-queries:** Add `uint32 channelId;` to `BackingStatement` (`contracts/src/CloseFundingMaterializer.sol:178-191`), populate it from `uint32(pi[0])` inside `_validateBackingPublicInputs()` (`contracts/src/CloseFundingMaterializer.sol:657-685`) after verifying `managerOfChannel[channelId] == address(manager)` and `pi[0] == channelId`, and pass `statement.channelId` into `_materialize()` (`contracts/src/CloseFundingMaterializer.sol:595-647`) and directly into the `lateBalanceStateCommitment[statement.channelId]` and `lateBalanceAnchorBlock[statement.channelId]` writes (`contracts/src/CloseFundingMaterializer.sol:474-476`). Apply the same fix to `attestSignedHeadBacking()` (`contracts/src/CloseFundingMaterializer.sol:392`) so `manager.channelId()` is never re-queried after `_validateBackingPublicInputs()`.
2. **Enforce a 1-to-1 manager-to-channel bijection in `bindManager()`:** Add `mapping(address => uint32) public channelOfManager;` and revert inside `bindManager()` (`contracts/src/CloseFundingMaterializer.sol:303-325`) if `channelOfManager[manager] != 0 && channelOfManager[manager] != channelId`, then record `channelOfManager[manager] = channelId` when binding.
