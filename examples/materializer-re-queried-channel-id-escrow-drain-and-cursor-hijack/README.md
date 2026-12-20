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

# Vulnerability

In `contracts/src/CloseFundingMaterializer.sol`, `materializeSignedHead()` validates a `CloseAssetBacking` proof against `manager.channelId()`, but `BackingStatement` (`contracts/src/CloseFundingMaterializer.sol:178-191`) omits `channelId`. As a result, `materializeSignedHead()` does not bind the one-time exit latch (`materializedChannelExit[channelId]`), the post-ordering check (`lastPostedBlock[channelId]`), or the late-lane recovery cursor (`lateBalanceStateCommitment[channelId]`, `lateBalanceAnchorBlock[channelId]`) to the proof-authenticated `channelId = uint32(pi[0])`. Instead, it re-queries the untrusted `manager.channelId()` view function three separate times in a single transaction:

1. **Proof validation (`_validateBackingPublicInputs`, `contracts/src/CloseFundingMaterializer.sol:657-685`):** Line 667 reads `uint32 channelId = uint32(manager.channelId())`, verifies `managerOfChannel[channelId] == address(manager)` (line 668) and `pi[0] == channelId` (line 669), and then discards `channelId` when building `BackingStatement`.
2. **Exit latch and escrow credit (`_materialize`, `contracts/src/CloseFundingMaterializer.sol:595-647`):** Line 602 discards the proof's `pi[0]` and calls `uint32(m.channelId())` a second time to check `managerOfChannel[channelId] == manager` (line 603), `frozenGeneration[channelId]` (lines 604–605), `materializedChannelExit[channelId] == bytes32(0)` (line 606), and `lastPostedBlock[channelId] > processedSendBlockNumber` (line 620), record `materializedChannelExit[channelId] = digest` (line 641), and invoke `rollup.creditChannelExit(manager, registry[i], amount)` (line 644).
3. **Late-lane cursor update (`materializeSignedHead`, `contracts/src/CloseFundingMaterializer.sol:458-477`):** After `_materialize()` returns—having just mutated `materializedChannelExit[channelId]` from zero to `digest`—line 474 calls `uint32(manager.channelId())` a third time with no `managerOfChannel[channelId] == address(manager)` check at all, and overwrites `lateBalanceStateCommitment[channelId]` (line 475) and `lateBalanceAnchorBlock[channelId]` (line 476).

Three surrounding design gaps complete the vulnerability:

- `bindManager()` (`contracts/src/CloseFundingMaterializer.sol:303-325`) only checks `managerOfChannel[channelId]` (lines 312–313) and never enforces a 1-to-1 bijection (e.g., `channelOfManager[manager] == 0`), so the same malicious manager contract can be bound to arbitrarily many channel IDs.
- `_backingProofId()` (`contracts/src/CloseFundingMaterializer.sol:706-710`) keys `attestedBackingProof` on `(BACKING_PROOF_DOMAIN, block.chainid, address(this), address(rollup), manager, keccak256(proof))` rather than `channelId`, so an attestation receipt for channel `A` remains valid even when `_materialize()` credits channel `B`.
- A related minor re-query exists in `attestSignedHeadBacking()` (`contracts/src/CloseFundingMaterializer.sol:392`), which calls `manager.channelId()` after `_validateBackingPublicInputs()` to derive `statementKey` (lines 393–394) for `signedHeadBackingProcessedSendPlusOne` (lines 396–399), though `statementKey` still includes `address(manager)` so it cannot affect other managers.

Because a `view` function (`STATICCALL`) can inspect both `gasleft()` and updated storage in `CloseFundingMaterializer` (`materializedChannelExit`), a malicious manager can return different channel IDs on the three calls within one transaction, bypassing the pass-3 H2 fix. Under normal operation, only a compromised `IntmaxRollup.deployer` Timelock can bind such a manager via `IntmaxRollup.registerSettlementManager()` (`contracts/src/IntmaxRollup.sol:800-801`); authentic `ChannelSettlementManager` deployments store `channelId` as an `immutable` (`contracts/src/ChannelSettlementManager.sol:632`).

The late-cursor overwrite cannot escalate to cross-channel late-claim theft because both `claimLateIncoming()` (`contracts/src/CloseFundingMaterializer.sol:482-525`, lines 483 and 495) and `claimLateDeposit()` (`contracts/src/CloseFundingMaterializer.sol:535-573`, lines 536 and 549) query `manager.channelId()` only once, verify `managerOfChannel[channelId] == address(manager)` and `pi[0] == channelId`, and update nullifier and cursor state before making external calls.

# Exploit

**Prerequisites:**

- The genuine `CloseFundingMaterializer` is installed as the set-once exit materializer on `IntmaxRollup`, and either users hold ETH/ERC-20 deposits in escrow (Path 1) or at least one honest channel has closed and initialized its `lateBalanceStateCommitment` / `lateBalanceAnchorBlock` (Path 2).
- Under the pass-3 H2 threat model (compromised `IntmaxRollup.deployer` Timelock), a malicious manager contract with mutable `channelId()` behavior is registered via `IntmaxRollup.registerSettlementManager()` (`contracts/src/IntmaxRollup.sol:800-801`) at a finalized rollup head.
- Once bound, either the manager's operator or any unprivileged caller invoking the permissionless `materializeSignedHead()` can execute the exploit.

**Attack Path 1 — Complete rollup escrow drain (multi-channel binding):**

1. Register channels `A, B, ...` on `IntmaxRollup` and deploy one malicious manager contract `mgr`.
2. Setting `mgr.channelId()` to each channel ID in turn, call `IntmaxRollup.registerSettlementManager(address(mgr))` so `managerOfChannel[A] == managerOfChannel[B] == ... == address(mgr)`.
3. Obtain one valid `CloseAssetBacking` proof `P` for channel `A` covering fund amount `X`, freeze each bound channel via `freezeFromManager(channelId, 1)` (matching `m.channelId() == channelId` at `CloseFundingMaterializer.sol:335`), set `mgr`'s reported status to `Closed` with finalized vectors matching `P`'s `settledTxChain` and `tokenFundsDigest`, and call `materializer.attestSignedHeadBacking(mgr, P)`.
4. Call `materializer.materializeSignedHead(mgr, P)` with `channelId()` returning `A`. Channel `A` materializes and `rollup.creditChannelExit` credits `X`.
5. Configure `mgr.channelId()` to return `A` while `gasleft() > threshold` and `B` once `gasleft() <= threshold`, then call `materializer.materializeSignedHead{gas: G}(mgr, P)` with the exact same proof `P`:
   - `_validateBackingPublicInputs()` (line 667) sees `gasleft() > threshold`, receives `A`, and passes `managerOfChannel[A] == mgr` and `pi[0] == A`; `attestedBackingProof[proofId]` also passes because `proofId` omits `channelId`.
   - `_materialize()` (line 602) sees `gasleft() <= threshold`, receives `B`, passes `managerOfChannel[B] == mgr`, `frozenGeneration[B] != 0`, and `materializedChannelExit[B] == bytes32(0)`, matches `_tokenFundsDigest` against `P`'s `tokenFundsDigest`, sets `materializedChannelExit[B] = digest`, and calls `rollup.creditChannelExit(mgr, registry[i], X)` a second time.
   - Line 474 also receives `B` and updates `lateBalanceStateCommitment[B]` and `lateBalanceAnchorBlock[B]` from `P`.
6. Repeat across `k` bound channels to drain `k * X`, up to the entire `IntmaxRollup` ETH and ERC-20 escrow, then call `rollup.withdraw()`.

**Attack Path 2 — Cross-channel late-cursor poisoning / permanent freeze (single-channel binding):**

1. An honest victim channel `V` closes and materializes, initializing `lateBalanceStateCommitment[V]` and `lateBalanceAnchorBlock[V]`.
2. Bind a malicious manager `mgr` solely to attacker channel `A`, freeze `A`, attest one valid `CloseAssetBacking` proof `proofA` for `A`, and configure `mgr.channelId()` to return `V` whenever `materializer.materializedChannelExit(A) != bytes32(0)` and `A` otherwise (no `gasleft()` branching required).
3. Call `materializer.materializeSignedHead(mgr, proofA)`:
   - Line 667 (`_validateBackingPublicInputs`) and line 602 (`_materialize`) both observe `materializedChannelExit[A] == bytes32(0)` and receive `A`.
   - Line 641 sets `materializedChannelExit[A] = digest`.
   - Line 474 re-queries `manager.channelId()`, which now observes `materializedChannelExit[A] != bytes32(0)` and returns `V` (with no `managerOfChannel[V] == address(mgr)` check).
   - Lines 475–476 overwrite `lateBalanceStateCommitment[V]` and `lateBalanceAnchorBlock[V]` with `A`'s values.
4. All subsequent `claimLateIncoming()` and `claimLateDeposit()` proofs for `V` permanently revert with `InvalidLateIncoming()` or `InvalidLateDeposit()` because their `prev_balance_commitment` can never equal channel `A`'s commitment.

# Reproduction

The Foundry PoC at `contracts/test/materializer-re-queried-channel-id-escrow-drain-and-cursor-hijack.t.sol` (symlinked from `examples/materializer-re-queried-channel-id-escrow-drain-and-cursor-hijack/materializer-re-queried-channel-id-escrow-drain-and-cursor-hijack.t.sol`) attacks the unmodified `CloseFundingMaterializer` and `IntmaxRollup` contracts, using `MockPinnedMleVerifierV2` for the verifier adapters just like `contracts/test/MaterializerTrustBoundary.t.sol`. `ReplayChannelSwitchingManager` implements the malicious manager with fixed, `gasleft()`-based, and `materializedChannelExit`-based `channelId()` modes:

- `test_maliciousManagerDrainsEscrowByReplayingSingleBackingProofAcrossChannels`: Registers `CHANNEL_A` (`7`) and `CHANNEL_B` (`8`), binds one `ReplayChannelSwitchingManager` to both, deposits `10 ether`, freezes both channels, attests one `5 ether` `CloseAssetBacking` proof for `CHANNEL_A`, materializes `CHANNEL_A` (`pendingWithdrawals == 5 ether`, `totalEscrowed == 5 ether`), then replays the exact same proof with `{gas: 300_000}` and `gasThreshold = 270_000` so line 667 sees `CHANNEL_A` and line 602 sees `CHANNEL_B`. Asserts `pendingWithdrawals == 10 ether`, `totalEscrowed == 0`, and withdraws all `10 ether` (`address(mgr).balance == 10 ether`).
- `test_maliciousManagerOverwritesVictimLateBalanceCursor`: Closes and materializes honest `CHANNEL_VICTIM` (`9`) with `victimCommit`, binds a separate `ReplayChannelSwitchingManager` only to `CHANNEL_A` (`7`) with a `1 wei` proof carrying `poisonCommit`, enables storage-read switching (`mode = 2`, no `gasleft()`), calls `materializeSignedHead()`, and asserts `materializer.lateBalanceStateCommitment(CHANNEL_VICTIM) == poisonCommit`.

Run from `contracts/`:

```bash
forge test --match-path test/materializer-re-queried-channel-id-escrow-drain-and-cursor-hijack.t.sol -vv
```

Expected result: both tests pass (`2 passed; 0 failed`).

# Fix

1. **Pin `channelId` inside `BackingStatement` and eliminate all post-validation re-queries:** Add `uint32 channelId;` to `BackingStatement` (`contracts/src/CloseFundingMaterializer.sol:178-191`), populate it from `uint32(pi[0])` inside `_validateBackingPublicInputs()` (`contracts/src/CloseFundingMaterializer.sol:657-685`) after verifying `managerOfChannel[channelId] == address(manager)` and `pi[0] == channelId`, pass `statement.channelId` into `_materialize()` (`contracts/src/CloseFundingMaterializer.sol:595-647`), and write `lateBalanceStateCommitment[statement.channelId]` and `lateBalanceAnchorBlock[statement.channelId]` directly (`contracts/src/CloseFundingMaterializer.sol:474-476`). Apply the same fix to `attestSignedHeadBacking()` (`contracts/src/CloseFundingMaterializer.sol:392`) so `manager.channelId()` is never re-queried after `_validateBackingPublicInputs()`.
2. **Enforce a 1-to-1 manager-to-channel bijection in `bindManager()`:** Add `mapping(address => uint32) public channelOfManager;` and revert inside `bindManager()` (`contracts/src/CloseFundingMaterializer.sol:303-325`) if `channelOfManager[manager] != 0 && channelOfManager[manager] != channelId`, then record `channelOfManager[manager] = channelId` when binding.
