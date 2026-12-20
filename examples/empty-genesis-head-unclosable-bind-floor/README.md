# Severity

High

# Kind of Vulnerability

Liveness

# User story

Imagine Alice and Bob open a new shared payment channel on an existing rollup network that is already handling other channels. Before any money is moved inside the channel, Alice sends 5 ETH from Ethereum to fund it. Normally, Alice and Bob both sign an update to bring that deposit into the channel.

If Bob goes offline or simply refuses to sign that first update, Alice is supposed to be protected in two ways: the system's automatic 24-hour safety timer (or Alice herself) can close the channel at its last agreed starting point, and once the channel is closed Alice can claim her unimported deposit back through the late-deposit refund path.

Instead, because the network already processed activity for other channels before this channel was connected, a safety check mistakes that earlier global activity for activity inside Alice and Bob's brand-new channel. The starting state of their channel can never satisfy that check, so the close request gets stuck halfway forever: it cannot finish closing, it cannot be canceled, and Alice's refund path never unlocks. Her 5 ETH—and any later deposits sent to the same channel address—are permanently trapped unless Bob comes back and agrees to sign a new update.

# Eligibility

This vulnerability violates the protocol's completeness and liveness guarantees for non-cooperative channel exit and late-deposit recovery. It affects production smart contracts, circuits, CLI tooling, and relay orchestration (`contracts/src/CloseFundingMaterializer.sol`, `contracts/src/ChannelSettlementManager.sol`, `src/circuits/balance/switch_board.rs`, `src/circuits/balance/balance_pis.rs`, `src/circuits/channel/close_asset_backing_circuit.rs`, `src/bin/channel_member.rs`, `hosting/wallet/wallet-relay.js`, and `api/lib/cluster.js`), requires no privileged L1 role or cryptographic break, and turns both the documented 24-hour auto-close remedy and a single co-signer's unilateral `requestClose` into a permanent channel brick and deposit freeze.

Sharing one rollup and exit materializer across multiple channels is a documented deployment path: `contracts/script/DeployCloseCli.s.sol:315-319`, `hosting/wallet/bootstrap-real-chain.js:21-22,155`, `api/lib/cli.js:193-201`, and `doc/docs/deploy-runbook.md:306-308,518-526` instruct subsequent channels to reuse the first channel's materializer (and therefore bind at a nonzero finalized rollup head), while `src/bin/channel_member.rs:4801-4809,4966-4971` and `hosting/wallet/wallet-relay.js:2056-2069` set up those later channels with `SETUP_BACKING_EMPTY_GENESIS`. This finding is distinct from any pre-burn close restriction (no burn or send was ever posted for the channel) and from prior findings covering unrelated root causes.

Note on severity: because a single co-signer can trigger a permanent freeze of unimported third-party deposits in the affected window, a judge could reasonably consider Critical; it is rated High because the impact is limited to second and later channels on a shared rollup before their first funding import, the frozen amount is bounded to deposits made into that window or into an already-frozen channel, and the attacker gains no funds.

# Vulnerability

`CloseFundingMaterializer.bindManager` (`contracts/src/CloseFundingMaterializer.sol:303-325`) initializes each channel's close-vs-burn floor `lastPostedBlock[channelId]` to the global canonical rollup head at binding time:

```solidity
if (rollup.blockNumber() != rollup.latestFinalizedBlockNumber()) revert BindWithUnfinalizedHead();
if (incumbent == address(0)) {
    managerOfChannel[channelId] = manager;
    lastPostedBlock[channelId] = rollup.blockNumber();
    emit ChannelExitManagerBound(channelId, manager);
}
```

Both close admission and exit materialization compare that floor against the backing proof's `processedSendBlockNumber` (`pi[26]`):

- `CloseFundingMaterializer._hasSignedHeadBacking` (`contracts/src/CloseFundingMaterializer.sol:441-454`) requires `processedSendPlusOne - 1 >= lastPostedBlock[channelId]` whenever `requireCurrent` is `true` (which `requireSignedHeadBacking` sets whenever the manager is not `Active`, `:430-439`). `ChannelSettlementManager._checkCloseProof` (`contracts/src/ChannelSettlementManager.sol:1841-1853`) enforces this during `submitCloseIntent` (`:1106-1112`).
- `CloseFundingMaterializer._materialize` (`contracts/src/CloseFundingMaterializer.sol:618-623`) reverts `ChannelExitHasUnfinalizedBlocks()` if `lastPostedBlock[channelId] > processedSendBlockNumber`.
- `recordPost` (`contracts/src/CloseFundingMaterializer.sol:363-370`) only raises `lastPostedBlock[channelId]`, and `rollbackPost` (`contracts/src/CloseFundingMaterializer.sol:374-381`) never lowers it below the seed set by `bindManager`.

However, `processedSendBlockNumber` is not the proof's finalized anchor block; it is the Balance proof's `block_r` (`src/circuits/channel/close_asset_backing_circuit.rs:409,638`), which only advances during Balance transitions:

- The initial Balance proof for an empty-genesis channel fixes `block_r = 0` and `settled_tx_chain = 0` (`src/circuits/balance/switch_board.rs:227-235`, `src/circuits/balance/balance_pis.rs:80-88`).
- `send_tx` enforces `tx_block_number > prev.block_r` and sets `block_r` to `tx_block_number` when `spend_pis.is_valid` (leaving `prev.block_r` unchanged otherwise; `src/circuits/balance/send_tx_circuit.rs:255-262`).
- `receive_deposit` sets `block_r` to a witness `new_block_r` in `[prev_block_r, public_state.block_number]` and unconditionally pushes the deposit nullifier onto `settled_tx_chain` (`src/circuits/balance/receive_deposit_circuit.rs:314-316,349-364`).
- `receive_transfer` similarly requires a transfer transition; any nonzero `aux_data` changes `settled_tx_chain` (`src/circuits/balance/receive_transfer_circuit.rs:348-352`), and any nonzero amount changes the token-funds digest.

Because `materializeSignedHead` (`contracts/src/CloseFundingMaterializer.sol:458-477`) pins the backing proof to the closed head's exact `settledTxChain` and `tokenFundsDigest`, an honest party cannot produce a backing proof with `block_r > 0` for the empty-genesis head `(settledTxChain = 0, zero TFD)` (and likewise cannot raise `block_r` for any head whose last Balance transition was a pre-binding send). While a pre-binding receive could in principle be re-proved at a later public state, that requires the predecessor proof and private witnesses. A theoretical escape via a zero-amount, `aux_data == 0` transfer from a cooperating third channel also requires holding the stuck channel's private Balance state (salt) and custom proving relying on `aux_data` not being bound to the tx leaf in-circuit; it is unsupported by any tooling and unavailable to a depositor acting alone.

Once a close request is submitted against such a channel, it enters an inescapable `ClosePending` deadlock:

1. `submitCloseIntent` reverts `CloseNotRequested` while `Active` (`contracts/src/ChannelSettlementManager.sol:1172-1175`), and once `ClosePending` it reverts `BackingProofNotAttested` because `processedSendBlockNumber < lastPostedBlock[channelId]`.
2. `cancelClose` reverts `CloseNotActive` because `pendingClose.active` is never set (`contracts/src/ChannelSettlementManager.sol:1298-1299`). The only transition from `ClosePending` back to `Active` lives inside `cancelClose` (`contracts/src/ChannelSettlementManager.sol:1389`), with no timeout path.
3. `finalizeCloseGuarded` reverts `CloseNotActive` (`contracts/src/ChannelSettlementManager.sol:1480-1484,1494-1495`), and a second `requestClose` reverts `ChannelAlreadyFrozen` (`contracts/src/ChannelSettlementManager.sol:1089`).
4. `claimLateDeposit` reverts `ChannelExitManagerNotClosed` because `materializedChannelExit[channelId]` remains zero and `channelStatus` is not `Closed` (`contracts/src/CloseFundingMaterializer.sol:535-541`). The `claimLateIncoming` lane for unreceived incoming C2C transfers is blocked for the same reason.
5. `IntmaxRollup.deposit` (`contracts/src/IntmaxRollup.sol:1266-1280`) continues accepting deposits without checking channel status, so later deposits to the same recipient are also trapped. The only on-chain escape is a brand-new N-of-N signed head carrying a post-binding Balance transition (such as importing the deposit), which the stalling or malicious co-signer can withhold indefinitely.

This defect is reachable whenever all three conditions hold: (a) a channel's `ChannelSettlementManager` is bound via `bindManager` while the shared rollup's canonical finalized head is nonzero (`H >= 1`), which happens by construction for every second and later channel reusing a rollup's materializer; (b) the channel's only signed head(s) have no post-binding Balance transition—most naturally an empty-genesis channel (`SETUP_BACKING_EMPTY_GENESIS`, `block_r = 0`) before its first funding import, or any head whose last Balance transition is a pre-binding send; and (c) an L1 deposit (or incoming C2C transfer) lands in escrow for the channel while at least one co-signer stalls for 24 hours or refuses to co-sign the import. Note that a single-channel rollup (such as the worked one-rollup-per-channel example in `doc/docs/deploy-runbook.md`) binds at head `0` and is not affected.

# Exploit

No privileged L1 role or cryptographic break is needed. Two trigger paths exploit the precondition mismatch:

- **Benign stall (24-hour auto-close):** Channel `C` (Alice and Bob) is the second channel on a shared rollup. `bindManager` runs at finalized head `H = 3`, setting `lastPostedBlock[C] = 3`. Genesis uses `SETUP_BACKING_EMPTY_GENESIS` (backing `pi[26] = 0`). Alice deposits 5 ETH on L1 to `C`'s recipient (escrowed at block 4), and Bob's daemon goes offline before the import head is co-signed. After 24 hours, the relay's `onAutoClose` watchdog (`api/lib/cluster.js:19-21`, `hosting/wallet/wallet-relay.js:427-436`) invokes `channel_member close` (`src/bin/channel_member.rs:6041-6051`) at the last fully signed head (genesis). Unlike the library helper in `src/public_close_publisher.rs:2759-2774`, the CLI performs no `processedSendBlockNumber >= lastPostedBlock` pre-check. It submits `requestClose` (freezing the channel in `ClosePending`), after which `submitCloseIntent(genesis)` reverts `BackingProofNotAttested` on every retry because `0 < 3`. Although cooperating members can technically escape once Bob returns by co-signing a brand-new post-binding import head (see `test_escape_requiresNewNofNSignedImportHead`), the shipped close tooling has no such recovery flow.
- **Malicious participant (single-transaction unilateral freeze):** Any single co-signer (via `requestClose`, `contracts/src/ChannelSettlementManager.sol:1053-1063`) or deployment-snapshot delegate (via `requestCloseAsParticipant`, `contracts/src/ChannelSettlementManager.sol:1072-1085`) can trigger the exact same deadlock immediately after Alice's deposit lands and before any import head is signed. By refusing to co-sign a new post-binding import head, the attacker leaves `submitCloseIntent` reverting `BackingProofNotAttested`, `cancelClose` and `finalizeCloseGuarded` reverting `CloseNotActive`, any subsequent `requestClose` reverting `ChannelAlreadyFrozen`, and `claimLateDeposit` reverting `ChannelExitManagerNotClosed` permanently. Any later L1 deposit (or incoming C2C transfer) sent to the channel is likewise trapped, with no on-chain timeout or rollup-side refund path.

# Reproduction

The Solidity PoC lives at `contracts/test/empty-genesis-head-unclosable-bind-floor.t.sol` (symlinked at `examples/empty-genesis-head-unclosable-bind-floor/empty-genesis-head-unclosable-bind-floor.t.sol`). It generates all fixtures programmatically and attacks the unmodified `ChannelSettlementManager`, `CloseFundingMaterializer`, and `ChannelSettlementVerifier` binder. Only the external MLE proof adapters (`MockPinnedMleVerifierV2`) and the Rollup ledger (`EmptyGenesisBindFloorRollup`, a `MockRollupRegistry` double with a settable head) are stand-ins.

The suite covers three tests:

- `test_control_boundAtZero_genesisClosesAndDepositRefunded`: when bound at head `0`, the empty-genesis backing (`block_r = 0`) passes `submitCloseIntent`, `finalizeCloseGuarded`, and `materializeSignedHead`, and `claimLateDeposit` refunds `5 ether`.
- `test_bug_boundAtThree_closePendingForeverDepositFrozen`: when bound at head `3`, `attestSignedHeadBacking` accepts the genesis receipt, but `submitCloseIntent` reverts `BackingProofNotAttested`; `cancelClose` and `finalizeCloseGuarded` revert `CloseNotActive`; a second `requestClose` reverts `ChannelAlreadyFrozen`; and after warping 365 days and advancing the head to `400`, `submitCloseIntent` still reverts `BackingProofNotAttested` and `claimLateDeposit` still reverts `ChannelExitManagerNotClosed`, with `5 ether` stuck in escrow and status permanently `ClosePending`.
- `test_escape_requiresNewNofNSignedImportHead`: a newly signed import head with `processedSend = 4 >= 3` is admitted after the freeze, proving that recovery requires fresh N-of-N signatures including the stalling or refusing co-signer's.

Run from `contracts/`:

```bash
forge test --match-path test/empty-genesis-head-unclosable-bind-floor.t.sol -vv
```

Verified output:

```text
Ran 3 tests for test/empty-genesis-head-unclosable-bind-floor.t.sol:EmptyGenesisHeadUnclosableBindFloorTest
[PASS] test_bug_boundAtThree_closePendingForeverDepositFrozen() (gas: 8598013)
[PASS] test_control_boundAtZero_genesisClosesAndDepositRefunded() (gas: 8922085)
[PASS] test_escape_requiresNewNofNSignedImportHead() (gas: 8739334)
Suite result: ok. 3 passed; 0 failed; 0 skipped; finished in 5.54ms (8.66ms CPU time)

Ran 1 test suite in 6.27ms (5.54ms CPU time): 3 tests passed, 0 failed, 0 skipped (3 total tests)
```

# Fix

1. **Seed the floor from actual per-channel post history instead of the global rollup head.** Track a per-channel `lastSignedPostBlock[channelId]` on `IntmaxRollup` for every registered channel (updated and rolled back alongside block posting, even before a settlement manager is bound), and seed `lastPostedBlock[channelId]` in `CloseFundingMaterializer.bindManager` from that value. A channel that has never posted a block then gets a floor of `0`, keeping its empty-genesis and pre-import heads closable while preserving exact close-vs-burn ordering for channels with real pre-binding sends.
2. **Alternative deployment constraint:** Require `registerSettlementManager` to execute in the same transaction as `registerChannel` so no pre-binding channel history can exist, and seed `lastPostedBlock[channelId] = 0`.
3. **Defense in depth against `ClosePending` deadlocks:**
   - Have `channel_member close` (`src/bin/channel_member.rs:6041-6051`) and the auto-close watchdog check `processedSendBlockNumber >= lastPostedBlock[channelId]` before calling `requestClose`, matching the pre-check in `src/public_close_publisher.rs:2759-2774`.
   - Consider adding a timeout recovery path allowing a `ClosePending` channel with no active `pendingClose` to return to `Active` (and unfreeze in the materializer) if no valid initial close intent can be submitted.
