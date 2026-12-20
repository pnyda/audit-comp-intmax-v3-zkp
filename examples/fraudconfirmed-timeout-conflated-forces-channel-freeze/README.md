# Severity

Medium

# Kind of Vulnerability

Liveness

# User story

When a block posted to Ethereum goes unfinalized for about 12 hours, the protocol provides a harmless cleanup button so anyone can remove the stale block and roll the chain back without punishing the producer or proving fraud. However, Ethereum announces that routine cleanup using the exact same "fraud confirmed" alarm bell used for a proven attack, and without naming which payment channel was affected.

As a result, every channel node sharing that rollup mistakes a routine timeout for an attack against itself. Co-signer nodes immediately stop approving transfers, deposits, and withdrawals for every channel on the rollup until operators manually reset them, and user delegate nodes panic into exit mode and attempt to freeze their channels on Ethereum for at least 24 hours. A dishonest block producer can repeat this every 12 hours while getting their entire security deposit refunded, or any passerby cleaning up a legitimately delayed block can trigger the same rollup-wide shutdown by accident.

# Eligibility

Both `contracts/src/IntmaxRollup.sol` and the off-chain node services under `node/` are in scope of the competition. This defect causes a Medium-severity, repeatable denial of service and temporary freeze (>= 24 hours per triggered channel close) affecting every channel configured on a shared rollup, without requiring any privileged operator key or cryptographic break. It is distinct from known cascade-slashing timeout issues (the contract already forfeits nothing on timeout removal), and it directly contradicts both `doc/design_spec.md` (N15, separating proven fraud from proof-free timeout removal) and `node/DESIGN.md` (section 3.8 requiring channel-scoped defensive mode, and section 4.8 defining `EQUIVOCATION` strictly as unambiguous channel-member misbehavior).

# Vulnerability

`IntmaxRollup.fraudProof` (`contracts/src/IntmaxRollup.sol:1675-1706`) handles two semantically distinct outcomes through one function and unconditionally emits the same event for both:

- **Proven fraud** (`confirmed == true`): `_verifyFraud` (`contracts/src/IntmaxRollup.sol:2120-2177`) returns `true` only when the pinned verifier reports the proof-dependent `MLE_INVALID` (`0`) verdict (`contracts/src/IntmaxRollup.sol:679, 2176`). `_truncateSubmissions` (`contracts/src/IntmaxRollup.sol:2217-2252`) forfeits the offender's bond (`baseStake` plus one `postStake` per removed submission of the offender), crediting 90% (`FRAUD_REWARD_PERCENT = 90`, `contracts/src/IntmaxRollup.sol:673, 2246`) to the reporter and 10% to `fraudTreasury`, plus any `postStake` forfeited from other producers' truncated submissions (`othersForfeited`) routed 100% to `fraudTreasury` (`contracts/src/IntmaxRollup.sol:2247`).
- **Proof-free timeout removal** (`confirmed == false`): once `block.number > uint256(sub.submittedAtBlock) + FINALIZE_DEADLINE_BLOCKS` (`FINALIZE_DEADLINE_BLOCKS = 5 * 60 * 12 = 3600`, `contracts/src/IntmaxRollup.sol:705, 1696`), calling `fraudProof` with empty `proofBytes` skips `_verifyFraud` (`contracts/src/IntmaxRollup.sol:1698-1700`), decrements `bond.posted` and rolls back the truncated batches, returns early in `_truncateSubmissions` before any forfeiture or reward (`contracts/src/IntmaxRollup.sol:2242`), and still emits `FraudConfirmed(submissionId, msg.sender)` (`contracts/src/IntmaxRollup.sol:1704`).

The event declaration (`contracts/src/IntmaxRollup.sol:252`) contains neither a fraud/timeout discriminator nor an affected channel list:

```solidity
event FraudConfirmed(uint256 indexed id, address indexed prover);
```

Both outcomes emit identical topics `[keccak256("FraudConfirmed(uint256,address)"), id, msg.sender]` and empty log data; `prover` is merely `msg.sender` (the permissionless caller on the timeout branch, not a fraud prover).

The production off-chain node services consume this event verbatim and amplify it into a rollup-wide stall and forced close:

1. **Unscoped broadcast**: `node/common/chain-watcher.js:27` registers `event FraudConfirmed(uint256 indexed id, address indexed prover)`. In `routeEventChannelIds` (`node/common/chain-watcher.js:182-213`), rollup events are scoped only by `args.channelId`, `args.manager` (for `PartialWithdrawalAuthorized` and `SettlementManagerRegistered`), or `args.recipient` (for `Deposited`). Because `FraudConfirmed` carries none of those, it falls through to line 212 (`return [...new Set(candidates.map(c => c.id))]`), broadcasting the event to every channel configured on that rollup. Both `node/cosigner/index.js:62-67, 336-346` and `node/delegate/index.js:390-397, 458-462` dispatch the event to every targeted runtime.
2. **Co-signer pause**: `node/cosigner/classify.js:61` maps `FraudConfirmed` to `BRANCHES.ATTACK_SUSPECTED`. `node/cosigner/loop.js:121-123` invokes `enterDefensiveMode` (`node/cosigner/branches/abnormal.js:23-33`), which persists `mode = 'defensive'` and signals `SIGNALS.ATTACK`. While defensive, `node/cosigner/classify.js:107` rejects all co-signing requests with `INVALID_REQUEST` (only read-only `SNAPSHOT_POLL` at line 96 and post-finalization `PEER_CLOSE_CLAIM` at lines 99-103 remain allowed). Only `SIGNALS.ALL_CLEAR` (`node/cosigner/state-machine.js:24, 59`) exits defensive mode, and it has no production HTTP endpoint or CLI command in `node/cosigner/` (it is referenced only in `node/test/state-machine.test.js:22, 27`).
3. **Delegate sticky exit and L1 freeze**: `node/delegate/classify.js:47` maps `FraudConfirmed` to `BRANCHES.EQUIVOCATION`. `node/delegate/loop.js:103` calls `enterExitMode` (`node/delegate/branches/exit.js:800-815`), which persists sticky `mode = 'exiting'` (refusing outbound intents at `node/delegate/classify.js:72-76`) and invokes `attemptCloseRequest` (`node/delegate/branches/exit.js:1795-1965`). When `participantCloser` and `participantCloseProof` are configured (and readiness checks pass), the delegate calls `participantCloser.requestClose` (`node/delegate/branches/exit.js:1963`), which populates `requestCloseAsParticipant` (`node/delegate/participant-close.js:411`) and freezes its channel on L1 for at least `CHALLENGE_PERIOD_SECS = 86_400` s on non-devnet chains (`contracts/src/ChannelSettlementManager.sol:197, 581, 831, 882, 1032`). Without a closer or proof, it raises `UNILATERAL_CLOSE_UNAVAILABLE` (`node/delegate/branches/exit.js:1809-1821`) and stays stuck in exit mode. Exit mode remains sticky until every positive finalized token balance is paid on L1 (`node/DESIGN.md:504-505`).

Even for a proven fraud, `FraudConfirmed` is a rollup-level validity-proof event about a block producer's submission, not channel-member head equivocation as defined in `node/DESIGN.md:492-497`. It also prevents enforcing `node/DESIGN.md:351-352`, which states that defensive mode should freeze only the affected channel. On-chain, `doc/design_spec.md` N15 (`lines 64-66`) separates proven fraud from proof-free timeout removal, yet the event stream conflates both.

# Exploit

This vulnerability triggers whenever one or more co-signer or delegate nodes monitor a shared `IntmaxRollup` using the shipped `node/` watcher and classifiers and any unfinalized submission above `latestFinalizedBlockNumber` exceeds `FINALIZE_DEADLINE_BLOCKS` (3,600 Ethereum blocks, roughly 12 hours).

Two paths reach the same rollup-wide cascade:

1. **Malicious allow-listed block producer (repeatable griefing at gas cost)**:
   - Call `postBlockAndSubmit` or `postBlockAndSubmitGuarded` (both route through `_postBlockAndSubmit`, `contracts/src/IntmaxRollup.sol:1017, 1036, 1096-1113`) with a batch of unsigned sub-blocks (`keyIds` all zero, so `_hasSigner` is false and the `recordPost` freeze check at `contracts/src/IntmaxRollup.sol:1182` is bypassed) and unattested or malformed compact proof bytes, posting the required bond (`baseStake + postStake`, `0.101 ETH` in the PoC setup).
   - During the 3,600-block window, `_verifyFraud` (`contracts/src/IntmaxRollup.sol:2120-2177`) cannot convict the submission: unattested bytes fail `isProofDataAttested` and return `false` (`contracts/src/IntmaxRollup.sol:2120-2122`), and malformed compact bytes return `MLE_UNEVALUABLE` and revert `MleProofUnevaluable()` (`contracts/src/IntmaxRollup.sol:2175`).
   - After block `sub.submittedAtBlock + 3600`, the producer (or any third party) calls `fraudProof(submissionId, bytes32(0), emptyPis, "")`. `timedOut` is `true` and `proofBytes.length == 0`, so `_verifyFraud` is skipped, `_truncateSubmissions(..., false)` rolls back the target and all later submissions without forfeiting anything, and `FraudConfirmed(submissionId, msg.sender)` is emitted.
   - Every co-signer on the rollup receives `FraudConfirmed` for every configured channel, enters defensive mode, and refuses all co-signing until an operator manually clears persisted state. Every delegate enters sticky exit mode, refuses outbound intents, and initiates `requestCloseAsParticipant` when configured.
   - Because `bond.posted` was decremented and `bond.balance` is untouched, the producer recovers 100% of its bond via `withdrawBond` (`contracts/src/IntmaxRollup.sol:1762-1771`). Only gas is spent, and the attack can be repeated roughly every 12 hours until `blockProducerAdmin` revokes the producer via `setBlockProducer`.
2. **Permissionless natural timeout (no attacker required)**:
   - When any submission goes unfinalized past `FINALIZE_DEADLINE_BLOCKS` (for example due to a prover outage, DA delay, or an unevaluable proof), any unauthenticated L1 caller invoking `fraudProof(submissionId, stateRoot, validityPIs, "")` removes the stale submission and triggers the exact same rollup-wide defensive-mode and exit/close cascade.

Preconditions: no cryptographic break or privileged operator key is needed. The finalized-height guard (`SubmissionBeforeFinalizedBlock` / `SubmissionAlreadyFinalized`) still holds, so only submissions strictly above `latestFinalizedBlockNumber` can be removed, and rollbacks stop at `latestFinalizedBlockNumber`.

# Reproduction

The reproduction pairs a Foundry test attacking the unmodified `IntmaxRollup` and `CloseFundingMaterializer` contracts with a Node.js script executing the unmodified `node/` routing and classifier modules.

1. Generate the real EIP-4844 KZG sidecars (`examples/fraudconfirmed-timeout-conflated-forces-channel-freeze/main.rs`) and run the zero-mock Solidity PoC (`contracts/test/fraudconfirmed-timeout-conflated-forces-channel-freeze.t.sol`, symlinked at `examples/fraudconfirmed-timeout-conflated-forces-channel-freeze/fraudconfirmed-timeout-conflated-forces-channel-freeze.t.sol`):

   ```bash
   cargo run --release --example fraudconfirmed-timeout-conflated-forces-channel-freeze
   cd contracts
   forge test --match-path test/fraudconfirmed-timeout-conflated-forces-channel-freeze.t.sol -vv
   ```

   All 4 tests pass (`Suite result: ok. 4 passed; 0 failed; 0 skipped`) against unmodified `IntmaxRollup`, `CloseFundingMaterializer`, `ChannelSettlementManager`, `PinnedMleVerifierV2`, and `BlobKZGVerifierExt`:
   - `test_timeoutDeadlineRollbackJournalAndFraudConfirmedEvent`: verifies the submission survives at `+3600`, is truncated with later submissions at `+3601` via empty-proof `fraudProof`, restores `CloseFundingMaterializer.lastPostedBlock` (`7 -> 1`, `9 -> 0`), pays/forfeits `0`, and still emits `FraudConfirmed(1, reporter)` with 3 topics and empty `data`.
   - `test_provenFraudAndTimeoutEmitIndistinguishableEventShape`: verifies that proven fraud (attested malformed compact proof convicted by real `PinnedMleVerifierV2.fraudVerdictCompact`, forfeiting 90/10) and proof-free timeout removal (forfeiting `0`) emit identical `topic0`, `topic1`, `topic2`, and empty `data`.
   - `test_unsignedBatchTimesOutForfeitsNothingAndProducerRecoversFullBond`: posts an unsigned batch (`keyIds = [0]`) with unattested proof bytes (`0xdeadbeef`), verifies `fraudProof` returns `false` before the deadline, removes it at `+3601` with empty `proofBytes` emitting `FraudConfirmed`, and withdraws 100% of the `0.101 ETH` bond via `withdrawBond`.
   - `test_finalizedGuardBlocksAtOrBelowFinalized`: finalizes the real 3-block validity MLE lifecycle (`F = 3`), verifies empty-proof timeout removal reverts on finalized/prior submissions (`SubmissionBeforeFinalizedBlock`, `SubmissionAlreadyFinalized`), and verifies that removing a later submission stops at `latestFinalizedBlockNumber`.

2. Run the Node.js PoC (`examples/fraudconfirmed-timeout-conflated-forces-channel-freeze/main.js`) from the repository root:

   ```bash
   node examples/fraudconfirmed-timeout-conflated-forces-channel-freeze/main.js
   ```

   The script loads the unmodified `node/common/chain-watcher.js`, `node/cosigner/classify.js`, and `node/delegate/classify.js` modules with the exact `FraudConfirmed(uint256 indexed id, address indexed prover)` shape and outputs:
   - `FraudConfirmed routed channelIds = [1,2,3]` (all configured channels on the rollup, excluding unrelated rollup channel `9`), contrasted with `BlockPosted(channelId=2) routed channelIds = [2]`;
   - `cosigner classify(normal) = ATTACK_SUSPECTED` (and `defensive` = `ATTACK_SUSPECTED`);
   - `delegate classify(SYNCED) = EQUIVOCATION` (and `EXITING` = `EQUIVOCATION`);
   - `PoC OK: one timeout event reaches every cosigner/delegate channel on the rollup`.

# Fix

1. **Emit distinct, channel-scoped L1 events.** In `IntmaxRollup.fraudProof` (`contracts/src/IntmaxRollup.sol:1703-1704`), emit `FraudConfirmed(submissionId, msg.sender, affectedChannels)` only when `confirmed == true`, and emit a separate `TimeoutRemoved(submissionId, msg.sender, affectedChannels)` on the proof-free timeout branch (or include an explicit `bool provenFraud` discriminator). Derive `affectedChannels` from the signed sub-blocks truncated by `_rollbackBatch` (or record them per submission during `_postBlock`).
2. **Avoid broadcasting unscoped rollup events to all channels.** Update `routeEventChannelIds` (`node/common/chain-watcher.js:182-213`) to route fraud and timeout events only to affected channels carried in the event (or resolved from `BlockPosted` logs for the truncated submissions) instead of falling through to every channel configured on the rollup.
3. **Separate timeout and fraud handling in the node classifiers.** Handle `TimeoutRemoved` as an informational rollback/reconciliation event in both `node/cosigner/classify.js` and `node/delegate/classify.js` rather than `ATTACK_SUSPECTED` or `EQUIVOCATION`. Do not map rollup-level validity-proof fraud to delegate `EQUIVOCATION`; reserve delegate exit mode for channel-member equivocation or withholding per `node/DESIGN.md:492-497`.
4. **Provide an operator recovery path for defensive mode.** Add an authenticated operator command or endpoint in `node/cosigner/` to issue `SIGNALS.ALL_CLEAR` instead of requiring operators to stop the daemon and manually edit persisted state on disk.
