# Severity

Medium

# Kind of Vulnerability

Liveness

# User story

When a block posted to Ethereum goes unfinalized for about 12 hours, the protocol provides a harmless cleanup button so anyone can remove the stale block and roll the chain back without punishing the producer or proving fraud. However, Ethereum announces that routine cleanup using the exact same "fraud confirmed" alarm bell used for a proven attack, and without naming which payment channel was affected.

As a result, every channel node sharing that rollup mistakes a routine timeout for an attack against itself. Co-signer nodes immediately stop approving transfers, deposits, and withdrawals for every channel on the rollup until operators manually reset them, and user delegate nodes panic into exit mode and attempt to freeze their channels on Ethereum for at least 24 hours. A dishonest block producer can repeat this every 12 hours while getting their entire security deposit refunded, or any passerby cleaning up a legitimately delayed block can trigger the same rollup-wide shutdown by accident.

# Eligibility

Both `contracts/src/IntmaxRollup.sol` and the off-chain node services under `node/` are in scope of the competition. This defect causes a Medium-severity, repeatable denial of service and temporary freeze (>= 24 hours per triggered channel close) affecting every channel configured on a shared rollup, without requiring any privileged operator key or cryptographic break. It is distinct from known cascade-slashing timeout issues (the contract already forfeits nothing on timeout removal), and it directly contradicts both `doc/design_spec.md` (N15, separating proven fraud from proof-free timeout removal) and `node/DESIGN.md` (section 3.8 requiring channel-scoped defensive mode, and section 4.8 defining `EQUIVOCATION` strictly as unambiguous channel-member misbehavior).

# What

`IntmaxRollup.fraudProof` (`contracts/src/IntmaxRollup.sol:1675-1706`) handles two semantically distinct outcomes through one function and unconditionally emits the same event for both:

- **Proven fraud** (`confirmed == true`): the pinned verifier returns the proof-dependent `INVALID` verdict and `_truncateSubmissions` (`contracts/src/IntmaxRollup.sol:2217-2252`) forfeits the offender's bond (90% to the reporter, 10% to `fraudTreasury`).
- **Proof-free timeout removal** (`confirmed == false`): once `block.number > uint256(sub.submittedAtBlock) + FINALIZE_DEADLINE_BLOCKS` (`FINALIZE_DEADLINE_BLOCKS = 3600`, `contracts/src/IntmaxRollup.sol:705, 1696`), calling `fraudProof` with empty `proofBytes` skips `_verifyFraud` (`contracts/src/IntmaxRollup.sol:1698-1700`), returns early in `_truncateSubmissions` before any forfeiture or reward (`contracts/src/IntmaxRollup.sol:2242`), and still emits `FraudConfirmed(submissionId, msg.sender)` (`contracts/src/IntmaxRollup.sol:1704`).

The event declaration (`contracts/src/IntmaxRollup.sol:252`) contains neither a fraud/timeout discriminator nor an affected channel list:

```solidity
event FraudConfirmed(uint256 indexed id, address indexed prover);
```

Both outcomes emit identical topics `[keccak256("FraudConfirmed(uint256,address)"), id, msg.sender]` and empty log data; `prover` is merely `msg.sender` (the permissionless timeout caller on the timeout branch).

The production off-chain node services consume this event verbatim and amplify it into a rollup-wide stall and forced close:

1. **Unscoped broadcast**: `node/common/chain-watcher.js:27` registers `event FraudConfirmed(uint256 indexed id, address indexed prover)`. In `routeEventChannelIds` (`node/common/chain-watcher.js:182-213`), rollup events are scoped only by `args.channelId`, `args.manager`, or `args.recipient`. Because `FraudConfirmed` carries none of those, it falls through to line 212 (`return [...new Set(candidates.map(c => c.id))]`), broadcasting the event to every channel configured on that rollup. Both `node/cosigner/index.js:62-67, 336-346` and `node/delegate/index.js:390-397, 458-462` dispatch the event to every targeted runtime.
2. **Co-signer pause**: `node/cosigner/classify.js:61` maps `FraudConfirmed` to `BRANCHES.ATTACK_SUSPECTED`. `node/cosigner/loop.js:121-123` invokes `enterDefensiveMode` (`node/cosigner/branches/abnormal.js:23-33`), which persists `mode = 'defensive'` and signals `SIGNALS.ATTACK`. While defensive, `node/cosigner/classify.js:107` rejects all co-signing requests (`INVALID_REQUEST`). Only `SIGNALS.ALL_CLEAR` (`node/cosigner/state-machine.js:24, 59`) exits defensive mode, and it has no production HTTP endpoint or CLI command in `node/cosigner/` (it is referenced only in `node/test/state-machine.test.js:22, 27`).
3. **Delegate sticky exit and L1 freeze**: `node/delegate/classify.js:47` maps `FraudConfirmed` to `BRANCHES.EQUIVOCATION`. `node/delegate/loop.js:103` calls `enterExitMode` (`node/delegate/branches/exit.js:800-815`), which persists sticky `mode = 'exiting'` (refusing outbound intents at `node/delegate/classify.js:72-76`) and invokes `attemptCloseRequest` (`node/delegate/branches/exit.js:1795-1930+`). When `participantCloser` and `participantCloseProof` are configured, the delegate submits `requestCloseAsParticipant` on L1, freezing its channel for at least the challenge period (>= 86,400 s). Exit mode remains sticky until every positive finalized token balance is paid on L1 (`node/DESIGN.md:504-505`).

In addition, even for a proven fraud, `FraudConfirmed` is a rollup-level validity-proof event about a block producer's submission, not channel-member head equivocation as defined in `node/DESIGN.md:492-497`. And `node/DESIGN.md:351-352` states that defensive mode should freeze only the affected channel, which the emitted event cannot identify.

The Solidity PoC (`contracts/test/fraudconfirmed-timeout-conflated-forces-channel-freeze.t.sol`, symlinked into this directory) attacks the unmodified `IntmaxRollup` and `CloseFundingMaterializer` with programmatic fixtures, demonstrating: the `+3600` vs `+3601` timeout boundary and journal rollback emitting `FraudConfirmed(1, reporter)` with zero forfeiture; byte-identical event layouts between proven fraud and timeout removal; full bond recovery via `withdrawBond` after an unsigned sub-block batch with unattested proof bytes times out; and preservation of the finalized-height guard. The Node.js PoC (`examples/fraudconfirmed-timeout-conflated-forces-channel-freeze/main.js`) loads the unmodified `node/common/chain-watcher.js`, `node/cosigner/classify.js`, and `node/delegate/classify.js` modules and confirms that a single `FraudConfirmed` event fans out to `[1, 2, 3]` (excluding unrelated rollup channel `9`) and classifies as `ATTACK_SUSPECTED` (co-signer) and `EQUIVOCATION` (delegate).

# When

This vulnerability holds whenever:

- One or more co-signer or delegate nodes run against a shared `IntmaxRollup` deployment using the shipped `node/` watcher and classifiers.
- Any unfinalized submission above `latestFinalizedBlockNumber` exceeds `FINALIZE_DEADLINE_BLOCKS` (3,600 Ethereum blocks, roughly 12 hours), either naturally (e.g., an unevaluable proof or delayed finalization) or because an allow-listed block producer posts an unsigned batch (`keyIds` all zero, bypassing the `recordPost` freeze check at `contracts/src/IntmaxRollup.sol:1182`) with unattested or malformed proof bytes that cannot be convicted via `_verifyFraud` (`contracts/src/IntmaxRollup.sol:2120-2177`) during the 3,600-block window.
- Any caller invokes `fraudProof(submissionId, stateRoot, validityPIs, "")` after block `submittedAtBlock + 3600`.

# Who

- **Malicious allow-listed block producer (repeatable griefing)**: Within the threat model, an allow-listed producer can post an unsigned sub-block batch with unattested proof bytes, wait 3,600 blocks, call empty-proof `fraudProof`, trigger a rollup-wide co-signer pause and delegate exit/close cascade, and recover 100% of its bond via `withdrawBond` (`contracts/src/IntmaxRollup.sol:1762-1771`). Only gas is spent; steps can repeat roughly every 12 hours until `blockProducerAdmin` revokes the producer via `setBlockProducer`.
- **Any unauthenticated L1 caller (natural timeout)**: Once any submission is older than 3,600 blocks (for instance due to prover outage, DA delay, or an unevaluable proof), anyone calling the permissionless timeout removal path triggers the same global shutdown across all channels on that rollup.

# Recommendation

1. **Emit distinct, channel-scoped L1 events.** In `IntmaxRollup.fraudProof` (`contracts/src/IntmaxRollup.sol:1703-1704`), emit `FraudConfirmed(submissionId, msg.sender, affectedChannels)` only when `confirmed == true`, and emit a separate `TimeoutRemoved(submissionId, msg.sender, affectedChannels)` on the proof-free timeout branch (or include an explicit `bool provenFraud` flag). Derive `affectedChannels` from the signed sub-blocks truncated by `_rollbackBatch`.
2. **Avoid broadcasting unscoped rollup events to all channels.** Update `routeEventChannelIds` (`node/common/chain-watcher.js:182-213`) to route fraud/timeout events only to affected channels (or resolve them from `BlockPosted` logs for the truncated submissions) instead of falling through to every channel on the rollup.
3. **Separate timeout and fraud handling in the node classifiers.** Handle `TimeoutRemoved` as an informational rollback/reconciliation event in both `node/cosigner/classify.js` and `node/delegate/classify.js` rather than `ATTACK_SUSPECTED` or `EQUIVOCATION`. Do not map rollup-level validity-proof fraud to delegate `EQUIVOCATION`; reserve delegate exit mode for channel-member equivocation or withholding per `node/DESIGN.md:492-497`.
4. **Provide an operator recovery path for defensive mode.** Add an authenticated operator command/endpoint in `node/cosigner/` to issue `SIGNALS.ALL_CLEAR` instead of requiring manual edits to persisted state on disk.
