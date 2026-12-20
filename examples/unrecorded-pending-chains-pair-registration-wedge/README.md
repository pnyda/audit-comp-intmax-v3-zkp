# Severity

High

# Kind of Vulnerability

Liveness

# User story

Imagine a new payment network built on Ethereum that collects users' incoming deposits and creates shared payment channels in order, bundling updates into periodic batches that must be checked and approved on Ethereum before funds can move or be withdrawn. Whenever someone sends a deposit from Ethereum, or whenever the operator registers a new channel, Ethereum stamps that event onto its official checklist so later batch proofs can prove they include an exact moment in Ethereum's history.

Because registering a new channel on a public blockchain involves slow setup steps and waiting periods, the network's background deposit listener is intentionally turned off while the operator runs setup. If anyone—either an attacker sending a free zero-value deposit, or an ordinary user depositing early—sends a deposit during that window before the channel is registered on Ethereum, Ethereum records the deposit first and the channel registration second.

When the operator then tells the network's block producer about the newly registered channel, the producer only checks that the channel registration matches Ethereum; it forgets to check whether any new deposit arrived first. So it creates a permanent journal entry combining the old deposit count with the new channel registration—a combination that never existed on Ethereum. Ethereum rejects that batch every time it is submitted, and because every later update builds on top of that broken entry and there is no built-in undo button, the entire network stalls. No new deposits can be credited, no later withdrawals can be finalized, and even emergency late-deposit refunds cannot unlock the funds because they require the network to keep finalizing blocks.

# Eligibility

This vulnerability violates the protocol's liveness and availability guarantees across the shared rollup. It affects unmodified production smart contracts, producer/prover services, registration verification logic, and documented public-chain bootstrap scripts (`contracts/src/IntmaxRollup.sol`, `src/circuits/witness/block_witness_generator.rs`, `src/block_producer.rs`, `src/block_producer_service.rs`, `src/validity_prover_service.rs`, `node/common/l1-registration.js`, `api/lib/live-registration.js`, `hosting/wallet/bootstrap-real-chain.js`, and `hosting/wallet/wallet-relay.js`).

Triggering the wedge requires no privileged role, no cryptographic break, and no capital: any unprivileged Ethereum account can submit a zero-value `IntmaxRollup.deposit` call with a non-zero recipient (paying only gas), and any honest user deposit in the same window has the exact same effect. On a documented public-chain bootstrap (`doc/docs/deploy-runbook.md:283-308`), the relay and its deposit sequencer are stopped throughout the multi-hour gap between rollup deployment and `registerChannel`, so no mempool front-running is required. On a live shared rollup adding another channel, the window opens whenever the relay stops (or up to the 3- or 12-block confirmation lag in `api/lib/deposit-sequencer.js:32`).

The finding is distinct from zero-amount deposit hygiene notes (any positive deposit triggers the same wedge), from the unrelated zero-recipient deposit rejection (this PoC uses a non-zero recipient), and from checkpoint-race handling for deposits arriving *after* a proof is generated.

Note on severity: because recovery requires unsupported manual journal reconstruction and re-signing of off-chain state (the immutable verifier has no refund path, `doc/docs/deploy-runbook.md:270-273`), a judge who treats manual reconstruction as infeasible could reasonably rate the resulting deposit lock Critical. It is rated High here because an operator holding all co-signer keys could in principle rebuild the producer journal from height `h - 1` with the deposit inserted before the registration block, since nothing from height `h` onward is finalized on L1.

# Vulnerability

`IntmaxRollup._postBlockAndSubmitPinned` (`contracts/src/IntmaxRollup.sol:1051-1094`) requires `expectedPendingChains`—the `keccak256` hash of `(depositHashChain, channelRegHashChain)`—to match a checkpoint previously recorded by `_recordPendingChainsCheckpoint` (`contracts/src/IntmaxRollup.sol:993-1008`):

```solidity
if (
    checkpointCounts == 0 || uint64(checkpointCounts >> 1) < uint64(processedCounts >> 1)
        || uint64(checkpointCounts >> 65) < uint64(processedCounts >> 65)
) {
    revert PendingChainsMoved();
}
```

Checkpoints are written only from the live accumulators in transaction order after each L1 write:

1. `IntmaxRollup.deposit` (`contracts/src/IntmaxRollup.sol:1266-1320`) accepts `amount == 0` with `msg.value == 0` from any caller (`releaseRuntime` checks only `block.chainid == deploymentChainId`, `contracts/src/IntmaxRollup.sol:179-186`; ETH checks only `msg.value != amount` at line `1279`), folds `_pendingDepositHashChain` to `D_att`, and records checkpoint `(D_att, R_old)` at line `1317`.
2. `IntmaxRollup.registerChannel` (`contracts/src/IntmaxRollup.sol:1350-1430`) folds `_pendingChannelRegHashChain` to `R_new` and records checkpoint `(D_att, R_new)` at line `1429`.

L1 never records `(D_local, R_new)` for any earlier deposit-chain prefix `D_local != D_att`, and `R_new` is unique to this registration.

On the off-chain side, nothing reconciles the producer's deposit accumulator with L1's before journaling the registration block:

- `BlockWitnessGenerator::add_registration_block` (`src/circuits/witness/block_witness_generator.rs:949-962`) constructs the registration block from the producer's local `self.deposit_hash_chain` (`D_local`) and `new_channel_reg_hash_chain` (`R_new`), and refuses deposits queued for the same block number (`src/circuits/witness/block_witness_generator.rs:935-940`). `add_deposit` (`src/circuits/witness/block_witness_generator.rs:1170-1200`) can only queue deposits for `self.block_number + 1`.
- `ensureLiveRegistration` (`api/lib/live-registration.js:66-77`) calls `verifyRegistration` (`node/common/l1-registration.js:16-25`) before `producer.register(snapshot)`. `verifyRegistration` checks only `registrationHash(snapshot, status.channelRegHashChain)` and `regIndex` against the `ChannelRegistered` log. It cannot even inspect the producer's deposit chain, because `BlockProducerServiceStatus` (`src/block_producer_service.rs:297-318`) exposes `channel_reg_hash_chain` and `next_deposit_index` but not `deposit_hash_chain`.
- `BlockProducerService::register` (`src/block_producer_service.rs:612-633`) appends `ProductionJournalAction::Register`, which `apply_action` (`src/block_producer_service.rs:1793-1806`) dispatches to `register_snapshot` → `register_channel` → `add_registration_block` (`src/block_producer.rs:308-361`). The journal enum (`ProductionJournalAction`, `src/block_producer_service.rs:92-141`) has no rewind or truncate action, and `register_channel` refuses duplicate registration of the same channel (`src/block_producer.rs:337-342`).
- Later, `posting_artifact` (`src/validity_prover_service.rs:973-990`) derives `expected_pending_chains` directly from `final_block.deposit_hash_chain` and `final_block.channel_reg_hash_chain`. Posting that block via `postBlockAndSubmitGuarded` (`contracts/src/IntmaxRollup.sol:1036-1049`) reverts `PendingChainsMoved` because `checkpointCounts == 0` for `keccak256(D_local || R_new)`.

In the documented public-chain bootstrap (`hosting/wallet/bootstrap-real-chain.js:1-25,184-202`), the script runs with the relay stopped, invokes `deploy-settlement` (which executes `registerChannel` and waits for L1 finality), and immediately calls `ensureLiveRegistration` at line `198`. The relay's deposit sequencer does not start until relay startup (`hosting/wallet/wallet-relay.js:2150-2151`).

Once the unrecorded pair is journaled, no on-chain workaround exists:

- **Live-pin substitution fails:** `_postBlock` assigns `batchDepositHashChain` (`D_att`) to the final sub-block (`contracts/src/IntmaxRollup.sol:1201-1243`), so the on-chain block hash diverges from the validity proof computed over `D_local` and `fullVerify` (`contracts/src/IntmaxRollup.sol:2054-2077`) rejects with `FinalBlockChainMismatch` at lines `2074-2076`.
- **Subsequent deposits do not repair it:** later checkpoints advance `D` further and never pair `D_local` with `R_new`.
- **Multi-sub-block batching fails:** `_postBlock` forces intermediate sub-blocks to carry `previousChannelRegHashChain` (`contracts/src/IntmaxRollup.sol:1210-1213`). Batching `[registration, deposit]` under the live pin therefore stores the old registration chain on sub-block 1, diverging from the Rust registration block that commits `R_new`.
- **Late-deposit refunds are blocked:** `CloseFundingMaterializer.claimLateDeposit` requires `pi[25] <= rollup.latestFinalizedBlockNumber()` (`contracts/src/CloseFundingMaterializer.sol:552`). Because posting and finalization halt for the entire shared rollup (one blob post per producer block, `doc/docs/deploy-runbook.md:390-392`), unfinalized and future deposits remain stranded in escrow.

A mirror variant shares the same root cause: `produce_deposit_block` (`src/block_producer.rs:366-436`) validates `request.recipient != Bytes32::default()` (`371-375`), `request.deposit_index == self.witness.deposit_counts` (`376-381`), timestamp monotonicity (`382-387`), sealed deposit field equality (`411-422`), `candidate.witness.deposit_hash_chain == request.expected_deposit_hash_chain` (`423-428`), and absence of local signing keys (`429-433`), but never checks the L1 registration chain. If `registerChannel` lands on L1 before deposit `k`, the producer can journal deposit `k` first with `(D_k, R_old)`, which L1 likewise never recorded.

# Exploit

This vulnerability can be triggered by either:

- **An unprivileged attacker:** Any Ethereum account with gas for a single zero-value `IntmaxRollup.deposit` call (no membership, co-signer key, deployer authority, or API access required).
- **An honest user:** Any ordinary depositor whose deposit lands in the same window triggers the exact same wedge unintentionally.

Exploitation succeeds whenever the L1 interleaving of `deposit` and `registerChannel` differs from the producer journal's interleaving of `PostDeposit` and `Register`:

1. **Primary path (deposit before `registerChannel`):**
   - **Precondition:** A channel registration is pending and the deposit has not yet been journaled by the producer. On a fresh public-chain bootstrap (`doc/docs/deploy-runbook.md:283-308`), the relay and its deposit sequencer are stopped throughout the multi-hour gap between rollup deployment and `registerChannel`, so no mempool front-running is required. On a live shared rollup adding another channel, the window opens whenever the relay stops or within the 3-block (Sepolia) / 12-block (other public chains) confirmation lag in `api/lib/deposit-sequencer.js:32` plus polling interval.
   - **Trigger transaction:** Before `registerChannel` is mined, submit a zero-value deposit to any non-zero recipient:
     ```solidity
     rollup.deposit(bytes32(uint256(0xAA)), 0, 0, bytes32(0));
     ```
     with `msg.value == 0`. L1 accepts it, folds `_pendingDepositHashChain` to `D_att`, and records checkpoint `(D_att, R_old)`.
   - **Channel registration:** The deployer calls `registerChannel`, which folds `_pendingChannelRegHashChain` to `R_new` and records `(D_att, R_new)` as the only checkpoint containing `R_new`.
   - **Journal poisoning:** `ensureLiveRegistration` passes `verifyRegistration` (which checks only the registration chain hash and `regIndex`) and invokes `producer.register(snapshot)`. The producer appends `ProductionJournalAction::Register`, committing a registration block built with its stale local deposit chain `D_local` and `R_new`.
   - **Wedge:** When `posting_artifact` builds the post payload, `expectedPendingChains = keccak256(D_local || R_new)` reverts `PendingChainsMoved` on L1. Because the journal is append-only with no rewind/truncate action, `register_channel` forbids re-registering the same channel, and every subsequent block chains onto the poisoned registration block's hash, posting and finalization halt protocol-wide.
2. **Mirror path (`registerChannel` before deposit `k`):** If `registerChannel` lands on L1 before deposit `k`, but the relay/sequencer runs before `ensureLiveRegistration` (for example after a bootstrap interrupted between `deploy-settlement` and `ensureLiveRegistration` followed by a relay start), `produce_deposit_block` journals deposit `k` with `(D_k, R_old)`, which L1 never recorded, causing the same `PendingChainsMoved` wedge.

# Reproduction

The Foundry PoC is located at `contracts/test/unrecorded-pending-chains-pair-registration-wedge.t.sol` (symlinked at `examples/unrecorded-pending-chains-pair-registration-wedge/unrecorded-pending-chains-pair-registration-wedge.t.sol`). It generates all fixtures programmatically and attacks the unmodified `IntmaxRollup` contract (using only the repository's existing test doubles `MockPinnedMleVerifierV2` and `TestProofDaVerifier` for the external proof verifiers). The Rust producer's stale-chain ordering and lack of deposit reconciliation are established statically in the source locations cited in `# Vulnerability`.

The PoC verifies:

- `test_unrecordedRegistrationPairRevertsPendingChainsMoved`: a zero-value permissionless `deposit` from `ATTACKER` (`address(0xBEEF)`) to a non-zero recipient (`bytes32(uint256(0xAA))`) before `registerChannel` produces live pin `keccak256(D_att || R1)`; posting with the producer's stale pin `keccak256(0 || R1)` reverts `PendingChainsMoved`; posting with `livePin` stores `blockDepositHash(1) == D_att != 0` (incompatible with the proof built over `0`).
- `test_noRepairPath`: a later honest deposit (`address(0xCAFE)`) still leaves `keccak256(0 || R1)` unrecorded and reverting `PendingChainsMoved`, and batching `[registration, deposit]` under `livePin` commits `blockChannelRegHash(1) == 0 != R1` on sub-block 1 (and `blockChannelRegHash(2) == R1` on sub-block 2).

Run from `contracts/`:

```bash
forge test --match-path test/unrecorded-pending-chains-pair-registration-wedge.t.sol -vv
```

Verified output:

```text
Ran 2 tests for test/unrecorded-pending-chains-pair-registration-wedge.t.sol:UnrecordedPendingChainsPairRegistrationWedgeTest
[PASS] test_noRepairPath() (gas: 875099)
[PASS] test_unrecordedRegistrationPairRevertsPendingChainsMoved() (gas: 742166)
Suite result: ok. 2 passed; 0 failed; 0 skipped; finished in 1.56ms (754.42µs CPU time)

Ran 1 test suite in 4.15ms (1.56ms CPU time): 2 tests passed, 0 failed, 0 skipped (2 total tests)
```

# Fix

1. **Reconcile L1 event order before journaling `Register` or `PostDeposit`:** Expose `deposit_hash_chain` in `BlockProducerServiceStatus` (`src/block_producer_service.rs:297-318`) and compare the producer's `(deposit_hash_chain, channel_reg_hash_chain)` against the exact L1 checkpoint emitted by the target `ChannelRegistered` or `Deposited` event. Before `producer.register` runs in `ensureLiveRegistration` (`api/lib/live-registration.js:66-77`), journal every prior L1 deposit in `depositIndex` order so the producer's deposit chain matches the registration event's L1 state, and fail closed inside `Register` (and symmetrically inside `PostDeposit`) if the other accumulator does not match.
2. **Preflight checkpoint existence before proving:** Expose an L1 view (or check `_pendingChainsCheckpoints` off-chain) confirming that a candidate's `expectedPendingChains` is a recorded checkpoint before spending time proving or attempting to post, turning a silent post-time wedge into an immediate diagnostic error.
3. **Support safe journal recovery:** Add a supported rewind/rebuild mechanism from a persisted pre-wedge checkpoint (replaying L1 `Deposited` and `ChannelRegistered` events in canonical L1 order) so operators can recover from an out-of-order journal entry without losing prior finalized state or redeploying the shared rollup.
