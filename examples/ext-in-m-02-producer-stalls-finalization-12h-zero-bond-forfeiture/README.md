# Severity

Medium

# Kind of Vulnerability

Liveness

# User story

INTMAX3 lets approved block producers post batches of user activity to Ethereum. If a producer misbehaves, the protocol has a documented safety net: the operator removes the producer's posting rights, and any batch still unfinalized after about 12 hours can be cleared by anyone, so the network resumes. Users are told the worst case from a misbehaving producer is roughly a 12-hour pause.

That safety net breaks. Clearing a stuck batch also undoes every newer batch stacked on top of it, all in one Ethereum transaction. A producer can stack enough batches just before the 12-hour mark that this cleanup costs more gas than Ethereum allows in a single transaction. The cleanup then fails, and it keeps failing until the newer batches reach their own 12-hour deadline.

For users, the pause that was supposed to last about 12 hours instead lasts about 24 hours, even though the operator removed the producer on time. During that period, finalization, withdrawals that need a newly finalized block, deposit imports, and channel closes waiting on the block queue are all frozen, and there is nothing the operator or anyone else can do to shorten it.

**Why 24 hours?**

Each batch gets its own separate 12-hour timer (`3,600` Ethereum blocks at ~12s per block), and the cleanup transaction is forced to undo the stuck batch plus everything stacked on top of it all at once:

- **Hour 0 (block `T = 100`):** The producer posts the stuck batch `S`. Its 12-hour timer ends at **Hour 12** (`T + 3600`).
- **Hour 11:58 (blocks `T + 3590..3599`):** Right before `S` expires, the producer stacks 10 heavy batches on top of `S` (200 sub-blocks each = 2,000 extra sub-blocks). Their own 12-hour timers start when they are posted, so they do not expire until **Hour ~24** (`T + 7191` through `T + 7200`).
- **Hour 12 (`T + 3601`):** Even if the operator already revoked the producer:
  - Calling cleanup on `S` fails because it tries to roll back all `2,001` sub-blocks in one transaction (~25.6M gas > Ethereum's 16.77M EIP-7825 gas cap).
  - Calling cleanup on any of the 10 newer batches returns `false` because their own 12-hour timers have not expired yet.
- **Hour ~24 (`T + 7200`):** Once the topmost stacked batch reaches its own 12-hour deadline, watchers can peel batches off one by one from the top down (each 200-sub-block batch fits under the gas cap on its own) and finally clear `S`.

So the delay is simply **~12 hours waiting for `S` + ~12 hours waiting for the batches stacked right before `S` expired = ~24 hours**.

# Eligibility

This vulnerability directly impacts the unmodified on-chain rollup contract `contracts/src/IntmaxRollup.sol` under Ethereum mainnet's EIP-7825 per-transaction gas cap (16,777,216 gas), which the contract itself acknowledges in `contracts/src/IntmaxRollup.sol:692-703`.

The protocol's documented recovery guarantee is that an operator can revoke a misbehaving allow-listed block producer and anyone can then clear unfinalized batches once `FINALIZE_DEADLINE_BLOCKS` (`3,600` blocks, ~12 hours) passes. This bug breaks that timeout recovery path itself:

- Even after the operator revokes the malicious producer on time, the permissionless proof-free timeout removal fails out of gas under EIP-7825 because clearing `S` must roll back every newer stacked sub-block in a single transaction.
- The documented ~12-hour worst-case recovery window doubles to ~24 hours before watchers can begin unwinding batches from the top down, freezing finalization, withdrawals awaiting newer finalized blocks, deposit imports, and queue-dependent channel closes for the entire ~24-hour window with no on-chain escape hatch.
- It requires no cryptographic break, no verifier quirk, and no extra trusted role beyond a single allow-listed producer key and a small posting bond (`0.111 ETH` at the PoC's default `baseStake = 0.1 ether` and `postStake = 0.001 ether`).

Note on PoC modeling: `ExtInM02FraudStackedTimeoutColdGasCapTest` in `contracts/test/ext-in-m-02-producer-stalls-finalization-12h-zero-bond-forfeiture.t.sol` attacks the unmodified `IntmaxRollup` contract directly with zero verifier gas burned and empty `proofBytes` (`""`). The same test file also retains a secondary test (`ExtInM02FraudSingleBatchColdGasCapTest`) illustrating the same unbounded `_rollbackBatch` cost combined with a late-rejecting invalid compact proof; see the note in `# Vulnerability` for why that secondary scenario is not the core claim here.

# Vulnerability

`IntmaxRollup` clears stale unfinalized submissions via permissionless proof-free timeout removal inside `fraudProof` (`contracts/src/IntmaxRollup.sol:1675-1706`) once `block.number > uint256(sub.submittedAtBlock) + FINALIZE_DEADLINE_BLOCKS`, where `FINALIZE_DEADLINE_BLOCKS = 5 * 60 * 12` (`3600` Ethereum blocks, `contracts/src/IntmaxRollup.sol:705`, ~12 hours).

Timeout removal invokes `_truncateSubmissions(submissionId, msg.sender, false)` (`contracts/src/IntmaxRollup.sol:1703`, `2217-2252`), which unconditionally walks every submission from `nextSubmissionId - 1` down to `targetId` in a single Ethereum transaction, calling `_rollbackBatch(currentId)` (`contracts/src/IntmaxRollup.sol:2262-2318`) for each one. Inside `_rollbackBatch`, the loop over every sub-block from `meta.endBlockNumber` down to `meta.startBlockNumber` (`contracts/src/IntmaxRollup.sol:2279-2302`) executes `delete` on three mappings (`blockDepositHash[bn]`, `blockChannelRegHash[bn]`, `blockHashChainAt[bn]`) and performs an external call to `exitMaterializer.rollbackPost(bn)` on every sub-block whenever `_channelExitMaterializer != address(0)` (`contracts/src/IntmaxRollup.sol:2283-2293`).

Meanwhile, `_postBlock` (`contracts/src/IntmaxRollup.sol:1129-1255`, reached via `postBlockAndSubmitGuarded` at `contracts/src/IntmaxRollup.sol:1036`) enforces no upper bound on `subBlocks.length`—it reverts only when `subBlocks.length == 0` (`contracts/src/IntmaxRollup.sol:1135`). In normal live rollup operation (once at least one deposit and one channel registration have been recorded), `depositHash` and `regHash` are non-zero on every sub-block (`contracts/src/IntmaxRollup.sol:1224-1225`), while `blockHashChainAt[currentBlockNumber]` is written once per batch at `contracts/src/IntmaxRollup.sol:1240` (and deleted on every sub-block in `_rollbackBatch` at `contracts/src/IntmaxRollup.sol:2296`).

Under Ethereum mainnet's EIP-7825 per-transaction gas cap of 16,777,216 (`2^24`) gas (acknowledged in `contracts/src/IntmaxRollup.sol:692-703`), coupling timeout removal with unbounded single-transaction suffix rollback breaks the ~12-hour recovery guarantee:

- Stacking 10 batches of 200 sub-blocks each (2,000 additional sub-blocks, each individual post fitting below 16,777,216 gas) on top of an older unprovable submission `S` just before `S` times out causes proof-free timeout removal `fraudProof(S, ..., "")` (0 MLE verification gas, rolling back 2,001 cold sub-blocks total) to consume **25,566,826 gas** (> 16,777,216) and revert out of gas even without `_channelExitMaterializer` attached.
- Because the newer suffix submissions have their own `submittedAtBlock` timestamps and have not yet reached `FINALIZE_DEADLINE_BLOCKS`, calling `fraudProof(S + k, ..., "")` returns `false` for all `k >= 1`.
- Furthermore, even after the earliest suffix batch (`S + 1`) crosses its timeout, removing `S + 1` still attempts to roll back the entire remaining suffix above it (exceeding the gas cap). Watchers can only begin peeling batches safely from the topmost submission (`S + 10`) once **its** deadline passes (~`T + 7200`, ~24 hours after `T`), working downward one batch at a time until `S` can be cleared.

In production with `_channelExitMaterializer` attached, `_rollbackBatch` adds an external `exitMaterializer.rollbackPost(bn)` call for every rolled-back sub-block (regardless of whether the sub-block carries signers; only `recordPost` at `contracts/src/IntmaxRollup.sol:1182` checks `_hasSigner`), making the EIP-7825 threshold strictly easier to exceed.

**Preconditions and Attacker Profile:**

- An allow-listed block producer (`isBlockProducer[attacker] == true`, or `blockProducerAdmin`, per `contracts/src/IntmaxRollup.sol:1105`) with L1 transaction gas and a temporary posting bond (`baseStake + 11 * postStake`, or `0.111 ETH` at default `baseStake = 0.1 ether` and `postStake = 0.001 ether`).
- Ethereum enforces EIP-7825's 16,777,216 (`2^24`) per-transaction gas cap.
- At least one deposit and one channel registration have occurred so per-sub-block `blockDepositHash` and `blockChannelRegHash` slots are non-zero.

**Secondary note on single-batch fraud conviction OOG:** The same unbounded `_rollbackBatch` loop also affects proven-fraud conviction (`_verifyFraud` / `_encodedMleVerdict`, `contracts/src/IntmaxRollup.sol:2109-2195`): a single 250-sub-block batch fits under EIP-7825 when posted (`12,692,805` gas), yet rolling it back cold after a late-rejecting invalid proof (~14.5M gas modeled) consumes `17,768,178` gas and reverts out of gas. That scenario is kept only as a secondary technical note (and retained in the test file as `ExtInM02FraudSingleBatchColdGasCapTest`), because under the competition scope rules out-of-gas/unevaluable proofs failing to convict, timeout removal forfeiting nothing, and high-gas rejection (`KI-11`) are treated as intended/known behavior.

# Exploit

1. At Ethereum block `T` (`T = 100` in the PoC), the malicious producer posts an unprovable submission `S` (1 sub-block in the PoC) via `postBlockAndSubmitGuarded` (`contracts/src/IntmaxRollup.sol:1036`).
2. Just before `S` times out, at blocks `T + 3590` through `T + 3599` (`3690..3699` in the PoC), the producer posts 10 stacked batches of 200 sub-blocks each (2,000 additional sub-blocks; each individual post fits comfortably under 16,777,216 gas). Total locked bond across the 11 unfinalized submissions is `baseStake + 11 * postStake` (`0.111 ETH` at defaults).
3. The operator revokes the producer on time at `T + 3600` (`setBlockProducer(producer, false)`), preventing any further posts.
4. At `T + 3601` (`3701` in the PoC), `S` is eligible for proof-free timeout removal (`block.number > sub.submittedAtBlock + 3600`). However, calling `fraudProof(S, bytes32(0), emptyPis, "")` with 0 MLE verification gas attempts to roll back all 2,001 cold sub-blocks in one transaction, requiring **25,566,826 gas** (> 16,777,216) and reverting out of gas.
5. Attempting to peel suffix submissions early via `fraudProof(S + k, bytes32(0), emptyPis, "")` for any `k >= 1` returns `false` because those submissions were posted at `T + 3590 .. T + 3599` and have not reached their own `FINALIZE_DEADLINE_BLOCKS` deadline.
6. Finalization remains stalled until the **topmost** stacked batch (`S + 10`, posted at `T + 3599`) reaches its own deadline at `T + 3599 + 3601 = T + 7200` (`7300` in the PoC, ~24 hours after `T` at 12-second blocks). Only then can watchers unwind submissions one by one from the top down (`S + 10`, `S + 9`, ..., `S + 1`, `S`) within EIP-7825.

# Reproduction

The Solidity PoC lives at `contracts/test/ext-in-m-02-producer-stalls-finalization-12h-zero-bond-forfeiture.t.sol` (symlinked from `examples/ext-in-m-02-producer-stalls-finalization-12h-zero-bond-forfeiture/ext-in-m-02-producer-stalls-finalization-12h-zero-bond-forfeiture.t.sol`). It deploys the unmodified `IntmaxRollup` contract, seeds 1 deposit, 1 channel registration, and 1 initial batch (submission `0`) so `depositHashChain` and `channelRegHashChain` are non-zero, and posts the target batch(es) in `setUp()` so `fraudProof` executes in a fresh transaction with cold EIP-2929 storage access:

- **Primary PoC — `ExtInM02FraudStackedTimeoutColdGasCapTest`:** uses 0 verifier burn gas, posts submission `1` (1 sub-block) at block `100` and 10 batches of 200 sub-blocks at blocks `3690..3699`, revokes the producer, rolls to block `3701`, and asserts that proof-free `fraudProof(1, ..., "")` reverts at 16,777,216 gas, `fraudProof(2, ..., "")` returns `false`, and uncapped `fraudProof(1, ..., "")` (40,000,000 gas limit) succeeds above EIP-7825.
- **Secondary test in the same file — `ExtInM02FraudSingleBatchColdGasCapTest`:** uses `ExtInM02GasBurningInvalidVerifier` (burning 14,500,000 gas before returning `MLE_INVALID = 0`) to show the same unbounded rollback cost when paired with a late-rejecting invalid proof (17,768,178 gas vs 16,777,216 cap).

Run from `contracts/`:

```bash
forge test --offline --match-path test/ext-in-m-02-producer-stalls-finalization-12h-zero-bond-forfeiture.t.sol -vv
```

Observed Forge output (Solc 0.8.29):

```text
Ran 1 test for test/ext-in-m-02-producer-stalls-finalization-12h-zero-bond-forfeiture.t.sol:ExtInM02FraudStackedTimeoutColdGasCapTest
[PASS] test_stackedTimeoutRemovalColdExceedsEip7825() (gas: 33912465)
Logs:
  Uncapped proof-free timeout fraudProof(1) gas (2001 sub-blocks, cold): 25566826

Suite result: ok. 1 passed; 0 failed; 0 skipped; finished in 36.21ms (8.97ms CPU time)

Ran 1 test for test/ext-in-m-02-producer-stalls-finalization-12h-zero-bond-forfeiture.t.sol:ExtInM02FraudSingleBatchColdGasCapTest
[PASS] test_singleBatchColdRollbackExceedsEip7825() (gas: 32138396)
Logs:
  Single 250-subBlock post gas: 12692805
  Uncapped fraudProof(1) gas (14.5M MLE + 250-subBlock rollback): 17768178

Suite result: ok. 1 passed; 0 failed; 0 skipped; finished in 51.69ms (48.47ms CPU time)

Ran 2 test suites in 52.43ms (87.90ms CPU time): 2 tests passed, 0 failed, 0 skipped (2 total tests)
```

# Fix

1. **Decouple timeout latching from rollback execution via chunked rollback from the tip:** When `fraudProof` observes that a submission has passed `FINALIZE_DEADLINE_BLOCKS` (or confirms fraud), persist a pending rollback target (`rollbackTargetId`, along with `forfeit` and `reporter`) without executing `_rollbackBatch` in the same transaction, pause new submissions while a rollback is active, and expose a permissionless `continueRollback(uint256 maxSubBlocks)` function that unwinds bounded chunks of sub-blocks and submissions from `nextSubmissionId - 1` downward until `nextSubmissionId == rollbackTargetId`. Apply bond forfeiture (if applicable) only once the target submission is reached.
2. **Bound batch size and optionally cap total unfinalized sub-blocks:** Enforce an explicit `MAX_SUB_BLOCKS_PER_BATCH` limit in `_postBlock` (`contracts/src/IntmaxRollup.sol:1135`) sized so that a single batch's worst-case cold rollback (including `exitMaterializer.rollbackPost(bn)` calls for every sub-block) fits comfortably under EIP-7825's 16,777,216 gas cap. Optionally cap total unfinalized sub-blocks so even non-chunked timeout recovery remains strictly bounded.
