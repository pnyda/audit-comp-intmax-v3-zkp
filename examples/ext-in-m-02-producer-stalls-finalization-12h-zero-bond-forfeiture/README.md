# Severity

High

# Kind of Vulnerability

Liveness

# User story

INTMAX3 relies on block producers to bundle user activity and post batches to Ethereum. To keep the system safe and moving, anyone is allowed to challenge a bad batch and have it removed (causing the bad producer to lose its security deposit), and if a bad batch still sits unfinalized after roughly 12 hours, anyone can clear it without a proof so the network can resume.

Because the contract tries to undo an entire batch—and every newer batch stacked on top of it—in a single Ethereum transaction, a dishonest block producer can pack too much work into those batches for Ethereum's per-transaction gas limit to handle. When that happens, honest watchers cannot successfully submit a fraud challenge before the 12-hour mark, and even after 12 hours they cannot clear the stalled queue until the newer stacked batches also expire another 12 hours later.

For everyday users, this means rollup finalization, withdrawals waiting on newly finalized blocks, deposit imports, and channel closes dependent on the block queue can all be frozen for roughly 24 hours from a single attack cycle—even if administrators immediately revoke the malicious producer's access. Worse still, when the stuck batches are finally cleared after timeout, the producer recovers its entire security deposit with zero penalty.

# Eligibility

This vulnerability directly impacts the unmodified on-chain rollup contract `contracts/src/IntmaxRollup.sol` under Ethereum mainnet's EIP-7825 per-transaction gas cap (16,777,216 gas), which the contract itself acknowledges in `contracts/src/IntmaxRollup.sol:692-703`. It breaks both core liveness recovery and economic deterrence:

- It achieves a temporary freeze of rollup finalization lasting roughly 24 hours in a single cycle—even after immediate admin revocation of the malicious producer—and can be repeated indefinitely if the producer is not revoked.
- It defeats bond slashing even when an attacker's committed proof is canonically attested and rejected as `MLE_INVALID`, letting the producer withdraw 100% of its posted bond after timeout.
- It requires no cryptographic break, no trusted role beyond a single allow-listed block producer key, and only a small refundable bond (0.101 ETH to 0.111 ETH at the PoC's default `baseStake = 0.1 ether` and `postStake = 0.001 ether`).

Note on PoC modeling: the repository's Solidity PoC at `contracts/test/ext-in-m-02-producer-stalls-finalization-12h-zero-bond-forfeiture.t.sol` attacks the unmodified `IntmaxRollup` contract directly. For Scenario B (stacked-batch proof-free timeout removal), zero verifier gas is burned and `proofBytes` is empty (`""`). For Scenario A (single-batch `MLE_INVALID` conviction), the non-target verifier dependency is replaced with a mock (`ExtInM02GasBurningInvalidVerifier`) that burns 14,500,000 gas before returning `MLE_INVALID` (`0`), modeling a late-rejecting invalid compact proof within the ~14.7M honest execution budget documented at `contracts/src/IntmaxRollup.sol:693-699`.

# Vulnerability

`IntmaxRollup` relies on two permissionless mechanisms to remove unfinalizable batches: fraud conviction (`forfeit = true`, which slashes the offender's `baseStake` plus `postStake` for each truncated submission) and proof-free timeout removal after `FINALIZE_DEADLINE_BLOCKS = 5 * 60 * 12` (`3600`) Ethereum blocks (`contracts/src/IntmaxRollup.sol:705`, ~12 hours; `forfeit = false`).

Both paths execute inside `fraudProof` (`contracts/src/IntmaxRollup.sol:1675-1706`) and invoke `_truncateSubmissions(submissionId, msg.sender, confirmed)` (`contracts/src/IntmaxRollup.sol:1703`, `2217-2252`), which unconditionally walks every submission from `nextSubmissionId - 1` down to `targetId` in a single Ethereum transaction, calling `_rollbackBatch(currentId)` (`contracts/src/IntmaxRollup.sol:2262-2318`) for each one. Inside `_rollbackBatch`, the loop over every sub-block from `meta.endBlockNumber` down to `meta.startBlockNumber` (`contracts/src/IntmaxRollup.sol:2279-2302`) executes `delete` on three mappings (`blockDepositHash[bn]`, `blockChannelRegHash[bn]`, `blockHashChainAt[bn]`) and performs an external call to `exitMaterializer.rollbackPost(bn)` on every sub-block whenever `_channelExitMaterializer != address(0)` (`contracts/src/IntmaxRollup.sol:2283-2293`).

Meanwhile, `_postBlock` (`contracts/src/IntmaxRollup.sol:1129-1255`, reached via `postBlockAndSubmitGuarded` at `contracts/src/IntmaxRollup.sol:1036`) enforces no upper bound on `subBlocks.length`—it reverts only when `subBlocks.length == 0` (`contracts/src/IntmaxRollup.sol:1135`). In normal live rollup operation (once at least one deposit and one channel registration have been recorded), `depositHash` and `regHash` are non-zero on every sub-block (`contracts/src/IntmaxRollup.sol:1224-1225`), while `blockHashChainAt[currentBlockNumber]` is written once per batch at `contracts/src/IntmaxRollup.sol:1240` (and deleted on every sub-block in `_rollbackBatch` at `contracts/src/IntmaxRollup.sol:2296`).

Under Ethereum mainnet's EIP-7825 per-transaction gas cap of 16,777,216 (`2^24`) gas (acknowledged in `contracts/src/IntmaxRollup.sol:692-703`), coupling verification or timeout detection with unbounded single-transaction suffix rollback creates two distinct gas-cap wedges:

- **Single-batch fraud conviction OOG (zero bond forfeiture):** Posting a single 250-sub-block batch fits comfortably under the cap (12,692,805 gas in the PoC), but rolling back those 250 sub-blocks cold in a later transaction combined with a late-rejecting `MLE_INVALID` compact proof in `_verifyFraud` / `_encodedMleVerdict` (`contracts/src/IntmaxRollup.sol:2109-2195`, modeling 14.5M gas within the ~14.7M honest execution budget) consumes 17,768,178 gas (> 16,777,216) and reverts out of gas inside `_rollbackBatch`. With no suffix batches to peel first, conviction is impossible before timeout, after which proof-free timeout removal clears the batch with `forfeit = false` and `withdrawBond` (`contracts/src/IntmaxRollup.sol:1762-1771`) returns 100% of the producer's bond.
- **Stacked-batch proof-free timeout removal OOG (~24-hour single-cycle freeze):** Stacking 10 batches of 200 sub-blocks each (2,000 additional sub-blocks, each post below 16,777,216 gas) on top of an older unprovable submission `S` just before `S` times out causes even proof-free timeout removal `fraudProof(S, ..., "")` (0 MLE verification gas, rolling back 2,001 cold sub-blocks total) to consume 25,566,826 gas (> 16,777,216) and revert out of gas even without `_channelExitMaterializer` attached. Because the newer suffix submissions have not yet reached their own `FINALIZE_DEADLINE_BLOCKS` deadline, `fraudProof(S + k, ..., "")` returns `false` for all `k >= 1`, freezing finalization for ~24 hours in a single cycle even if the admin revokes the producer before block `T + 3600`.

In production with `_channelExitMaterializer` attached, `_rollbackBatch` adds an external `exitMaterializer.rollbackPost(bn)` call for every rolled-back sub-block (regardless of whether the sub-block carries signers; only `recordPost` at `contracts/src/IntmaxRollup.sol:1182` checks `_hasSigner`), making both EIP-7825 thresholds strictly easier to exceed.

Note on scope: this report covers the EIP-7825 unbounded rollback gas-cap wedge itself. It is distinct from fraud-evasion bugs based on non-`SimpleCoder` blobs or replayed valid proofs (`MLE_PI_MISMATCH`), and persists even if those issues are fixed.

**Preconditions and Attacker Profile:**

- Any malicious or compromised allow-listed block producer (`isBlockProducer[attacker] == true`, or `blockProducerAdmin`, per `contracts/src/IntmaxRollup.sol:1105`) can trigger both scenarios with L1 transaction gas and a small refundable posting bond (0.101 ETH for Scenario A; 0.111 ETH for Scenario B at default `baseStake = 0.1 ether` and `postStake = 0.001 ether`).
- Ethereum enforces EIP-7825's 16,777,216 (`2^24`) per-transaction gas cap.
- At least one deposit and one channel registration have occurred so per-sub-block `blockDepositHash` and `blockChannelRegHash` slots are non-zero.

# Exploit

**Scenario A — Single-batch unconvictable `MLE_INVALID` post (zero bond forfeiture):**

1. An allow-listed producer constructs a single batch of 250 sub-blocks (including an unprovable state transition) paired with a canonical `SimpleCoder` blob carrying a late-rejecting `MLE_INVALID` compact proof whose `fraudVerdictCompact` check consumes ~14.5M gas before returning `MLE_INVALID` (`0`).
2. The producer calls `postBlockAndSubmitGuarded` (`contracts/src/IntmaxRollup.sol:1036`), locking `baseStake + postStake` (0.101 ETH at defaults). The transaction succeeds under EIP-7825 (12,692,805 gas in the PoC).
3. A challenger calls `attestProofData(subId, proofBytes, "")` (`contracts/src/IntmaxRollup.sol:1710-1715`) and submits `fraudProof(subId, claimedRoot, pis, proofBytes)` with up to 16,777,216 gas.
4. `_encodedMleVerdict` consumes ~14.5M gas and returns `MLE_INVALID` (`confirmed = true`), then `_truncateSubmissions` calls `_rollbackBatch` on 250 cold sub-blocks. Total gas (17,768,178 in the PoC) exceeds EIP-7825 and the transaction reverts out of gas, leaving `subId` unconvicted.
5. After `FINALIZE_DEADLINE_BLOCKS` (3,600 blocks, ~12 hours), proof-free timeout removal clears the batch with `forfeit = false`, and the producer calls `withdrawBond` (`contracts/src/IntmaxRollup.sol:1762-1771`) to recover 100% of its posted bond.

**Scenario B — Stacked-batch proof-free timeout removal exhaustion (~24-hour freeze):**

1. At Ethereum block `T` (`T = 100` in the PoC), the producer posts an unprovable submission `S` (1 sub-block in the PoC).
2. Just before `S` times out, at blocks `T + 3590` through `T + 3599` (`3690..3699` in the PoC), the producer posts 10 stacked batches of 200 sub-blocks each (2,000 additional sub-blocks; each individual post fits under 16,777,216 gas). Total locked bond across the 11 unfinalized submissions is `baseStake + 11 * postStake` (0.111 ETH at defaults).
3. Even if the admin revokes the producer at `T + 3600` (`setBlockProducer(producer, false)`), at `T + 3601` (`3701` in the PoC) `S` is eligible for timeout removal (`block.number > sub.submittedAtBlock + 3600`), yet calling `fraudProof(S, bytes32(0), emptyPis, "")` with 0 MLE verification gas attempts to roll back 2,001 cold sub-blocks in one transaction, requiring 25,566,826 gas (> 16,777,216) and reverting out of gas.
4. Attempting to peel suffix submissions early via `fraudProof(S + k, bytes32(0), emptyPis, "")` for any `k >= 1` returns `false` because those submissions were posted at `T + 3590 .. T + 3599` and cannot time out until `T + 3590 + 3601 = T + 7191` (`7291` in the PoC, ~24 hours after `T` at 12-second blocks).
5. Finalization remains stalled for ~24 hours from a single attack cycle (and indefinitely if the producer is not revoked). Once `T + 7191` passes, challengers can finally clear the suffix with `forfeit = false`, and the producer withdraws 100% of its bond.

# Reproduction

The Solidity PoC lives at `contracts/test/ext-in-m-02-producer-stalls-finalization-12h-zero-bond-forfeiture.t.sol` (symlinked from `examples/ext-in-m-02-producer-stalls-finalization-12h-zero-bond-forfeiture/ext-in-m-02-producer-stalls-finalization-12h-zero-bond-forfeiture.t.sol`). It deploys the unmodified `IntmaxRollup` contract, seeds 1 deposit, 1 channel registration, and 1 initial batch (submission `0`) so `depositHashChain` and `channelRegHashChain` are non-zero, and posts the target batch(es) in `setUp()` so `fraudProof` executes in a fresh transaction with cold EIP-2929 storage access:

- `ExtInM02FraudSingleBatchColdGasCapTest` uses `ExtInM02GasBurningInvalidVerifier` (burning 14,500,000 gas before returning `MLE_INVALID = 0`) and asserts that `fraudProof(1, ...)` reverts under a 16,777,216 gas limit while the same call succeeds and convicts under a 25,000,000 gas limit.
- `ExtInM02FraudStackedTimeoutColdGasCapTest` uses 0 verifier burn gas, posts submission `1` (1 sub-block) at block `100` and 10 batches of 200 sub-blocks at blocks `3690..3699`, revokes the producer, rolls to block `3701`, and asserts that proof-free `fraudProof(1, ..., "")` reverts at 16,777,216 gas, `fraudProof(2, ..., "")` returns `false`, and uncapped `fraudProof(1, ..., "")` (40,000,000 gas limit) succeeds above EIP-7825.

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

1. **Decouple fraud conviction and timeout latching from rollback execution via chunked rollback from the tip:** When `fraudProof` confirms fraud or observes that a submission has passed `FINALIZE_DEADLINE_BLOCKS`, persist a pending rollback target (`rollbackTargetId`, along with `forfeit` and `reporter`) without executing `_rollbackBatch` in the same transaction, pause new submissions while a rollback is active, and expose a permissionless `continueRollback(uint256 maxSubBlocks)` function that unwinds bounded chunks of sub-blocks and submissions from `nextSubmissionId - 1` downward until `nextSubmissionId == rollbackTargetId`. Apply bond forfeiture and reporter/treasury credits only once the target submission is reached.
2. **Bound batch size and optionally cap total unfinalized sub-blocks:** Enforce an explicit `MAX_SUB_BLOCKS_PER_BATCH` limit in `_postBlock` (`contracts/src/IntmaxRollup.sol:1135`) sized so that a single batch's worst-case cold rollback (including `exitMaterializer.rollbackPost(bn)` calls for every sub-block) plus worst-case `fraudVerdictCompact` execution and calldata intrinsic gas fits comfortably under EIP-7825's 16,777,216 gas cap. Optionally cap total unfinalized sub-blocks so even non-chunked timeout recovery remains strictly bounded.
