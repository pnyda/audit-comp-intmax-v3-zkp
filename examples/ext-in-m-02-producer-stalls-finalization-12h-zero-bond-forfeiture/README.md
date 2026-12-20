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

# What

`IntmaxRollup` implements two mechanisms to remove unfinalizable batches: permissionless fraud conviction (which forfeits the offender's `baseStake` plus `postStake` per truncated submission) and permissionless proof-free timeout removal after `FINALIZE_DEADLINE_BLOCKS = 3600` Ethereum blocks (`contracts/src/IntmaxRollup.sol:705`, ~12 hours).

Both paths invoke `_truncateSubmissions(submissionId, msg.sender, confirmed)` (`contracts/src/IntmaxRollup.sol:1703`, `2217-2252`), which unconditionally walks every submission from `nextSubmissionId - 1` down to `targetId` in a single transaction, calling `_rollbackBatch(currentId)` (`contracts/src/IntmaxRollup.sol:2262-2318`) for each one. Inside `_rollbackBatch`, every sub-block from `meta.endBlockNumber` down to `meta.startBlockNumber` clears three storage slots (`blockDepositHash[bn]`, `blockChannelRegHash[bn]`, `blockHashChainAt[bn]`) and performs an external call to `exitMaterializer.rollbackPost(bn)` whenever `_channelExitMaterializer` is configured (`contracts/src/IntmaxRollup.sol:2279-2302`).

Meanwhile, `_postBlock` (`contracts/src/IntmaxRollup.sol:1129-1255`) imposes no upper bound on `subBlocks.length`—it only reverts when `subBlocks.length == 0` (`contracts/src/IntmaxRollup.sol:1135`). Once at least one deposit and one channel registration have occurred (the normal live rollup state), `depositHash` and `regHash` are non-zero on every sub-block (`contracts/src/IntmaxRollup.sol:1224-1225`).

Under Ethereum's EIP-7825 per-transaction gas cap of 16,777,216 (`2^24`) gas, this creates two distinct gas-cap wedges:

**Scenario A — Single-batch fraud conviction OOG (zero bond forfeiture):** A producer posts a single 250-sub-block batch with an unprovable, late-rejecting invalid proof. Posting succeeds comfortably under the cap at **12,980,245 gas**. However, calling `fraudProof` with a mock late-rejecting verifier burning 14.5M gas plus the cold EIP-2929 rollback of 250 sub-blocks requires **17,812,570 gas** (> 16,777,216), causing the transaction to revert out of gas inside `_rollbackBatch`. Because there is only one submission, there are no suffix batches to peel first; conviction is impossible before `FINALIZE_DEADLINE_BLOCKS`, after which proof-free timeout removal clears the batch with `forfeit = false` and `withdrawBond` (`contracts/src/IntmaxRollup.sol:1762-1771`) returns 100% of the producer's bond.

**Scenario B — Stacked-batch proof-free timeout removal OOG (~24-hour single-cycle freeze):** A producer posts an unprovable submission `S` at Ethereum block `T`. Just before `S` times out (at blocks `T + 3590` through `T + 3599`), the producer stacks 10 batches of 200 sub-blocks each (2,000 additional sub-blocks; every individual post fits below 16,777,216 gas). Even if the admin revokes the producer before block `T + 3600`, once `S` becomes timed out at `T + 3601`, proof-free timeout removal `fraudProof(S, ..., "")`—consuming **0 MLE verification gas**—requires **25,611,434 gas** (> 16,777,216) cold, even without `CloseFundingMaterializer` attached, and reverts out of gas. Meanwhile, calling `fraudProof(S + k, ..., "")` for any suffix submission `k >= 1` returns `false` because those submissions were posted at `T + 3590 .. T + 3599` and do not time out until `T + 3590 + 3601 = T + 7191` (~24 hours after `T`).

Because `fraudProof` couples verification/timeout detection with atomic, single-transaction truncation of the entire unfinalized suffix, neither fraud conviction nor proof-free timeout removal can make progress under EIP-7825.

**Reproducing the PoC:**

Run from `contracts/`:

```bash
forge test --offline --match-path test/ext-in-m-02-producer-stalls-finalization-12h-zero-bond-forfeiture.t.sol -vv
```

Verified Forge output (Solc 0.8.29):

```text
Ran 1 test for test/ext-in-m-02-producer-stalls-finalization-12h-zero-bond-forfeiture.t.sol:ExtInM02FraudSingleBatchColdGasCapTest
[PASS] test_singleBatchColdRollbackExceedsEip7825() (gas: 32199288)
Logs:
  Single 250-subBlock post gas: 12980245
  Uncapped fraudProof(1) gas (14.5M MLE + 250-subBlock rollback): 17812570

Ran 1 test for test/ext-in-m-02-producer-stalls-finalization-12h-zero-bond-forfeiture.t.sol:ExtInM02FraudStackedTimeoutColdGasCapTest
[PASS] test_stackedTimeoutRemovalColdExceedsEip7825() (gas: 37347198)
Logs:
  Uncapped proof-free timeout fraudProof(1) gas (2001 sub-blocks, cold): 25611434

Ran 2 test suites in 44.50ms (81.64ms CPU time): 2 tests passed, 0 failed, 0 skipped (2 total tests)
```

In production with `_channelExitMaterializer` attached and signed sub-blocks for bound channels, each sub-block rollback adds an external `rollbackPost(bn)` call, making both thresholds strictly easier to exceed.

# When

Both conditions hold simultaneously on the unmodified `IntmaxRollup` deployment:

- The network enforces EIP-7825's 16,777,216 (`2^24`) per-transaction gas cap.
- At least one deposit and one channel registration have been recorded so that per-sub-block `blockDepositHash` and `blockChannelRegHash` slots are non-zero (the standard live rollup state).
- For Scenario A, a batch is posted with enough sub-blocks (e.g., 250) that its cold `_rollbackBatch` cost plus worst-case `fraudVerdictCompact` execution exceeds 16,777,216 gas.
- For Scenario B, an unprovable submission `S` sits unfinalized near the end of its 3,600-block window while enough sub-blocks (e.g., 2,000 across 10 stacked batches of 200 sub-blocks) are posted ahead of it that `_truncateSubmissions` / `_rollbackBatch` alone exceeds 16,777,216 gas.

# Who

Any malicious or compromised allow-listed block producer (`isBlockProducer[attacker] == true`, or `blockProducerAdmin`) can trigger both scenarios permissionlessly using only L1 transaction gas and a small refundable posting bond (0.101 ETH for Scenario A; 0.111 ETH for Scenario B at default stake parameters of `0.1 ether` base stake and `0.001 ether` post stake).

# Recommendation

1. **Decouple conviction and timeout latching from rollback execution using chunked rollback from the tip:** When `fraudProof` confirms fraud or observes a timeout, record a persistent pending rollback target (`rollbackTargetId`, along with `forfeit` and `reporter`) without rolling back in the same transaction, pause new submissions while a rollback is active, and expose a permissionless `continueRollback(uint256 maxSubBlocks)` function that unwinds bounded chunks of sub-blocks and submissions from `nextSubmissionId - 1` downward until `nextSubmissionId == rollbackTargetId`. Apply bond forfeiture and rewards only once the target submission is reached.
2. **Bound batch size and unfinalized backlog:** Enforce an explicit `MAX_SUB_BLOCKS_PER_BATCH` cap in `_postBlock` (`contracts/src/IntmaxRollup.sol:1135`) sized so that a single batch's worst-case cold rollback (including `exitMaterializer.rollbackPost` calls) plus worst-case `fraudVerdictCompact` execution and calldata intrinsic gas always fits comfortably under EIP-7825's 16,777,216 gas cap. Optionally cap total unfinalized sub-blocks so timeout recovery remains strictly bounded even without chunking.
