# Severity

Medium

# Kind of Vulnerability

Liveness

# User story

INTMAX3 requires block producers to put up a security deposit before posting new rollup batches to Ethereum. If a producer posts a bad batch that cannot be finalized, anyone is supposed to be able to submit a fraud challenge, clear the bad batch immediately, and slash the producer's deposit so misbehavior is unprofitable and the network keeps moving.

Instead, a dishonest block producer can attach an old, genuinely valid proof copied from an earlier finalized batch to a brand-new broken batch. When honest watchers try to challenge the broken batch, the Ethereum contract sees that the attached proof is cryptographically valid on its own—even though it belongs to a completely different past batch—and refuses to slash the producer. This bug completely disables the bond-slashing mechanism originally meant to provide economic disincentive for a block producer to be malicious.

# Eligibility

This vulnerability directly affects the unmodified L1 rollup contract `contracts/src/IntmaxRollup.sol` and its pinned compact proof verifier `contracts/lib/polygon-plonky2/mle/contracts/src/PinnedMleVerifierV2.sol`. It completely defeats the producer bond-slashing deterrent and enables repeatable 12-hour finalization freezes (24+ hours and indefinitely across cycles) at zero bond loss.

- Malicious or equivocating block producers are explicitly inside the INTMAX3 threat model, and the posting bond plus permissionless fraud-proof mechanism exists specifically to deter them (`contracts/src/IntmaxRollup.sol:692-697`).
- No cryptographic break is required: any previously finalized validity proof is publicly available on Ethereum, and replaying it costs zero proving compute.
- Even if an administrator revokes the malicious producer immediately after the attack, `IntmaxRollup` has no emergency rollback function, so finalization remains stalled for the full 3,600-block (~12-hour) timeout window; without revocation (or while the cold/break-glass `deployer` key at `contracts/src/IntmaxRollup.sol:880-895` is slow to act), the producer reuses its intact bond to repeat the stall indefinitely.
- The flaw is distinct from prior known issues: it stems from `_verifyFraud` treating `MLE_PI_MISMATCH` (`4`) as non-convicting without committing the submission's `prover` or expected `piHash` on-chain, rather than from gas exhaustion or timeout cascade slashing.

Note on PoC modeling: `contracts/test/fraud-proof-evasion-replayed-valid-proof.t.sol` attacks the unmodified `IntmaxRollup` contract directly. Because generating a full PLONKY2/WHIR compact proof on the fly is not practical inside Foundry, the non-target verifier dependency is replaced with a minimal mock (`ReplayedProofFraudSemanticsVerifier`) that implements the exact classification semantics of `PinnedMleVerifierV2.compactFraudVerdictBody` (`contracts/lib/polygon-plonky2/mle/contracts/src/PinnedMleVerifierV2.sol:190-192`): valid proofs with matching public inputs return `MLE_VALID` (`1`), valid proofs with mismatched public inputs return `MLE_PI_MISMATCH` (`4`), and valid proofs never return `MLE_INVALID` (`0`).

# Vulnerability

`IntmaxRollup` protects against invalid or unprovable batches with a prepaid bond (`baseStake + unfinalized * postStake`) and permissionless fraud proofs (`fraudProof`, `contracts/src/IntmaxRollup.sol:1675-1706`). A proven fraud calls `_truncateSubmissions(submissionId, msg.sender, true)` (`contracts/src/IntmaxRollup.sol:2217-2252`), forfeiting the offender's `baseStake` plus `postStake` per truncated post: 90% of the offender's forfeiture goes to the reporter (`FRAUD_REWARD_PERCENT` at `contracts/src/IntmaxRollup.sol:673`), while the remaining 10% (`FRAUD_TREASURY_PERCENT` at `contracts/src/IntmaxRollup.sol:674`) plus 100% of any other truncated producers' forfeited `postStake` go to `fraudTreasury`. In contrast, proof-free timeout removal after `FINALIZE_DEADLINE_BLOCKS = 5 * 60 * 12` (3,600 Ethereum blocks, ~12 hours, `contracts/src/IntmaxRollup.sol:705`) calls `_truncateSubmissions(submissionId, msg.sender, false)`, which returns early at `if (!forfeit) return;` (`contracts/src/IntmaxRollup.sol:2242`) with zero bond forfeiture.

However, `_verifyFraud` (`contracts/src/IntmaxRollup.sol:2109-2177`) only convicts when `validityMleVerifier.fraudVerdictCompact(proofBytes, piHash)` returns `MLE_INVALID` (`0`). Whenever `proofBytes` is a cryptographically valid compact proof whose authenticated public inputs do not match `piHash`, `PinnedMleVerifierV2.compactFraudVerdictBody` (`contracts/lib/polygon-plonky2/mle/contracts/src/PinnedMleVerifierV2.sol:179-193`) returns `ENCODED_PI_MISMATCH` (`4`):

```solidity
bool piMatches = _publicInputsMatch(_compactPublicInputs(compactProof, _numPublicInputs), expectedPiHash);
if (!core.verifyCompactWithConfig(compactProof, _loadEncodedConfiguration())) return ENCODED_UNEVALUABLE;
return piMatches ? ENCODED_VALID : ENCODED_PI_MISMATCH;
```

In `IntmaxRollup._verifyFraud` (`contracts/src/IntmaxRollup.sol:2172-2176`), `MLE_PI_MISMATCH` (`4`) immediately returns `false`:

```solidity
uint8 verdict = _encodedMleVerdict(proofBytes, piHash);
if (verdict == MLE_PI_MISMATCH) return false;
if (verdict == MLE_STARVED) revert FraudProofGasStarved();
if (verdict > MLE_VALID) revert MleProofUnevaluable();
return verdict == MLE_INVALID;
```

This non-convicting rule was added (the C-1 fix documented at `contracts/src/IntmaxRollup.sol:2130-2148`) because `Submission` created in `_submit` (`contracts/src/IntmaxRollup.sol:1531-1546`) stores `commitment`, `submitter`, `finalized`, `submittedAtBlock`, `postIndex`, and `stateRoot`, but never commits to `validityPIs.prover`, `initialBlockNumber`, or `expectedPiHash`. The comment assumes: "A mismatch proves only that the fraud prover supplied the wrong preimage — never that the submission is fraudulent."

That assumption breaks in the reverse direction: because the contract cannot distinguish a lying challenger from a producer replaying a different batch's valid proof, a valid compact proof attached to an unprovable batch can neither be finalized nor convicted by `fraudProof`.

Note: `_verifyFraud` (`contracts/src/IntmaxRollup.sol:2125-2128`) also omits checks that `stateRoot == sub.stateRoot` and `validityPIs.finalBlockNumber == _batchMetadata[submissionId].endBlockNumber`. While benign while `MLE_PI_MISMATCH` is non-convicting, any fix that makes `MLE_PI_MISMATCH` convicting must enforce those bindings as well.

# Exploit

Any malicious or compromised allow-listed block producer (`isBlockProducer[attacker] == true` or `attacker == blockProducerAdmin`, checked at `contracts/src/IntmaxRollup.sol:1105-1107`) can exploit this under normal protocol conditions with no special gas-cap or network assumptions. It requires only L1 transaction/blob gas and a fully refundable posting bond (`baseStake + postStake`).

1. **Obtain a valid proof:** Copy any previously finalized `ValidityCircuit` compact proof `validProof0` from Ethereum (zero proving compute), or generate a valid proof off-chain for a dummy transition (allowing the attack even at `submissionId == 0` before any honest finalization).
2. **Post an unprovable batch replaying `validProof0`:** Call `postBlockAndSubmitGuarded(...)` (`contracts/src/IntmaxRollup.sol:1036-1049`) with a `SubBlock` containing an unprovable transition (e.g., a nonzero `keyIds` entry with a fabricated `txTreeRoot` lacking valid N-of-N Falcon signatures), an arbitrary `stateRoot`, and `validProof0` as the committed blob payload.
3. **Unfinalizable:** `finalize` (`contracts/src/IntmaxRollup.sol:1554-1641`) enforces `stateRoot == sub.stateRoot` (line 1576) and `validityPIs.finalBlockNumber == _batchMetadata[submissionId].endBlockNumber` (line 1600), and `fullVerify` (`contracts/src/IntmaxRollup.sol:2054-2096`) enforces `initialExtCommitment == latestFinalizedStateRoot` (line 2070) and `_mlePublicInputsMatch(publicInputs, piHash)` (line 2093). Because the batch includes an unprovable sub-block, neither `validProof0` nor any proof generated by an honest producer spanning across it can finalize.
4. **Unconvictable:** A challenger attests `validProof0` via `attestProofData` (`contracts/src/IntmaxRollup.sol:1710-1715`) and calls `fraudProof(submissionId, stateRoot, validityPIs, validProof0)` before `submittedAtBlock + 3600`. For any `validityPIs` satisfying the on-chain state preconditions (`contracts/src/IntmaxRollup.sol:2125-2128`), `compactFraudVerdictBody` accepts `validProof0` and returns `ENCODED_PI_MISMATCH` (`4`), causing `_verifyFraud` to return `false` with no truncation or slashing. Even supplying `validityPIs` from `validProof0`'s original batch either fails Precondition 2 or returns `MLE_VALID` (`1`), which also returns `false`.
5. **Zero-forfeiture timeout and free repetition:** After `block.number > uint256(sub.submittedAtBlock) + FINALIZE_DEADLINE_BLOCKS` (`contracts/src/IntmaxRollup.sol:1696`), proof-free timeout removal (`proofBytes = ""`) calls `_truncateSubmissions(submissionId, msg.sender, false)`, deleting the submission with zero bond loss (`if (!forfeit) return;` at line 2242). The attacker can withdraw 100% of `baseStake + postStake` via `withdrawBond` (`contracts/src/IntmaxRollup.sol:1762-1771`) or immediately repeat step 2 to sustain a 24+ hour (indefinite) finalization stall until revoked via `setBlockProducer(attacker, false)` (`contracts/src/IntmaxRollup.sol:889-895`).

As a secondary impact, if the unprovable sub-block sets a nonzero `keyIds` entry for a target `channelId`, `_postBlock` (`contracts/src/IntmaxRollup.sol:1182-1194`) calls `exitMaterializer.recordPost(postedChannel, currentBlockNumber)` (selector `0x194a42eb`), advancing that channel's `lastPostedBlock` and blocking its close materialization for the duration of the stall as well.

# Reproduction

The zero-mock PoC consists of a Rust KZG sidecar generator at `examples/fraud-proof-evasion-replayed-valid-proof/main.rs` and a Foundry test at `contracts/test/fraud-proof-evasion-replayed-valid-proof.t.sol` (symlinked at `examples/fraud-proof-evasion-replayed-valid-proof/fraud-proof-evasion-replayed-valid-proof.t.sol`). It runs against unmodified `IntmaxRollup`, real `PinnedMleVerifierV2` + `MleVerifierV2`, and real `BlobKZGVerifierExt` (real EIP-4844 `0x0a` point-evaluation precompile), replaying the real compact validity proof from `contracts/test/data/lifecycle_validity_mle.json`.

First generate the real EIP-4844 KZG sidecar from the repository root, then run the Foundry test from `contracts/`:

```bash
cargo run --release --example fraud-proof-evasion-replayed-valid-proof
cd contracts && forge test --offline --match-path test/fraud-proof-evasion-replayed-valid-proof.t.sol -vv
```

Observed output:

```text
Ran 1 test for test/fraud-proof-evasion-replayed-valid-proof.t.sol:FraudProofEvasionReplayedValidProofTest
[PASS] test_maliciousProducerEvadesFraudProofByReplayingPriorValidProof() (gas: 55806630)
Suite result: ok. 1 passed; 0 failed; 0 skipped; finished in 2.32s (2.30s CPU time)
```

The test verifies that:

1. The honest producer completes and finalizes the real 3-block lifecycle (`lifecycle.json`) with real KZG attestation and `lifecycle_validity_mle.json`.
2. `maliciousProducer` posts an unprovable signed sub-block (block `4`, `keyIds = [1]`, forged `txTreeRoot`), replays the prior valid proof in the blob, and passes real KZG `attestProofData`.
3. `finalize` returns `false`, and `fraudProof` returns `false` before timeout because real `PinnedMleVerifierV2.fraudVerdictCompact` returns `ENCODED_PI_MISMATCH` (`4`), leaving zero credits in `pendingWithdrawals` for both `challenger` and `fraudTreasury`.
4. After advancing `FINALIZE_DEADLINE_BLOCKS + 1` (3,601) blocks, proof-free timeout removal deletes the malicious submission and `maliciousProducer` withdraws 100% of `BASE_STAKE + POST_STAKE` via `withdrawBond`.

# Fix

1. **Commit the proof's `prover` address and `initialBlockNumber` (or `expectedPiHash`) on-chain at submission time:** Because a producer already has the validity proof ready when calling `postBlockAndSubmitGuarded` (`contracts/src/IntmaxRollup.sol:1036-1049`), require the producer to supply `prover` (and `initialBlockNumber`, constrained to a finalized/batch boundary) and store them in `Submission` (or fold them into `commitment`) inside `_submit` (`contracts/src/IntmaxRollup.sol:1531-1546`).
2. **Make `MLE_PI_MISMATCH` convicting against a uniquely reconstructed on-chain `piHash`:** In `_verifyFraud` (`contracts/src/IntmaxRollup.sol:2109-2177`), derive `expectedPiHash` purely from on-chain state (`sub.initialBlockNumber`, `blockHashChainAt[sub.initialBlockNumber]`, `latestFinalizedStateRoot`, `meta.endBlockNumber`, `blockHashChainAt[meta.endBlockNumber]`, `sub.stateRoot`, and `sub.prover`) so the challenger has zero free inputs—explicitly binding `stateRoot == sub.stateRoot` and `finalBlockNumber == meta.endBlockNumber`—and treat `MLE_PI_MISMATCH` (`4`) as confirmed fraud (`return true`).
3. **As defense in depth, consider slashing at least `postStake` on timeout removal** for submissions that expire unfinalized, so repeated unprovable submissions cannot be performed at zero bond cost even if a proof remains unevaluable.
