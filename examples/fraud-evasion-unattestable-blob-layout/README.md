# Severity

High

# Kind of Vulnerability

Liveness

# User story

INTMAX3 relies on allow-listed block producers to group user activity into batches and post them to Ethereum along with blob data that represents the batch's validity proof. To keep the system honest, anyone can verify the posted blob data, challenge an invalid batch, and cause the dishonest producer to forfeit its security deposit. If a batch still sits unfinalized after roughly 12 hours, anyone can clear it without a proof so the network can resume.

Because the rollup contract does not check whether the posted blob data actually follows the expected format—or even whether it is small enough to verify in a single Ethereum transaction—a dishonest producer can attach malformed, extra, or oversized blob data to a batch. No one can ever complete the required verification step for that batch, which means nobody can finalize it and nobody can prove it fraudulent either.

For everyday users, finalization grinds to a halt for roughly 12 hours per cycle—and more than 24 hours with just two back-to-back cycles—freezing withdrawals of funds moved since the last finalized state as well as channel closes and refunds waiting on newer finalized blocks. Honest batches stacked behind the bad batch are rolled back along with it. When the 12-hour timer expires, the stuck batch is cleared without penalty, and the producer recovers 100% of its security deposit and can immediately stall the network again.

# Eligibility

This vulnerability attacks the unmodified on-chain rollup and data-availability verifier contracts (`contracts/src/IntmaxRollup.sol` and `contracts/src/BlobKZGVerifier.sol`) with no cryptographic break and no trusted role beyond a single allow-listed block producer key.

- **Directly contradicts documented security intent:** The codebase explicitly recognizes unmatchable post-time commitments as a vulnerability that delays removal until timeout and breaks bond deterrence—see `contracts/src/BlobKZGVerifier.sol:93-95` ("making either authoritative lets a malicious producer commit a lie that no later exact KZG opening can match, delaying removal until timeout") and `contracts/src/IntmaxRollup.sol:692-699` (where blocking conviction so that "only the proof-free timeout removal (which forfeits nothing) remained" meant "the bond deterred nothing"). Removing caller-declared hash and length fields from the commitment left the posted blob layout itself unconstrained.
- **High liveness and deterrence impact:** A single malicious producer can freeze finalization for 3,600 Ethereum blocks (~12 hours) per cycle and exceed 24 hours across two consecutive cycles with zero bond forfeiture, rolling back honest batches posted on top and reusing the same untouched bond (`baseStake + postStake`, 0.101 ETH at default stakes). Even if an administrator revokes the producer during the first stall, the in-progress 12-hour freeze cannot be cut short.
- **Distinct from related evasion issues:** Unlike valid-proof replay (`MLE_PI_MISMATCH`), this route needs no valid proof and never reaches the MLE verifier verdict; pinning `prover` or `piHash` at post time does not close it.
- **Note on PoC target fidelity and fixtures:** The Solidity PoC at `contracts/test/fraud-evasion-unattestable-blob-layout.t.sol` attacks unmodified instances of both `IntmaxRollup` and `BlobKZGVerifierExt`. Only the non-target MLE validity verifier is mocked (`MockPinnedMleVerifierV2` configured to return `MLE_INVALID = 0` for every attested proof). For `test_realKzg_control_canonicalPostIsConvicted` and `test_realKzg_extraBlob_twoCycles_over24h_zeroForfeit`, attestation runs against the real EIP-4844 `0x0a` point-evaluation precompile using the repository's existing golden vector from `contracts/test/BlobKzgPairing.t.sol:259-265` (`SimpleCoder("abc\n")`), and the extra second blob hash is generated programmatically in the test. For `test_oversizeCanonicalTwoBlobAttestationExceedsEip7825`, the 253,921-byte payload is generated programmatically in the test, and the `0x0a` precompile is mocked as free using tuples computed by a separate helper contract (`FraudEvasionUnattestableBlobEvalHelper`) so the test demonstrates the EIP-7825 gas shortfall without requiring an external KZG prover.

# What

In `doc/design_spec.md` (N07, N12, N14, N15), the producer bond deters malicious posting because proven fraud forfeits `baseStake` plus `postStake` for each truncated post (90% to the reporter, 10% to the treasury), whereas timeout removal after `FINALIZE_DEADLINE_BLOCKS = 3600` Ethereum blocks (`contracts/src/IntmaxRollup.sol:705`) forfeits nothing. That deterrent holds only if every unfinalizable batch can be convicted by `fraudProof` before its deadline.

Both `finalize` (`contracts/src/IntmaxRollup.sol:1607-1611`) and `_verifyFraud` precondition 1 (`contracts/src/IntmaxRollup.sol:2120-2122`) require `kzgVerifier.isProofDataAttested(...)` to return true for the exact candidate `proofBytes` before verification or conviction can run. Attestation occurs in `BlobKZGVerifierExt.attestProofData` (`contracts/src/BlobKZGVerifier.sol:171-207`) via `_verifyAndCommit` (`contracts/src/BlobKZGVerifier.sol:219-240`), which accepts only the image of the canonical Alloy `SimpleCoder` encoder (`_fillSimpleCoderBlob` at `contracts/src/BlobKZGVerifier.sol:297-328` and `_blobCount` at `contracts/src/BlobKZGVerifier.sol:443-448`):

- Blob 0's first field element encodes the payload byte length shifted left by 184 bits (`shl(184, proofBytes.length)`).
- Each subsequent field element is `0x00 || 31 payload bytes`, with zero padding after the payload end.
- `_blobCount(len)` returns `1` if `len <= ONE_BLOB_CAPACITY` (126,945 bytes) and `2` if `len <= TWO_BLOB_CAPACITY` (253,921 bytes).
- The reopened commitment is `keccak256(abi.encode(PROOF_DA_DOMAIN, blobHash0, blobHash1, blobCount, stateRoot, submittedAtBlock, submissionId))` and must match the stored commitment (`contracts/src/BlobKZGVerifier.sol:192`).

At posting time, however, `_submit` (`contracts/src/IntmaxRollup.sol:1531-1546`) calls `kzgVerifier.postCommitment` → `_postedBlobMetadata` (`contracts/src/BlobKZGVerifier.sol:77-111`), which accepts any 1 or 2 non-zero `BLOBHASH` values without enforcing any grammar, count-to-length relation, or upper bound on attestable size. The caller-supplied `proofHash` and `proofLength` are emitted only as telemetry in `Submitted` (`contracts/src/IntmaxRollup.sol:1545`), and `BlobKZGVerifierExt.blobMetadata(uint32 proofLength)` (`contracts/src/BlobKZGVerifier.sol:68-74, 113-132`) is never called by `IntmaxRollup`.

Because the map from `proofBytes` to `(blob0, blob1?, blobCount)` is injective and the Fiat-Shamir point evaluation at `0x0a` binds each blob hash to its committed polynomial, any submission outside the attestable canonical image can never pass `attestProofData`:

1. **Extra second blob (demonstrated with real `0x0a` precompile):** Blob 0 canonically encodes a short payload `P`, and the transaction attaches any second blob `h1`. Every attestation of `P` recomputes `(blobHash1 = 0, blobCount = 1)` and reverts with `SubmissionCommitmentMismatch` against the stored `(h0, h1, 2)`. No longer payload can match blob 0's length header.
2. **Non-canonical single blob:** A blob with non-zero bytes after the declared payload end, a non-zero top byte in any payload field element, or a header length inconsistent with its contents.
3. **Arbitrary/random blobs:** Any blob bytes not generated by `SimpleCoder`.
4. **Canonical but oversize two-blob payload (EIP-7825 gas cap):** `MAX_COMPACT_PROOF_BYTES_V2` (`contracts/lib/polygon-plonky2/mle/contracts/src/generated/MleWhirV2.sol:46`) equals `TWO_BLOB_CAPACITY` (253,921 bytes). Because `attestProofData` verifies both blobs in one transaction with no split-attestation path, attesting a canonical 253,921-byte payload requires **18,898,074 total gas** (4,087,732 EIP-2028 calldata intrinsic + 14,810,342 execution gas with a mocked free `0x0a` precompile), exceeding EIP-7825's 16,777,216 (`2^24`) per-transaction cap by more than 2.12 million gas. Adding the real `0x0a` precompile's 50,000 gas per blob makes the shortfall larger still. Unlike variants 1–3, this payload is fully canonical, so grammar or blob-count checks alone do not stop it.

For any such submission:

- `finalize` returns `false` at `contracts/src/IntmaxRollup.sol:1607-1611`, stalling finalization of this batch and every batch posted after it.
- `fraudProof` before block `submittedAtBlock + 3600` returns `false` at `contracts/src/IntmaxRollup.sol:2120-2122` (even when the underlying proof bytes would be classified `MLE_INVALID` by the verifier).
- After 3,600 Ethereum blocks, `fraudProof(id, ..., "")` enters the timeout branch (`contracts/src/IntmaxRollup.sol:1696-1705`) and calls `_truncateSubmissions(id, msg.sender, false)`, which decrements `posted`, rolls back the submission and all later submissions, and returns at `contracts/src/IntmaxRollup.sol:2242` with zero forfeiture. The producer calls `withdrawBond` (`contracts/src/IntmaxRollup.sol:1762-1771`) or directly reuses the untouched bond for the next cycle.

**Reproducing the PoC:**

Run from `contracts/`:

```bash
forge test --offline --match-path test/fraud-evasion-unattestable-blob-layout.t.sol -vv
```

Verified Forge output (Solc 0.8.29):

```text
Ran 3 tests for test/fraud-evasion-unattestable-blob-layout.t.sol:FraudEvasionUnattestableBlobLayoutTest
[PASS] test_oversizeCanonicalTwoBlobAttestationExceedsEip7825() (gas: 726599401)
Logs:
  calldata bytes: 254308
  intrinsic (EIP-2028): 4087732
  execution budget under EIP-7825: 12689484
  execution gas (uncapped): 14810342
  total tx gas: 18898074

[PASS] test_realKzg_control_canonicalPostIsConvicted() (gas: 5160551)
[PASS] test_realKzg_extraBlob_twoCycles_over24h_zeroForfeit() (gas: 10127481)
Suite result: ok. 3 passed; 0 failed; 0 skipped; finished in 2.88s (6.26s CPU time)

Ran 1 test suite in 2.88s (2.88s CPU time): 3 tests passed, 0 failed, 0 skipped (3 total tests)
```

- `test_realKzg_control_canonicalPostIsConvicted`: canonical one-blob post of the golden vector is attested by the real `0x0a` precompile and convicted (`bond` drops to `0`).
- `test_realKzg_extraBlob_twoCycles_over24h_zeroForfeit`: the same golden blob plus one extra blob runs for two consecutive cycles (> 7,200 L1 blocks, ~24 hours). Each cycle reverts `SubmissionCommitmentMismatch` on attestation with the real `0x0a` precompile, returns `false` for both `fraudProof` and `finalize`, clears on timeout with zero credits to reporter or treasury, reuses the untouched bond with no top-up on cycle 2, and ends with the producer withdrawing the full `BASE + POST`.
- `test_oversizeCanonicalTwoBlobAttestationExceedsEip7825`: a canonical 253,921-byte two-blob post fails attestation inside the EIP-7825 execution budget (`16,777,216 - 4,087,732 = 12,689,484` gas) so `fraudProof` returns `false`, yet the exact same bytes succeed when called uncapped (14,810,342 execution gas, 18,898,074 total).

Note: `IntmaxRollup.fraudProof` also emits `FraudConfirmed` on timeout removal (`contracts/src/IntmaxRollup.sol:1704`), and posting a junk sub-block with non-empty `keyIds` for a channel interacts with close-funding materialization for the duration of the stall.

# When

This vulnerability holds on the unmodified `IntmaxRollup` and `BlobKZGVerifierExt` deployments whenever:

- A producer posts a batch whose EIP-4844 blob tuple lies outside the canonical `SimpleCoder` image (e.g., extra second blob, non-canonical padding/top byte/header, or arbitrary blob data), **or**
- A producer posts a canonical two-blob payload large enough that single-transaction `attestProofData` exceeds Ethereum's EIP-7825 per-transaction gas cap of 16,777,216 gas (such as `TWO_BLOB_CAPACITY = 253,921` bytes).

# Who

Any malicious or compromised allow-listed block producer (`isBlockProducer[attacker] == true` or `blockProducerAdmin`, checked at `contracts/src/IntmaxRollup.sol:1105`) can execute the attack using only L1 transaction gas and a temporary, fully recoverable bond lock (`baseStake + postStake`, 0.101 ETH at defaults). The only on-chain response is for the deployer or `blockProducerAdmin` to revoke the producer via `setBlockProducer(attacker, false)` (`contracts/src/IntmaxRollup.sol:889-895`), which prevents future cycles but cannot clear an in-progress 12-hour stall early because no emergency removal path exists.

# Recommendation

1. **Forfeit on unattested timeout (closes all variants, including canonical oversize payloads):** Honest data can always be attested by anyone, including the producer itself. Record whether a submission has been attested (or enforce an attestation deadline strictly shorter than `FINALIZE_DEADLINE_BLOCKS`). If timeout removal truncates a submission that was never attested, forfeit at least `postStake` (and optionally `baseStake`) rather than treating it as a no-fault timeout.
2. **Validate blob count and bound proof length at posting time:** Call `kzgVerifier.blobMetadata(proofLength)` (`contracts/src/BlobKZGVerifier.sol:68-74`) during `_submit`, bind `proofLength` in the commitment if appropriate, and cap `proofLength` below the size whose single-transaction attestation fits comfortably inside EIP-7825's 16,777,216 gas cap (the contract comment at `contracts/src/IntmaxRollup.sol:693` notes wire-v3 compact proofs are ~130 KB, well below `TWO_BLOB_CAPACITY = 253,921`). Note that these checks close variants 1 and 4 only; non-canonical blob contents (variants 2 and 3) still require Recommendation 1 or 3.
3. **Make non-canonical blob layouts directly convictable:** Add a fraud path accepting a standard KZG opening of a posted blob at a root of unity `ω^i` that exposes a single violating field element (a non-zero top byte, non-zero trailing element past the declared header length, or a header length whose `_blobCount` disagrees with the stored `blobCount`).
4. **Support split attestation (if two-blob proofs near capacity must remain valid):** If payloads approaching `TWO_BLOB_CAPACITY` are ever required in production, verify each blob in a separate bounded-gas transaction so attestation fits within EIP-7825.
5. **Pair with the `MLE_PI_MISMATCH` fix:** Fixing unattestable DA closes the pre-verdict evasion route; closing the valid-proof replay (`MLE_PI_MISMATCH`) route is also required so that every unfinalizable batch is convictable before timeout.
