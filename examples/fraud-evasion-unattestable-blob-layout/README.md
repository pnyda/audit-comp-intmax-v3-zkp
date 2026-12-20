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

# Vulnerability

In `doc/design_spec.md` (N07, N12, N14, N15), the producer bond deters malicious posting because proven fraud forfeits the offender's `baseStake` plus `postStake` for each truncated post of the offender (90% to the reporter, 10% to `fraudTreasury`, per `FRAUD_REWARD_PERCENT = 90` at `contracts/src/IntmaxRollup.sol:673, 2246-2251`; any other truncated submitter also forfeits `postStake` per removed post, credited 100% to `fraudTreasury` at `contracts/src/IntmaxRollup.sol:2231-2235, 2247`), whereas timeout removal after `FINALIZE_DEADLINE_BLOCKS = 3600` Ethereum blocks (`contracts/src/IntmaxRollup.sol:705`) forfeits nothing. That deterrent holds only if every unfinalizable batch can be convicted by `fraudProof` before its deadline.

Both `finalize` (`contracts/src/IntmaxRollup.sol:1607-1611`) and `_verifyFraud` precondition 1 (`contracts/src/IntmaxRollup.sol:2120-2122`) require `kzgVerifier.isProofDataAttested(...)` to return `true` for the exact candidate `proofBytes` before verification or conviction can run. Attestation occurs in `BlobKZGVerifierExt.attestProofData` (`contracts/src/BlobKZGVerifier.sol:171-207`) via `_verifyAndCommit` (`contracts/src/BlobKZGVerifier.sol:219-240`), which accepts only the image of the canonical Alloy `SimpleCoder` encoder (`_fillSimpleCoderBlob` at `contracts/src/BlobKZGVerifier.sol:297-328` and `_blobCount` at `contracts/src/BlobKZGVerifier.sol:443-448`):

- Blob 0's first field element encodes `0x00 || uint64_be(proofBytes.length) || 23 zero bytes` (`shl(184, proofBytes.length)` at `contracts/src/BlobKZGVerifier.sol:305`).
- Each subsequent field element is `0x00 || 31 payload bytes`, with zero padding after the payload end.
- `_blobCount(len)` returns `1` if `len <= ONE_BLOB_CAPACITY` (126,945 bytes) and `2` if `len <= TWO_BLOB_CAPACITY` (253,921 bytes).
- The reopened commitment is `keccak256(abi.encode(PROOF_DA_DOMAIN, blobHash0, blobHash1, blobCount, stateRoot, submittedAtBlock, submissionId))` (`contracts/src/BlobKZGVerifier.sol:450-469`) and must equal the stored submission commitment (`contracts/src/BlobKZGVerifier.sol:192`).

At posting time, however, `_postBlockAndSubmit` (`contracts/src/IntmaxRollup.sol:1096-1113`) calls `_submit` (`contracts/src/IntmaxRollup.sol:1531-1546`), which calls `kzgVerifier.postCommitment` → `_postedBlobMetadata` (`contracts/src/BlobKZGVerifier.sol:77-111`). `_postedBlobMetadata` accepts any 1 or 2 non-zero `BLOBHASH` values without enforcing any grammar, count-to-length relation, or upper bound on attestable size. Caller-supplied `proofHash` and `proofLength` are emitted only as telemetry in `Submitted` (`contracts/src/IntmaxRollup.sol:1545`), and `BlobKZGVerifierExt.blobMetadata(uint32 proofLength)` (`contracts/src/BlobKZGVerifier.sol:68-74, 113-132`) is never called by `IntmaxRollup`.

Because the map from `proofBytes` to `(blob0, blob1?, blobCount)` is injective (the header encodes `proofBytes.length` and payload field elements encode `proofBytes` losslessly) and the Fiat-Shamir point evaluation at `0x0a` (`z = uint256(sha256(CHALLENGE_PREFIX || blob || commitment)) % BLS_MODULUS`, `contracts/src/BlobKZGVerifier.sol:263-295`) binds each blob hash to its committed polynomial via KZG evaluation binding, no submission outside the attestable canonical image can pass `attestProofData`:

1. **Extra second blob (demonstrated with real `0x0a` precompile):** Blob 0 canonically encodes a short payload `P`, and the transaction attaches any second blob `h1`. Every attestation of `P` recomputes `(blobHash1 = 0, blobCount = 1)` and reverts with `SubmissionCommitmentMismatch` against the stored `(h0, h1, 2)`. No longer payload can match blob 0's length header.
2. **Non-canonical single blob:** A blob with non-zero bytes after the declared payload end, a non-zero top byte in any payload field element, or a header length inconsistent with its contents.
3. **Arbitrary/random blobs:** Any blob bytes not generated by `SimpleCoder`.
4. **Canonical but oversize two-blob payload (EIP-7825 gas cap):** `MAX_COMPACT_PROOF_BYTES_V2` (`contracts/lib/polygon-plonky2/mle/contracts/src/generated/MleWhirV2.sol:46`) equals `TWO_BLOB_CAPACITY` (253,921 bytes). Because `attestProofData` verifies both blobs in one transaction with no split-attestation path, attesting a canonical 253,921-byte payload requires **18,898,074 total gas** (4,087,732 EIP-2028 calldata intrinsic + 14,810,342 execution gas with a mocked free `0x0a` precompile), exceeding EIP-7825's 16,777,216 (`2^24`) per-transaction cap by 2,120,858 gas. Adding the real `0x0a` precompile's 50,000 gas per blob (`POINT_EVALUATION_GAS`, `contracts/src/BlobKZGVerifier.sol:36`) makes the shortfall larger still. Unlike variants 1–3, this payload is fully canonical, so grammar or blob-count checks alone do not stop it.

For any such submission:

- `finalize` returns `false` at `contracts/src/IntmaxRollup.sol:1607-1611`, stalling finalization of this batch and every batch posted after it.
- `fraudProof` through block `submittedAtBlock + 3600` (`block.number > uint256(sub.submittedAtBlock) + FINALIZE_DEADLINE_BLOCKS` at `contracts/src/IntmaxRollup.sol:1696`) returns `false` at `contracts/src/IntmaxRollup.sol:2120-2122`, even when the underlying proof bytes would be classified `MLE_INVALID` by the verifier.
- Once `block.number > submittedAtBlock + 3600` (starting at `submittedAtBlock + 3601`), `fraudProof(id, ..., "")` skips `_verifyFraud` and enters the timeout branch (`contracts/src/IntmaxRollup.sol:1696-1705`). Even if non-empty `proofBytes` are supplied after the deadline, `_verifyFraud` returns `false` and the same branch runs `_truncateSubmissions(id, msg.sender, false)`, which decrements `posted`, rolls back the submission and all later submissions, emits `FraudConfirmed` (`contracts/src/IntmaxRollup.sol:1704`), and returns at `contracts/src/IntmaxRollup.sol:2242` with zero forfeiture.

Note that this issue is distinct from the valid-proof replay (`MLE_PI_MISMATCH`) route: no valid proof is required, and the MLE verifier verdict is never reached. Additionally, each timeout removal emits `FraudConfirmed` (`contracts/src/IntmaxRollup.sol:1704`), and if a junk sub-block names a target channel with a nonzero entry in `keyIds` (checked via `_hasSigner` at `contracts/src/IntmaxRollup.sol:1182`) while `exitMaterializer != address(0)`, `recordPost` is called for that channel, delaying its close materialization for the duration of the stall.

# Exploit

**Prerequisites:** Any malicious or compromised allow-listed block producer (`isBlockProducer[attacker] == true` or `blockProducerAdmin`, checked at `contracts/src/IntmaxRollup.sol:1105`) with L1 transaction gas and a temporary, fully recoverable bond (`baseStake + postStake`, 0.101 ETH at default PoC stakes). No cryptographic break or valid validity proof is needed.

1. **Build an unprovable batch:** Assemble a batch containing at least one invalid/unprovable sub-block (e.g., a bogus `txTreeRoot`, optionally carrying a nonzero `keyId` for a targeted channel if `exitMaterializer != address(0)`) and an arbitrary `stateRoot`.
2. **Post an unattestable blob layout:** Send a type-3 blob transaction calling `postBlockAndSubmitGuarded` (`contracts/src/IntmaxRollup.sol:1036-1049`; the PoC uses the local devnet-only `postBlockAndSubmit` at `contracts/src/IntmaxRollup.sol:1017-1029`, restricted to chain id `31337`) with `{value: baseStake + postStake}` on the first cycle and any of the four layouts above:
   - *Extra blob:* Blob 0 is the canonical `SimpleCoder` encoding of a short payload `P` (e.g., `"abc\n"`), and blob 1 is any non-zero blob hash `h1`. `_postedBlobMetadata` stores a commitment binding `(h0, h1, 2)`.
   - *Non-canonical single blob or random blob:* Blob 0 violates the `SimpleCoder` header, `0x00` top-byte, or zero-tail rules.
   - *Oversize canonical two-blob payload:* Two canonical blobs encoding a `TWO_BLOB_CAPACITY` (253,921-byte) payload whose single-transaction attestation exceeds EIP-7825's 16,777,216 gas cap.
3. **Finalization and conviction both stall:**
   - For the extra-blob layout, calling `attestProofData(id, P, sidecars)` reverts with `SubmissionCommitmentMismatch` (`contracts/src/BlobKZGVerifier.sol:192`) even against the real EIP-4844 `0x0a` precompile. No other `proofBytes` can reopen `(h0, h1, 2)` because blob 0's length header commits to a one-blob length.
   - For the oversize canonical layout, calling `attestProofData` fails inside EIP-7825's execution budget (`16,777,216 - 4,087,732 = 12,689,484` gas < `14,810,342` required execution gas even with a free `0x0a` precompile).
   - Consequently, `finalize` returns `false` (`contracts/src/IntmaxRollup.sol:1607-1611`) and `fraudProof` returns `false` (`contracts/src/IntmaxRollup.sol:2120-2122`) for the entire 3,600-block window. Honest batches posted after `id` cannot finalize either and pile up behind it.
4. **Clear via zero-penalty timeout:** At or after block `submittedAtBlock + 3601`, anyone (including the attacker, who can bundle the timeout removal and the next stall post back to back) calls `fraudProof(id, root, pis, "")`. `_truncateSubmissions(id, msg.sender, false)` rolls back the attacker's submission and every subsequent honest batch, decrements `posted`, emits `FraudConfirmed`, and returns at `contracts/src/IntmaxRollup.sol:2242` with zero credits to the reporter or `fraudTreasury`.
5. **Repeat or withdraw 100% of the bond:** The attacker's bond remains intact at `baseStake + postStake` with `posted == released`. The attacker can immediately start another 3,600-block stall with zero bond top-up (two back-to-back cycles exceed 7,200 L1 blocks, ~24 hours) or call `withdrawBond(baseStake + postStake)` (`contracts/src/IntmaxRollup.sol:1762-1771`) to recover the full deposit.

The only on-chain response is for the deployer or `blockProducerAdmin` to revoke the producer via `setBlockProducer(attacker, false)` (`contracts/src/IntmaxRollup.sol:889-895`), which prevents future cycles but cannot cut short an in-progress 12-hour stall because no emergency removal path exists.

# Reproduction

The Solidity PoC at `contracts/test/fraud-evasion-unattestable-blob-layout.t.sol` (symlinked from `examples/fraud-evasion-unattestable-blob-layout/fraud-evasion-unattestable-blob-layout.t.sol`) attacks unmodified `IntmaxRollup` and `BlobKZGVerifierExt` contracts.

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
Suite result: ok. 3 passed; 0 failed; 0 skipped; finished in 2.75s (5.96s CPU time)

Ran 1 test suite in 2.75s (2.75s CPU time): 3 tests passed, 0 failed, 0 skipped (3 total tests)
```

- `test_realKzg_control_canonicalPostIsConvicted`: canonical one-blob post of the golden vector (`SimpleCoder("abc\n")` from `contracts/test/BlobKzgPairing.t.sol:259-265`) is attested by the real `0x0a` precompile and convicted (`bond` drops to `0`).
- `test_realKzg_extraBlob_twoCycles_over24h_zeroForfeit`: the same golden blob plus a programmatically generated second blob runs for two consecutive cycles (> 7,200 L1 blocks, ~24 hours). Each cycle reverts `SubmissionCommitmentMismatch` on attestation with the real `0x0a` precompile, returns `false` for both `fraudProof` and `finalize`, clears at `submittedAtBlock + 3601` with zero credits to reporter or treasury, reuses the untouched bond with no top-up on cycle 2, and ends with the producer withdrawing the full `BASE + POST`.
- `test_oversizeCanonicalTwoBlobAttestationExceedsEip7825`: a programmatically generated canonical 253,921-byte two-blob post fails attestation inside the EIP-7825 execution budget (`16,777,216 - 4,087,732 = 12,689,484` gas) so `fraudProof` returns `false`, yet the exact same bytes succeed when called uncapped (14,810,342 execution gas, 18,898,074 total). Here the `0x0a` precompile is mocked as free using Fiat-Shamir tuples from `FraudEvasionUnattestableBlobEvalHelper`; real precompile costs (50,000 gas per blob) make the total gas shortfall larger.

In all three tests, only the non-target MLE validity verifier is mocked (`MockPinnedMleVerifierV2` configured via `setFraudVerdict(0)` to classify every attested proof as `MLE_INVALID`).

# Fix

1. **Forfeit on unattested timeout (closes all variants, including canonical oversize payloads):** Honest data can always be attested by anyone, including the producer itself. Record whether a submission has been attested (or enforce an attestation deadline strictly shorter than `FINALIZE_DEADLINE_BLOCKS`). If timeout removal truncates a submission that was never attested, forfeit at least `postStake` (and optionally `baseStake`) rather than treating it as a no-fault timeout. (Note: `doc/design_spec.md` N14/N15 currently specify zero forfeiture on timeout, so this requires updating the spec.)
2. **Validate blob count and bound proof length at posting time:** Call `kzgVerifier.blobMetadata(proofLength)` (`contracts/src/BlobKZGVerifier.sol:68-74`) during `_submit`, bind `proofLength` in the commitment if appropriate, and cap `proofLength` below the size whose single-transaction attestation fits comfortably inside EIP-7825's 16,777,216 gas cap (the comment at `contracts/src/IntmaxRollup.sol:693` notes wire-v3 compact proofs are ~130 KB, well below `TWO_BLOB_CAPACITY = 253,921`). These checks close variants 1 and 4 only; non-canonical blob contents (variants 2 and 3) still require Fix 1, 3, or 4.
3. **Make non-canonical blob layouts directly convictable:** Add a fraud path accepting a standard KZG opening of a posted blob at a root of unity `ω^i` that exposes a single violating field element (a non-zero top byte, non-zero trailing element past the declared header length, or a header length whose `_blobCount` disagrees with the stored `blobCount`).
4. **Alternatively, attest at posting time or support split attestation:** Requiring posting to carry the proof bytes and sidecars and running `_verifyAndCommit` before `_chargeBond` eliminates unattestable posts at higher per-post gas cost. If payloads approaching `TWO_BLOB_CAPACITY` must remain valid, support split attestation verifying each blob in a separate bounded-gas transaction so attestation fits within EIP-7825.
5. **Pair with the `MLE_PI_MISMATCH` fix:** Closing unattestable DA eliminates the pre-verdict evasion route; closing the valid-proof replay (`MLE_PI_MISMATCH`) route is also required so that every unfinalizable batch is convictable before timeout.
