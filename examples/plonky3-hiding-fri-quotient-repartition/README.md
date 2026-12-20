# Severity

High

# Kind of Vulnerability

Soundness

# User story

INTMAX3 relies on off-chain Plonky3 STARK proofs checked by co-signers to ensure that channel transfers preserve balances and that sender authorizations (`hash_sig`) come from the rightful key holder. Because the verifier never checks how wide each quotient polynomial matrix is inside the Merkle commitment, an attacker can pack many extra polynomials into a single pre-committed buffer and choose which slices to open only after seeing the verifier's random challenge. This weakens the security of every production Regev STARK proof from the intended ~100 bits down to ~77–79 bits under the 64 MB HTTP proof cap (and ~49.5–63 bits where proof size is uncapped), letting a well-resourced attacker forge transfer or signature proofs that honest co-signers accept and steal channel funds.

# Eligibility

This vulnerability directly affects INTMAX3's live production Plonky3 STARK verifier stack (`regev_plonky3::stark::verify_batch` with `zk_config()`), called by `verify_channel_tx_decrypted`, `verify_channel_update_decrypted`, `verify_balance_refresh`, `verify_withdraw_claim`, and `verify_hash_sig`. It is a concrete soundness bug that weakens proof security significantly below the ~100-bit Regev STARK design target. Moreover, INTMAX already patched the vendored `vendor/p3-fri-0.5.3/src/verifier.rs` and `vendor/p3-merkle-tree-0.5.3/src/{hiding_mmcs.rs,mmcs.rs}` files in commit `84a309b` to bind MMCS openings to declared dimensions and salts to `SALT_ELEMS`, but left matrix widths and random-codeword counts unchecked. It is not covered by the known issues list (`KI-01`–`KI-14`; `KI-04` concerns `N > 2` arity schedule binding, whereas production uses `N = 2`).

# Vulnerability

Every production Regev STARK (`ChannelTxDecrypted`, `ChannelUpdateDecrypted`, `BalanceRefresh`, `WithdrawClaim`, and `Poseidon2HashSigAir`) uses `regev_plonky3::config::zk_config()` (`HidingFriPcs` over `MerkleTreeHidingMmcs` over `MerkleTreeMmcs`) with `is_zk = 1`, `num_random_codewords = 4`, `SALT_ELEMS = 4`, and max constraint degree 3, which splits the quotient polynomial into `n_chunks = 8` matrices of identical height committed together in a single `commitments.quotient_chunks` Merkle commitment (honest total width: `8 * (4 + 4 + 4) = 96` BabyBear columns per leaf row, including 4 salt columns per matrix).

This vulnerability applies whenever a Plonky3 STARK proof is verified via the vendored `p3-fri 0.5.3` / `p3-merkle-tree 0.5.3` stack with `is_zk = 1` and multiple matrices of the same height in a commitment batch. Three missing checks across the vendored PCS/MMCS boundary completely break matrix-boundary binding for `commitments.quotient_chunks`:

1. **`HidingFriPcs::verify` omits `rand_point.len() == self.num_random_codewords`** (`vendor/p3-fri-0.5.3/src/hiding_pcs.rs:427-446`): The verifier unpacks `opened_values_for_rand_cws` from the untrusted proof and runs `point.1.extend(rand_point)` (line 442) without verifying that each matrix carries exactly `self.num_random_codewords` (4) random-codeword openings. This lets the prover pick an arbitrary per-chunk random-codeword width `L_j` *after* the out-of-domain point `zeta` is sampled. (The line range reflects this repo's `hiding_pcs.rs` with the prover-only `poc-qc-rand-lens` hook present.)
2. **`open_input` passes `width: 0` to MMCS** (`vendor/p3-fri-0.5.3/src/verifier.rs:512-516, 527-534, 561`): `batch_dims` is built with `Dimensions { width: 0, height }` (`// TODO: MMCS doesn't really need width; we put 0 for now.`), so `input_mmcs.verify_batch` never receives the expected matrix widths, and `open_input` zips `mat_opening` against the prover-extended `ps_at_z` (length `4 + rand_lens[j]`).
3. **`MerkleTreeHidingMmcs::verify_batch` and `MerkleTreeMmcs::verify_batch` hash same-height matrices via unframed flat concatenation without width checks** (`vendor/p3-merkle-tree-0.5.3/src/hiding_mmcs.rs:154-169`, `vendor/p3-merkle-tree-0.5.3/src/mmcs.rs:374-378`): Although `MerkleTreeHidingMmcs::verify_batch` enforces `salt.len() == SALT_ELEMS` (4, line 157), neither layer checks `opened_values[i].len()` against `dimensions[i].width`. All 8 quotient-chunk matrices at the same height are concatenated as `opened_values[0] || salt[0] || ... || opened_values[7] || salt[7]` and hashed as one unframed stream via `ZkFieldHash = SerializingHasher<PaddingFreeSponge<KeccakF, 25, 17, 4>>` (`vendor/regev-plonky3-5495eda/src/config.rs:83-84`).

Because `commitments.quotient_chunks` is committed *before* `zeta` is sampled while `opened_values.quotient_chunks`, `opened_values_for_rand_cws`, and query openings/salts are supplied *after* `zeta` is sampled, a single Merkle root `C_q` committing a flat stream of `M` constant (degree-0) polynomials can be validly opened to any of $\binom{M - 57}{7}$ distinct 8-chunk quotient tuples by sliding the chunk boundaries via `rand_lens[0..7]`. In addition, because `ZkFieldHash` wraps `PaddingFreeSponge<KeccakF, 25, 17, 4>` (`p3-symmetric 0.5.3`, affected by `GHSA-3g92-f9ch-qjcm`), unchecked `rand_point.len()` also exposes variable-length trailing-zero/sponge-state leaf collisions on commitments such as `commitments.random` (12 BabyBear elements = 6 `u64`s, below the sponge rate of 17).

# Exploit

Any unprivileged attacker who can submit a Regev STARK proof (`channelTxZKP`, `channelUpdateZKP`, `hash_sig`, `BalanceRefresh`, or `WithdrawClaim`) to co-signers or relays can run this attack without secret keys or privileged access:

1. **Choose a false statement** for any co-signer-verified Plonky3 STARK (e.g., forging a `Poseidon2HashSigAir` sender authorization without `sk_b`, or forging a `ChannelTxDecrypted` / `ChannelUpdateDecrypted` proof that violates balance conservation).
2. **Commit main/permutation traces** (arbitrary, unsatisfying witness) and absorb `alpha`.
3. **Commit a wide flat stream for `commitments.quotient_chunks`**: Instead of 8 matrices of width `4 + 4` (+ 4 salt), commit a single flat stream of `M` constant (degree-0) BabyBear polynomials per leaf row. Because each column is constant, its LDE is identical across all rows, computing the Merkle cap `C_q` is cheap, and any 4-column slice forms a valid low-degree polynomial on all 8 identical `randomized_quotient_chunks_domains`.
4. **Observe `zeta` and compute the target quotient**: After receiving `zeta` in $\mathbb{F}_{p^4}$ ($|\mathbb{F}_{p^4}| \approx 2^{123.6}$), compute $T = \text{folded\_constraints}(\zeta) \cdot Z_H(\zeta)^{-1}$ and the 8 Lagrange weights $zp_0(\zeta), \dots, zp_7(\zeta)$.
5. **Solve 7-sum over the 7 free chunk offsets**: Fixing `o_0 = 0`, pick offsets $o_1 < \dots < o_7$ (via `rand_lens[0..6]`, setting `rand_lens[7]` so the total length equals `M`) such that $\sum_{j=1}^{7} zp_j(\zeta) \cdot Q_{o_j}(\zeta) = T - zp_0(\zeta) \cdot Q_0(\zeta)$:
   - Under the 64 MB HTTP API cap ($M = 200{,}000$, 7 disjoint intervals of $S \approx 2^{14.8}$), grinding `commitments.random` (12 columns) across `zeta` trials and running 7-sum meet-in-the-middle costs $p^4 / S^3 \approx 2^{79.2}$ work (or $\sim 2^{76.8}$ over all $\binom{M - 57}{7} \approx 2^{110.97}$ ordered tuples), ~21–23 bits below the ~100-bit target.
   - Without a proof-size cap (direct Rust verifier calls such as `verify_hash_sig` and `verify_channel_tx_decrypted` enforce no `proof_bytes.len()` limit), 4-list Wagner's generalized birthday algorithm ($|L_1| = |L_2| = |L_3| = S^2$, $|L_4| = S$) solves on the first `zeta` in $\sim 2^{63}$ work at $S = 2^{21}$ (~2.5 GB proof), or $\sim 2^{49.5}$ work when balancing $b_1 = 2 \log_2 S$ at $S = 2^{24.73}$ (~32 GB proof), ~37–50 bits below the ~100-bit target.
6. **Generate the FRI opening and submit**: Because every column in the committed stream is a constant (degree-0) polynomial, `HidingFriPcs::open` and FRI verification pass with probability 1, and unmodified `verify_batch` accepts the forged proof.

# Reproduction

INTMAX3's Plonky3 STARK verifiers run off-chain in Rust rather than in L1 Solidity contracts. The included PoC (`examples/plonky3-hiding-fri-quotient-repartition/main.rs`) enables a strictly prover-only feature-gated hook (`poc-p3-qc-rand-lens` → `regev_plonky3/poc-qc-rand-lens` → `p3-fri/poc-qc-rand-lens`, declared in `Cargo.toml:230, 270-273`; zero verifier changes and completely compiled out when the feature is disabled). It demonstrates that unmodified `verify_hash_sig(RegevSecurityLevel::Production, ...)` accepts:

- an oversized 1,024-column `commitments.quotient_chunks` stream (`10.7x` wider than honest 96 columns) with `rand_lens = [17, 0, 128, 3, 250, 9, 64, 489]` → `Ok(())`
- zero random codewords `rand_lens = [0, 0, 0, 0, 0, 0, 0, 0]` (`64` columns) → `Ok(())`
- shifted boundaries at honest total width 96 with `rand_lens = [7, 2, 8, 0, 6, 3, 5, 1]` → `Ok(())`
- negative sanity check: incrementing `quotient_chunks[0][0]` by `Challenge::ONE` is rejected (`Err(...)`).

Run the PoC from the repository root:

```bash
cargo run --release --features poc-p3-qc-rand-lens --example plonky3-hiding-fri-quotient-repartition
```

Verified output (exact serialized byte sizes vary slightly between runs due to CSPRNG-seeded hiding salts/masks and postcard varint encoding):

```text
PASS [oversized-1024-col-shifted]: verify_hash_sig(Production) returned Ok(()) | proof=345276B | rand_lens=[17, 0, 128, 3, 250, 9, 64, 489] | total_qc_cols=1024 (honest=96)
PASS [zero-rand-codewords]: verify_hash_sig(Production) returned Ok(()) | proof=140950B | rand_lens=[0, 0, 0, 0, 0, 0, 0, 0] | total_qc_cols=64 (honest=96)
PASS [same-96-col-shifted-boundaries]: verify_hash_sig(Production) returned Ok(()) | proof=148074B | rand_lens=[7, 2, 8, 0, 6, 3, 5, 1] | total_qc_cols=96 (honest=96)
SANITY OK: verify_hash_sig(Production) rejected tampered quotient evaluation
```

# Fix

1. In `vendor/p3-fri-0.5.3/src/hiding_pcs.rs` (`HidingFriPcs::verify`), validate that every `rand_point.len() == self.num_random_codewords` (or `0` for preprocessed trace commitments when preprocessing is enabled), returning `Err(FriError::InvalidProofShape)` otherwise.
2. In `vendor/p3-fri-0.5.3/src/verifier.rs` (`open_input`), populate `Dimensions { width, height }` with the exact expected matrix width (`mat_points_and_values[0].1.len()`, also verifying that all points for a matrix share the same length) instead of `width: 0`.
3. In `vendor/p3-merkle-tree-0.5.3/src/mmcs.rs` (`MerkleTreeMmcs::verify_batch`) and `vendor/p3-merkle-tree-0.5.3/src/hiding_mmcs.rs` (`MerkleTreeHidingMmcs::verify_batch`), enforce `opened_values[i].len() == dimensions[i].width` (plus `SALT_ELEMS` in `MerkleTreeHidingMmcs`) and return `Err(MerkleTreeError::WrongWidth)` on mismatch. This also prevents variable-length `PaddingFreeSponge` collisions across MMCS leaves by fixing every matrix's leaf width.
