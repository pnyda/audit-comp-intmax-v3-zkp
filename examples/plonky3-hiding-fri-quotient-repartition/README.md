# Severity

High

# Kind of Vulnerability

Soundness

# User story

INTMAX3 relies on off-chain Plonky3 STARK proofs checked by co-signers to ensure that channel transfers preserve balances and that sender authorizations (`hash_sig`) come from the rightful key holder. Because the verifier never checks how wide each quotient polynomial matrix is inside the Merkle commitment, an attacker can pack many extra polynomials into a single pre-committed buffer and choose which slices to open only after seeing the verifier's random challenge. This weakens the security of every production Regev STARK proof from the intended ~100 bits down to ~77–79 bits under the 64 MB HTTP proof cap (and ~49.5–63 bits where proof size is uncapped), letting a well-resourced attacker forge transfer or signature proofs that honest co-signers accept and steal channel funds.

# Eligibility

This vulnerability directly affects INTMAX3's live production Plonky3 STARK verifier stack (`regev_plonky3::stark::verify_batch` with `zk_config()`), called by `verify_channel_tx_decrypted`, `verify_channel_update_decrypted`, `verify_balance_refresh`, `verify_withdraw_claim`, and `verify_hash_sig`. It is a concrete soundness bug that weakens proof security significantly below the ~100-bit Regev STARK design target. Moreover, INTMAX already patched the vendored `vendor/p3-fri-0.5.3/src/verifier.rs` and `vendor/p3-merkle-tree-0.5.3/src/{hiding_mmcs.rs,mmcs.rs}` files in commit `84a309b` to bind MMCS openings to declared dimensions and salts to `SALT_ELEMS`, but left matrix widths and random-codeword counts unchecked. It is not covered by the known issues list (`KI-01`–`KI-14`; `KI-04` concerns `N > 2` arity schedule binding, whereas production uses `N = 2`).

# What

Every production Regev STARK (`ChannelTxDecrypted`, `ChannelUpdateDecrypted`, `BalanceRefresh`, `WithdrawClaim`, and `Poseidon2HashSigAir`) has max constraint degree 3 with `is_zk = 1`, which splits the quotient polynomial into `n_chunks = 8` matrices of identical height committed together in `commitments.quotient_chunks`. Three missing checks across the vendored Plonky3 0.5.3 PCS/MMCS boundary break matrix-boundary binding for that commitment:

1. **`HidingFriPcs::verify` omits `rand_point.len() == self.num_random_codewords`** (`vendor/p3-fri-0.5.3/src/hiding_pcs.rs:372-392`): The verifier unpacks `opened_values_for_rand_cws` from the untrusted proof and runs `point.1.extend(rand_point)` without verifying that each matrix carries exactly `self.num_random_codewords` (4) random-codeword openings. This lets the prover pick an arbitrary per-chunk random-codeword width `L_j` *after* the out-of-domain point `zeta` is sampled.
2. **`open_input` passes `width: 0` to MMCS** (`vendor/p3-fri-0.5.3/src/verifier.rs:512-516`): `batch_dims` is built with `Dimensions { width: 0, height }` (`// TODO: MMCS doesn't really need width; we put 0 for now.`), so `input_mmcs.verify_batch` never receives the expected matrix widths.
3. **`MerkleTreeMmcs::verify_batch` hashes same-height matrices via unframed flat concatenation without width checks** (`vendor/p3-merkle-tree-0.5.3/src/hiding_mmcs.rs:154-169`, `vendor/p3-merkle-tree-0.5.3/src/mmcs.rs:374-378`): Although `MerkleTreeHidingMmcs::verify_batch` enforces `salt.len() == SALT_ELEMS` (4), neither layer checks `opened_values[i].len()`. All 8 quotient-chunk matrices at the same height are concatenated as `opened_values[0] || salt[0] || ... || opened_values[7] || salt[7]` and hashed as one unframed stream via `PaddingFreeSponge<KeccakF, 25, 17, 4>`.

Because `commitments.quotient_chunks` is committed *before* `zeta` is sampled while `opened_values.quotient_chunks`, `opened_values_for_rand_cws`, and query openings/salts are supplied *after* `zeta` is sampled, a single Merkle root `C_q` committing a flat stream of `M` constant (degree-0) polynomials can be validly opened to any of $\binom{M - 57}{7}$ distinct 8-chunk quotient tuples by sliding the chunk boundaries via `rand_lens[0..7]`. (In addition, because `ZkFieldHash` uses `PaddingFreeSponge<KeccakF, 25, 17, 4>`, unchecked `rand_point.len()` exposes variable-length sponge-state/trailing-zero leaf collisions on commitments such as `commitments.random`.)

With 7 free offsets (`o_0 = 0` fixed) chosen to satisfy $\sum_{j=1}^{7} zp_j(\zeta) \cdot Q_{o_j}(\zeta) = T - zp_0(\zeta) \cdot Q_0(\zeta)$:

- Under the 64 MB HTTP API cap ($M = 200{,}000$, 7 disjoint intervals of $S \approx 2^{14.8}$), grinding `commitments.random` and solving 7-sum meet-in-the-middle costs $p^4 / S^3 \approx 2^{79.2}$ work (or $\sim 2^{76.8}$ over all $\binom{M - 57}{7} \approx 2^{110.9}$ ordered tuples), ~21–23 bits below the ~100-bit target.
- Without a proof-size cap (direct Rust verifier calls impose no `proof_bytes.len()` check), 4-list Wagner's generalized birthday algorithm solves on the first `zeta` in $\sim 2^{63}$ work at $S = 2^{21}$ (~2.5 GB proof) or $\sim 2^{49.5}$ work at $S = 2^{24.73}$ (~32 GB proof), ~37–50 bits below the ~100-bit target.

The Rust PoC (`examples/plonky3-hiding-fri-quotient-repartition/main.rs`) enables a strictly prover-only feature-gated hook (`poc-p3-qc-rand-lens` → `regev_plonky3/poc-qc-rand-lens` → `p3-fri/poc-qc-rand-lens`; zero verifier changes, completely compiled out when the feature is disabled) and demonstrates that unmodified `verify_hash_sig(RegevSecurityLevel::Production, ...)` accepts:

- an oversized 1,024-column `commitments.quotient_chunks` stream (`10.7x` wider than honest 96 columns) with `rand_lens = [17, 0, 128, 3, 250, 9, 64, 489]` (`345,477 B`) → `Ok(())`
- zero random codewords `rand_lens = [0, 0, 0, 0, 0, 0, 0, 0]` (`64` columns, `140,887 B`) → `Ok(())`
- shifted boundaries at honest total width 96 with `rand_lens = [7, 2, 8, 0, 6, 3, 5, 1]` (`148,267 B`) → `Ok(())`
- negative sanity check: mutating `quotient_chunks[0][0]` by `+1` is rejected (`Err(...)`).

Run the PoC with:

```bash
cargo run --release --features poc-p3-qc-rand-lens --example plonky3-hiding-fri-quotient-repartition
```

# When

This vulnerability holds whenever a Plonky3 STARK proof is verified via the vendored `p3-fri 0.5.3` / `p3-merkle-tree 0.5.3` stack (`HidingFriPcs` over `MerkleTreeHidingMmcs` over `MerkleTreeMmcs`) with `is_zk = 1` and multiple matrices of the same height in a commitment batch — which is true for every production Regev STARK (`ChannelTxDecrypted`, `ChannelUpdateDecrypted`, `BalanceRefresh`, `WithdrawClaim`, and `Poseidon2HashSigAir`).

# Who

Any unprivileged attacker who can submit a Regev STARK proof (`channelTxZKP`, `channelUpdateZKP`, `hash_sig`, `BalanceRefresh`, or `WithdrawClaim`) to co-signers or relays. No secret keys or privileged access are required.

# Recommendation

1. In `vendor/p3-fri-0.5.3/src/hiding_pcs.rs` (`HidingFriPcs::verify`), validate that every `rand_point.len() == self.num_random_codewords` (or `0` for preprocessed trace commitments when preprocessing is enabled), returning `Err(FriError::InvalidProofShape)` otherwise.
2. In `vendor/p3-fri-0.5.3/src/verifier.rs` (`open_input`), populate `Dimensions { width, height }` with the exact expected matrix width (`mat_points_and_values[0].1.len()`, also verifying that all points for a matrix share the same length) instead of `width: 0`.
3. In `vendor/p3-merkle-tree-0.5.3/src/mmcs.rs` (`MerkleTreeMmcs::verify_batch`) and `vendor/p3-merkle-tree-0.5.3/src/hiding_mmcs.rs` (`MerkleTreeHidingMmcs::verify_batch`), enforce `opened_values[i].len() == dimensions[i].width` (plus `SALT_ELEMS` in `MerkleTreeHidingMmcs`) and return `Err(MerkleTreeError::WrongWidth)` on mismatch. This also prevents variable-length `PaddingFreeSponge` collisions across MMCS leaves by fixing every matrix's leaf width.
