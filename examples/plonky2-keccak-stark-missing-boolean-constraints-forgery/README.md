# Severity

Critical

# Kind of Vulnerability

Soundness

# User story

Anyone can steal 100% of the ETH and ERC-20 tokens deposited by users in the INTMAX3 L1 rollup contract (`IntmaxRollup.sol`), without holding any user keys, channel membership, or special privileges.

INTMAX3 relies on Keccak-256 zero-knowledge proofs inside its L2 circuits to prove that a withdrawal batch (or a block state transition or channel close) is authentic. Because the Keccak-256 proof checker fails to ensure that internal "bit" values are actually `0` or `1`, an attacker can use arbitrary numbers instead of bits to make the proof system certify a completely fake Keccak-256 hash output. In a single transaction, an unprivileged attacker can submit a valid proof claiming that the entire rollup escrow belongs to them, have the unmodified L1 verifier accept it, and withdraw every user's funds.

# Eligibility

This vulnerability is eligible as a **Critical Soundness** flaw that directly causes an invalid-state override on L1:

- It breaks the pinned production dependency `plonky2_keccak` (`https://github.com/InternetMaximalism/plonky2_keccak`, `branch = "wasm-main"`, pinned in `Cargo.lock` to commit `2507786148ae6323d0ea547bf88e1752f901434e`), which is used directly by `WithdrawalCircuit` (`src/circuits/withdraw/withdrawal_circuit.rs:158`) and other L1-facing INTMAX3 Plonky2 circuits (`ValidityCircuit`, `ChannelCloseCircuit`, `CloseAssetBackingCircuit`, `CancelCloseCircuit`, `WithdrawalClaimCircuit`, `PostCloseClaimCircuit`).
- It causes the unmodified `IntmaxRollup.sol`, `PinnedMleVerifierV2`, and `MleVerifierV2` contracts to accept a valid wire-v3 compact MLE/WHIR proof for an arbitrary forged `Withdrawal[]` batch and drain 100% of escrowed ETH (and ERC-20 tokens via `withdrawERC20`).
- It is completely independent of the uncommitted-CTL Fiat-Shamir vulnerability in `plonky2_keccak`: in this exploit, the STARK trace itself satisfies every AIR constraint and passes `starky::cross_table_lookup::debug_utils::check_ctls` with a 100% multiset match. Fixing only the CTL Fiat-Shamir transcript does not mitigate this bug.
- No circuit constraints, gates, AIR rules, or L1 verifier contracts are modified in the proof of concept.

# Vulnerability

`KeccakStark` in the pinned `plonky2_keccak` 0.1.0 dependency (`https://github.com/InternetMaximalism/plonky2_keccak`, `branch = "wasm-main"`, pinned in `Cargo.lock` to commit `2507786148ae6323d0ea547bf88e1752f901434e`) encodes the 24-round Keccak-f[1600] permutation over Goldilocks using bit-level trace columns:

- `reg_c(x, z)` (320 columns),
- `reg_a_prime(x, y, z)` (1600 columns, aliased as `reg_b(x, y, z)`), and
- `reg_a_prime_prime_0_0_bit(i)` (64 columns).

`KeccakStark` defines no lookup tables (`Stark::lookups` defaults to `vec![]` in `starky/src/stark.rs:252`). In both `KeccakStark::eval_packed_generic` (`src/keccak_stark/keccak_stark.rs:303-463`) and `KeccakStark::eval_ext_circuit` (`src/keccak_stark/keccak_stark.rs:465-640`), **none of these bit-level columns are constrained to be boolean (`x * (x - 1) == 0`)**:

1. `reg_a_prime_prime_0_0_bit(0..64)` (lines 412-448 in `eval_packed_generic`, 578-622 in `eval_ext_circuit`) is constrained only by four linear equations reconstructing `A''[0,0]_{lo,hi} = sum 2^z * b_z` and `A'''[0,0]_{lo,hi} = sum 2^z * xor_gen(b_z, rc_z)`. Because `b_z` can be arbitrary Goldilocks field elements, perturbing any pair `(i, j)` where `rc_i = 1, rc_j = 0` by `b_i += 2k, b_j -= k` leaves `A''[0,0]` unchanged while shifting `A'''[0,0]` by an arbitrary field element.
2. `reg_a_prime(x, y, z)` (aliased as `reg_b`) and `reg_c(x, z)` (lines 327-410 in `eval_packed_generic`, 492-576 in `eval_ext_circuit`) are likewise unconstrained to `{0, 1}`. The only constraints on `A'[x, y, z]` are:
   - `A[x, y]_{lo,hi} = sum 2^z * xor3_gen(A'[x, y, z], C[x, z], C'[x, z])` (linear in `A'` when `C, C' in {0, 1}`),
   - `diff * (diff - 2) * (diff - 4) == 0`, where `diff = sum_{y=0}^4 A'[x, y, z] - C'[x, z]`, and
   - `A''[x, y]_{lo,hi} = sum 2^z * xor_gen(B[x, y, z], andn_gen(B[(x + 1) % 5, y, z], B[(x + 2) % 5, y, z]))`.
3. In `plonky2_keccak`'s `keccak256_circuit` (`src/circuit_utils.rs:67-73`), `perm_outputs[last][8..50]` are unconstrained virtual targets with no 32-bit range check, so non-32-bit side-effect limbs produced in `A''[4, 0]` and `A''[*, y != 0]` satisfy all Plonky2 circuit constraints while `output[0..8]` hold arbitrary 32-bit limbs.

This flaw is **100% independent** of the uncommitted-CTL Fiat-Shamir vulnerability in `plonky2_keccak`: the forged STARK trace satisfies every AIR constraint and passes `starky::cross_table_lookup::debug_utils::check_ctls` with a 100% multiset match. Fixing only the CTL Fiat-Shamir transcript does not mitigate this bug.

All L1-facing INTMAX3 Plonky2 circuits that invoke `builder.keccak256::<C>` are affected, including `WithdrawalCircuit` (`src/circuits/withdraw/withdrawal_circuit.rs:158`), `ValidityCircuit` (`src/circuits/validity/block_hash_chain/validity_circuit.rs:154`), `ChannelCloseCircuit` (`src/circuits/channel/close_circuit.rs:734-948`), `CloseAssetBackingCircuit` (`src/circuits/channel/close_asset_backing_circuit.rs:629`), `CancelCloseCircuit` (`src/circuits/channel/cancel_close_circuit.rs:389-507`), `WithdrawalClaimCircuit` (`src/circuits/channel/withdrawal_claim_circuit.rs:587`), and `PostCloseClaimCircuit` (`src/circuits/channel/post_close_claim_circuit.rs:401-591`).

# Exploit

**Preconditions and attacker capabilities:** Any unprivileged attacker with zero ETH/token balance (aside from transaction gas), no user private keys, and no channel membership or operator role can exploit this vulnerability whenever at least one finalized state root exists on `IntmaxRollup.sol` (`isFinalizedStateRoot[extCommitment] == true`) with escrowed ETH or ERC-20 tokens. No special configuration, victim interaction, or timing window is required.

**Closed-form round-23 forgery (`O(1)` time, probability 1):** Perturbing round 23 (`rows[23]`) of an otherwise honest 24-round `KeccakStark` trace maps any 1600-bit input to any arbitrary 256-bit Keccak-f[1600] output (for single-block or multi-block inputs alike, by perturbing the final permutation):

1. **Choose the target public-input hash:** Pick any finalized L1 state root `extCommitment`, construct a `Withdrawal[]` batch draining 100% of `IntmaxRollup` escrow to the attacker, and compute `targetPisHash = _withdrawalPisHash(fold(ws), attacker, extCommitment, wdBlockNumber)` (matching `WithdrawalProofPublicInputs::hash()`, which applies `remove_3bits()` to clear the top 3 bits of limb 0).
2. **Forge bits `64..255` (`A''[3, 0]`, `A''[2, 0]`, `A''[1, 0]`):** Keeping `C[x, z]` and `C'[x, z]` at their honest boolean values makes `xor3_gen(A'[x, y, z], C[x, z], C'[x, z])` linear in `A'` with slope `s_z in {+1, -1}`. For each `x` in `{3, 2, 1}` solved backwards, perturb `A'[x, x, z]` by `+d_z` and `A'[x, 0, z]` by `-d_z` at four bit positions straddling the 32-bit boundary under the `rho` rotation `R[x][x]` (`R[3][3] = 21 -> [10, 11, 42, 43]`, `R[2][2] = 43 -> [20, 21, 52, 53]`, `R[1][1] = 44 -> [19, 20, 51, 52]`):
   - `+d_z` and `-d_z` cancel out of `sum_{y=0}^4 A'[x, y, z]`, leaving `diff * (diff - 2) * (diff - 4) == 0` identically satisfied;
   - pairing ratios `-2 * s(z1) * s(z0)^{-1}` and `-2 * s(z3) * s(z2)^{-1}` leave `A[x, x]` and `A[x, 0]` unchanged;
   - `A'[x, 0]` maps to `B[0, (2*x) % 5]` (`y_B != 0`), never interfering with the 256-bit output row `y_B = 0`; and
   - solving the resulting invertible 2x2 linear system over Goldilocks sets `A''[x, 0]_{lo,hi}` to the exact target 64-bit word.
   Recompute the affected side-effect words `A''[0..4, y_b]` (plus `A''[0, 0]` and `A''[4, 0]` after the loop).
3. **Forge bits `0..63` (`A'''[0, 0]`):** Set `reg_a_prime_prime_0_0_bit(0) = A''[0,0]_lo`, `reg_a_prime_prime_0_0_bit(32) = A''[0,0]_hi`, and all other bits to `0`. In round 23 (`RC[23] = 0x8000000080008008`), `rc_3 = 1, rc_4 = 0` and `rc_62 = 0, rc_63 = 1`. Perturbing `b_3 += 2k, b_4 -= k` preserves `A''[0,0]_lo` (`2^3 * 2k + 2^4 * (-k) = 0`) while shifting `A'''[0,0]_lo` by `-32k`; perturbing `b_62 += 2m, b_63 -= m` preserves `A''[0,0]_hi` while shifting `A'''[0,0]_hi` by `+2^32 * m`. Set `k = (cur_ppp_lo - target_0_lo) * 32^{-1}` and `m = (target_0_hi - cur_ppp_hi) * (2^{32})^{-1}` so `A'''[0,0]` equals the target 64-bit word.
4. **Prove and wrap without modifying any constraint or verifier:** Update `extra_looking_values[1]` to match `rows[23]`'s `reg_output_limb(0..50)` (`check_ctls` passes 100%), generate the `KeccakStark` proof, satisfy `WithdrawalCircuit` (where `perm_outputs[last][8..50]` have no range check, `pis.hash()` calls `builder.keccak256::<C>(&inputs)` at `src/circuits/withdraw/withdrawal_circuit.rs:158`, `.remove_3bits()` runs at line 205, and `pi[0..17]` are registered at lines 206-208), and wrap it into a wire-v3 compact MLE/WHIR proof (`prove_with_mle_v2`).
5. **Drain `IntmaxRollup.sol`:** Submit `(ws, attacker, compactProof)` to `IntmaxRollup.withdrawNative` (or `withdrawERC20`). `IntmaxRollup._verifyWithdrawalSet` (`contracts/src/IntmaxRollup.sol:1924-1969`) verifies the compact proof via `PinnedMleVerifierV2` / `MleVerifierV2`, checks `isFinalizedStateRoot[extCommitment]`, and verifies `_limbsMatchBytes32(pi, 0, pisHash)` against `ws`. All checks pass, crediting 100% of escrowed funds to `pendingWithdrawals[attacker]`, which the attacker pulls via `rollup.withdraw(amount)`.

# Reproduction

The end-to-end PoC attacks the real, unmodified `IntmaxRollup.sol`, `PinnedMleVerifierV2`, and `MleVerifierV2` contracts using programmatic fixture generation with zero `.patch` files, zero vendoring of `plonky2_keccak`, and zero `src/` edits:

- [`examples/plonky2-keccak-stark-missing-boolean-constraints-forgery/main.rs`](main.rs) builds the deterministic 3-block lifecycle withdrawal chain (`deposit = 6`, `withdraw = 3`, `channel_id = 1`) via `build_lifecycle_withdrawal_chain()`, exports the matching `--features authenticated-tail-receive` withdrawal VK config (`WrapperCircuit::new` + `export_mle_v2_config_json`), swaps `plonky2_keccak`'s two witness generators (`Keccak256SingleGenerator` and `Keccak256StarkProofGenerator`) in `WithdrawalCircuit.data.prover_only.generators`, asserts a 100% `check_ctls` match on the forged trace, verifies the proof against the unmodified `withdrawal_vd` and `verify_mle_proof_v2`, and writes `forged_withdrawal_mle_config.json` and `forged_missing_boolean_withdrawal_mle.json` to `contracts/test/data/plonky2-keccak-stark-missing-boolean-constraints-forgery/`.
- [`contracts/test/plonky2-keccak-stark-missing-boolean-constraints-forgery.t.sol`](../../contracts/test/plonky2-keccak-stark-missing-boolean-constraints-forgery.t.sol) (`Plonky2KeccakMissingBooleanDrainPoC::test_missingBoolean_drainsIntmaxRollup`) deploys `IntmaxRollup`, `PinnedMleVerifierV2`, and `MleVerifierV2` using the checked-in `lifecycle.json`, `withdrawal_payout.json`, and `lifecycle_validity_mle_config.json` together with the matching `--features authenticated-tail-receive` `forged_withdrawal_mle_config.json` (upstream `contracts/test/data/withdrawal_mle_config.json` was generated without `--features authenticated-tail-receive`). It runs the honest lifecycle (`registerChannel -> deposit(6) -> postBlock x3 -> finalize`), deposits `100 ether` from an innocent victim, submits the forged wire-v3 compact proof (122,932 bytes) from unprivileged attacker `0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF` (starting balance `0`) to `rollup.withdrawNative`, pulls `100 ether + 6 wei` via `rollup.withdraw`, and asserts `totalEscrowed() == 0` with only the poster's `3 ether` bonds remaining.

1. Generate the fixtures programmatically from the repository root:

```bash
cargo run --release --features authenticated-tail-receive --example plonky2-keccak-stark-missing-boolean-constraints-forgery
```

Expected output (exit code `0`):

```text
[poc] building deterministic lifecycle withdrawal chain (authenticated-tail-receive)...
[poc] proving forged WithdrawalCircuit (missing boolean constraints in KeccakStark; check_ctls PASSES) target=0x1ead065ac9ae178dbb49de227a92cecabbc3efc0aa7810966864a9322c867da9...
PASS: generated forged_withdrawal_mle_config.json and forged_missing_boolean_withdrawal_mle.json
```

2. Run the end-to-end L1 drain test from `contracts/`:

```bash
forge test --use ~/.svm/0.8.29/solc-0.8.29 --offline \
  --match-path test/plonky2-keccak-stark-missing-boolean-constraints-forgery.t.sol -vv
```

Verified output (exit code `0`):

```text
Ran 1 test for test/plonky2-keccak-stark-missing-boolean-constraints-forgery.t.sol:Plonky2KeccakMissingBooleanDrainPoC
[PASS] test_missingBoolean_drainsIntmaxRollup() (gas: 72721170)
Logs:
  finalize gas (lifecycle validity proof): 6512714
  forged withdrawNative gas: 6422261
  forged compact proof bytes: 122932

Suite result: ok. 1 passed; 0 failed; 0 skipped; finished in 89.31ms (65.72ms CPU time)

Ran 1 test suite in 90.17ms (89.31ms CPU time): 1 tests passed, 0 failed, 0 skipped (1 total tests)
```

`forged withdrawNative` uses `6,422,261` gas, well below the EIP-7825 `16,777,216` gas cap.

# Fix

1. **Enforce boolean constraints (`x * (x - 1) == 0`) on every bit-level trace column** in both `KeccakStark::eval_packed_generic` and `KeccakStark::eval_ext_circuit` in `plonky2_keccak`:
   - `local_values[reg_c(x, z)]` (`5 * 64 = 320` columns),
   - `local_values[reg_a_prime(x, y, z)]` (`5 * 5 * 64 = 1600` columns), and
   - `local_values[reg_a_prime_prime_0_0_bit(i)]` (`64` columns).

   Once these columns are constrained to `{0, 1}`, `C'[x, z]` is automatically boolean (as `xor3_gen` of booleans), and `A[x, y]`, `A''[x, y]`, and `A'''[0, 0]` are uniquely determined 32-bit limbs matching true Keccak-f[1600]. This mirrors the upstream `0xPolygonZero/zk_evm` fix for `KeccakStark`.
2. **Separately fix the uncommitted `extra_looking_values` Fiat-Shamir bug** in `plonky2_keccak`'s CTL verification so both independent forgery paths are eliminated.
3. **Update `Cargo.toml` / `Cargo.lock`** to pin the patched `plonky2_keccak` revision and re-deploy the L1 pinned verifier adapters (`PinnedMleVerifierV2`) with the regenerated verification keys.
