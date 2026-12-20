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

# What

`KeccakStark` in the pinned `plonky2_keccak` 0.1.0 dependency encodes the 24-round Keccak-f[1600] permutation over Goldilocks using bit-level trace columns:

- `reg_c(x, z)` (320 columns),
- `reg_a_prime(x, y, z)` (1600 columns, aliased as `reg_b(x, y, z)`), and
- `reg_a_prime_prime_0_0_bit(i)` (64 columns).

`KeccakStark` defines no lookup tables (`Stark::lookups` returns `vec![]`). In both `KeccakStark::eval_packed_generic` (`src/keccak_stark/keccak_stark.rs:303-463`) and `KeccakStark::eval_ext_circuit` (`src/keccak_stark/keccak_stark.rs:465-640`), **none of these bit-level columns are constrained to be boolean (`x * (x - 1) == 0`)**.

As a result, an attacker can perturb round 23 of an otherwise honest 24-round `KeccakStark` trace using non-boolean Goldilocks field elements to map any 1600-bit input to **any arbitrary 256-bit Keccak-f output** in closed form (`O(1)` time, probability 1):

1. **Forging bits `0..63` (`A'''[0, 0]`)**: `reg_a_prime_prime_0_0_bit(0..64)` is only constrained by four linear equations reconstructing `A''[0,0]_{lo,hi}` and `A'''[0,0]_{lo,hi} = sum 2^z * xor_gen(b_z, rc_z)`. In round 23 (`RC[23] = 0x8000000080008008`), `rc_3 = 1, rc_4 = 0` and `rc_62 = 0, rc_63 = 1`. Perturbing `b_3 += 2k, b_4 -= k` preserves `A''[0,0]_lo` (`2^3 * 2k + 2^4 * (-k) = 0`) while shifting `A'''[0,0]_lo` by `-32k`; perturbing `b_62 += 2m, b_63 -= m` preserves `A''[0,0]_hi` while shifting `A'''[0,0]_hi` by `+2^32 * m`. This sets `A'''[0,0]` to any target 64-bit word.
2. **Forging bits `64..255` (`A''[3, 0]`, `A''[2, 0]`, `A''[1, 0]`)**: Keeping `C[x, z]` and `C'[x, z]` at their honest boolean values makes `xor3_gen(A'[x, y, z], C[x, z], C'[x, z])` linear in `A'` with slope `s_z in {+1, -1}`. For each `x` in `{3, 2, 1}` solved backwards, perturbing `A'[x, x, z]` by `+d_z` and `A'[x, 0, z]` by `-d_z` at four bit positions straddling the 32-bit boundary under the `rho` rotation `R[x][x]` (`R[3][3] = 21 -> [10,11,42,43]`, `R[2][2] = 43 -> [20,21,52,53]`, `R[1][1] = 44 -> [19,20,51,52]`):
   - cancels out of `sum_{y=0}^4 A'[x, y, z]`, leaving the degree-3 constraint `diff * (diff - 2) * (diff - 4) == 0` identically satisfied,
   - shifts `A'[x, 0]` to `B[0, (2*x) % 5]` (`y_B != 0`), never interfering with the 256-bit output row `y_B = 0`, and
   - yields an invertible 2x2 linear system over Goldilocks setting `A''[x, 0]_{lo,hi}` to the exact target 64-bit word while leaving `A[x, x]` and `A[x, 0]` unchanged.
3. **Bypassing downstream Plonky2 checks**: In `plonky2_keccak`'s `keccak256_circuit` (`src/circuit_utils.rs:67-73`), `perm_outputs[last][8..50]` are unconstrained virtual targets with no 32-bit range check, so the non-32-bit side-effect limbs in `A''[4, 0]` and `A''[*, y != 0]` satisfy all Plonky2 circuit constraints while `output[0..8]` hold the attacker's arbitrary 32-bit limbs.

**End-to-End L1 Proof of Concept**

In `WithdrawalCircuit::new` (`src/circuits/withdraw/withdrawal_circuit.rs:158, 203-208`), `pis_hash` is computed via `builder.keccak256::<C>(&inputs)` and registered as `pi[0..8]`. On L1, `IntmaxRollup._verifyWithdrawalSet` (`contracts/src/IntmaxRollup.sol:1924-1969`) verifies the compact MLE/WHIR proof under `withdrawalMleVerifier` and checks `_limbsMatchBytes32(pi, 0, pisHash)` against the caller-supplied `Withdrawal[]` batch.

The Foundry PoC in [`contracts/test/plonky2-keccak-stark-missing-boolean-constraints-forgery.t.sol`](../../contracts/test/plonky2-keccak-stark-missing-boolean-constraints-forgery.t.sol) (`Plonky2KeccakMissingBooleanDrainPoC::test_missingBoolean_drainsIntmaxRollup`) tests this end-to-end against the real, unmodified `IntmaxRollup.sol`, `PinnedMleVerifierV2`, and `MleVerifierV2`:

- It uses the checked-in `contracts/test/data/lifecycle.json`, `contracts/test/data/withdrawal_payout.json`, and `contracts/test/data/lifecycle_validity_mle_config.json` to run the honest lifecycle (`registerChannel -> deposit(6) -> postBlock x3 -> finalize`).
- Because upstream `contracts/test/data/withdrawal_mle_config.json` was generated **without** `--features authenticated-tail-receive`, this test uses the matching `--features authenticated-tail-receive` VK config (`contracts/test/data/plonky2-keccak-stark-missing-boolean-constraints-forgery/forged_withdrawal_mle_config.json`) generated directly by `build_channel_withdrawal` from unmodified commit `8a126b9584c7ec010b18515eb5615dba8fa643f4`.
- An innocent victim deposits `100 ether` into `IntmaxRollup` after finalization (`totalEscrowed() == 100 ether + 6`).
- An unprivileged attacker (`0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF`, starting balance `0`) submits a single `forged_missing_boolean_withdrawal_mle.json` wire-v3 compact proof (122,932 bytes, `check_ctls` passing 100%) to `rollup.withdrawNative` (~6.42M gas, well under the 16,777,216 gas cap), drains `100 ether + 6 wei` via `rollup.withdraw`, and leaves `totalEscrowed() == 0` (only the poster's `3 ether` bonds remain).

Run the Solidity PoC from `contracts/`:

```bash
forge test --use ~/.svm/0.8.29/solc-0.8.29 --offline \
  --match-path test/plonky2-keccak-stark-missing-boolean-constraints-forgery.t.sol -vv
```

Programmatic fixture generation (`examples/plonky2-keccak-stark-missing-boolean-constraints-forgery/main.rs` swaps `plonky2_keccak`'s two witness generators in `WithdrawalCircuit.data.prover_only.generators` with zero `.patch` files, zero vendoring of `plonky2_keccak`, and zero `src/` edits; `check_ctls` passes 100%):

```bash
cargo run --release --features authenticated-tail-receive --example plonky2-keccak-stark-missing-boolean-constraints-forgery
```

Verified output (exit code `0`):

```text
[poc] building deterministic lifecycle withdrawal chain (authenticated-tail-receive)...
[poc] proving forged WithdrawalCircuit (missing boolean constraints in KeccakStark; check_ctls PASSES) target=0x1ead065ac9ae178dbb49de227a92cecabbc3efc0aa7810966864a9322c867da9...
PASS: generated forged_withdrawal_mle_config.json and forged_missing_boolean_withdrawal_mle.json
```

# When

Whenever INTMAX3 verifies any Plonky2 circuit that uses the pinned `plonky2_keccak` (`2507786148ae6323d0ea547bf88e1752f901434e`) `KeccakStark` AIR — including `WithdrawalCircuit` (`withdrawNative` / `withdrawERC20`), `ValidityCircuit`, `ChannelCloseCircuit`, `CloseAssetBackingCircuit`, `CancelCloseCircuit`, `WithdrawalClaimCircuit`, and `PostCloseClaimCircuit` — and at least one finalized state root exists on `IntmaxRollup.sol` with escrowed funds.

No special configuration, victim interaction, or timing window is required beyond the presence of a finalized state root and deposited escrow.

# Who

Any unprivileged attacker with zero ETH/token balance (aside from transaction gas), no user private keys, and no channel membership or operator role. The attacker computes the forged round-23 `KeccakStark` witness in `O(1)` field arithmetic, wraps it into a valid wire-v3 compact MLE/WHIR proof, and submits it directly to `IntmaxRollup.withdrawNative` (or `withdrawERC20`).

# Recommendation

1. **Enforce boolean constraints (`x * (x - 1) == 0`) on every bit-level trace column** in both `KeccakStark::eval_packed_generic` and `KeccakStark::eval_ext_circuit` in `plonky2_keccak`:
   - `local_values[reg_c(x, z)]` (`5 * 64 = 320` columns),
   - `local_values[reg_a_prime(x, y, z)]` (`5 * 5 * 64 = 1600` columns), and
   - `local_values[reg_a_prime_prime_0_0_bit(i)]` (`64` columns).

   Once these columns are constrained to `{0, 1}`, `C'[x, z]` is automatically boolean (as `xor3_gen` of booleans), and `A[x, y]`, `A''[x, y]`, and `A'''[0, 0]` are uniquely determined 32-bit limbs matching true Keccak-f[1600]. This mirrors the upstream `0xPolygonZero/zk_evm` fix for `KeccakStark`.
2. **Separately fix the uncommitted `extra_looking_values` Fiat-Shamir bug** in `plonky2_keccak`'s CTL verification so both independent forgery paths are eliminated.
3. **Update `Cargo.toml` / `Cargo.lock`** to pin the patched `plonky2_keccak` revision and re-deploy the L1 pinned verifier adapters (`PinnedMleVerifierV2`) with the regenerated verification keys.
