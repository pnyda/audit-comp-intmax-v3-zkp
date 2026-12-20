# Severity

Critical

# Kind of Vulnerability

Soundness

# User story

Any user who deposits ETH or ERC-20 tokens into INTMAX3 expects those funds to stay safely locked in the L1 `IntmaxRollup` contract until the rightful owner proves a valid withdrawal from a finalized L2 state.

Because of a bug in how INTMAX3's Keccak256 proof component (`plonky2_keccak`) checks internal hash results, an attacker does not need to own those funds, know any user's keys, or participate in any channel. Instead, the attacker can create a mathematically valid-looking withdrawal proof for a fake payout, send it in a single Ethereum transaction, and drain 100% of all escrowed ETH and ERC-20 tokens out of the rollup contract to their own wallet. The same flaw also allows forging arbitrary finalized L2 state roots and other protocol proofs that depend on in-circuit Keccak256 hashing.

# Eligibility

This vulnerability breaks the soundness of the production `plonky2_keccak` gadget pinned in `Cargo.toml:55` and `Cargo.lock` (`2507786148ae6323d0ea547bf88e1752f901434e`, with `default-features = false` so `not-constrain-keccak` is disabled) and triggers a direct L1 invalid-state override on the unmodified `IntmaxRollup.sol`, `PinnedMleVerifierV2`, and `MleVerifierV2` contracts.

The Solidity PoC (`contracts/test/plonky2-keccak-uncommitted-ctl-extra-looking-values-forgery.t.sol`) deploys the real, unmodified L1 contracts, executes the honest finalize lifecycle, adds a 100 ETH deposit from an innocent victim, and drains 100% of the rollup's escrowed ETH (`100 ETH + 6 wei`) to an unprivileged attacker address in a single `withdrawNative` transaction (~6.42M gas, well below the EIP-7825 16,777,216 gas cap).

# What

`plonky2_keccak` proves `BuilderKeccak256::keccak256()` calls inside Plonky2 circuits by delegating Keccak-f[1600] permutations to a recursive Starky STARK (`KeccakStark`) linked to the Plonky2 circuit wires via two Cross-Table Lookups (CTLs): CTL 0 for permutation inputs and CTL 1 for permutation outputs (`KeccakHook::constrain` -> `Keccak256StarkProofGenerator::new` -> `keccak_stark::verifier::recursive_verifier`).

The Plonky2-side permutation I/O vectors are passed as `extra_looking_values: HashMap<usize, Vec<Vec<Target>>>` and checked against the STARK's `ctl_zs_first` openings using random linear combination challenges `ctl_challenges = [(beta_0, gamma_0), (beta_1, gamma_1)]` (`StarkConfig::standard_fast_config().num_challenges == 2`).

Two facts combine to make every `keccak256` output completely forgeable with probability `1 - O(2^-64)`:

1. **Missing Fiat-Shamir observation of `extra_looking_values`:** In `plonky2_keccak-0.1.0/src/keccak_stark/verifier.rs:145-151` (`recursive_verifier`, and identically in native `verify` at lines 47-52 and `prover.rs:61-73`), the `RecursiveChallenger` observes only `stark_proof_target.trace_cap` and `public_inputs` (which is empty, `&[]`). It **never** observes `extra_looking_values` before squeezing `ctl_challenges`:

   ```rust
   let mut challenger = RecursiveChallenger::<F, C::Hasher, D>::new(builder);
   challenger.observe_cap(&stark_proof_target.trace_cap);
   for x in &stark_proof_with_pi_target.public_inputs {
       challenger.observe_element(*x);
   }
   let ctl_challenges =
       get_grand_product_challenge_set_target(builder, &mut challenger, config.num_challenges);
   ```

2. **42 unconstrained output words in `extra_looking_values[1]`:** In `plonky2_keccak-0.1.0/src/circuit_utils.rs:61-76` (`keccak256_circuit`), each permutation allocates 50 virtual output targets (`let output = [(); 50].map(|_| builder.add_virtual_target())`), returns only `state[0..8]` as the 256-bit hash digest, and leaves the remaining 42 words `state[8..50]` completely unconstrained outside `extra_looking_values[1]`. Their only appearance in the constraint system is inside the linear combination evaluated by `sum_ctl_values_circuit` (`plonky2_keccak-0.1.0/src/keccak_stark/ctl_values.rs:49-71`):

   $$
   \mathrm{combine}_i(\text{value}) = \gamma_i + \sum_{k=0}^{50} \text{value}[k] \cdot \beta_i^k \quad (i \in \{0, 1\})
   $$

Because `ctl_challenges` depend only on `trace_cap`, a malicious prover can:

1. Generate an **honest, unmodified `KeccakStark` proof** for the real preimage.
2. Compute the fixed `ctl_challenges = [(beta_0, gamma_0), (beta_1, gamma_1)]` from `trace_cap`.
3. Replace the 8 digest words `perm_outputs[last][0..8]` with **any arbitrary 256-bit hash value** `f[0..8]`.
4. Solve the 2×2 linear system in just two unconstrained words (`perm_outputs[last][8]` and `perm_outputs[last][9]`) so that $\mathrm{combine}_i(f) = \mathrm{combine}_i(h)$ for both $i \in \{0, 1\}$:
   - $d_i = \sum_{k=0}^{7} \beta_i^k (f[k] - h[k])$
   - $\text{rhs}_i = -d_i \cdot \beta_i^{-8}$
   - $\Delta_9 = (\text{rhs}_1 - \text{rhs}_0) \cdot (\beta_1 - \beta_0)^{-1}$
   - $\Delta_8 = \text{rhs}_0 - \beta_0 \cdot \Delta_9$
   - $f[8] = h[8] + \Delta_8$, $f[9] = h[9] + \Delta_9$, $f[10..51] = h[10..51]$

Every Plonky2 gate, recursive Starky constraint, and CTL equation is satisfied identically, so both the unmodified Plonky2 verifier and the on-chain `PinnedMleVerifierV2` accept the resulting wire-v3 MLE/WHIR proof.

**L1 Escrow Drain via `WithdrawalCircuit`**

In `src/circuits/withdraw/withdrawal_circuit.rs:158, 203-208`, `WithdrawalCircuit` hashes `(withdrawal_hash, withdrawal_prover, ext_public_state_commitment, block_number)` using `builder.keccak256::<C>` into its registered public input `pis_hash`. On L1, `IntmaxRollup._verifyWithdrawalSet` (`contracts/src/IntmaxRollup.sol:1924-1969`) accepts any `PinnedMleVerifierV2`-verified proof where `extCommitment` is finalized and `pi[0..8]` matches `_withdrawalPisHash(fold(ws), withdrawalProver, extCommitment, wdBlockNumber)`.

By forging the final `keccak256` output of `WithdrawalCircuit` to match a payout of `100 ETH + 6 wei` to `0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF` (with fresh nullifier `0x1337`) and wrapping it with the honest `WrapperCircuit` and honest `prove_with_mle_v2` prover, the attacker produces a valid 121,940-byte compact wire-v3 proof (`contracts/test/data/plonky2-keccak-uncommitted-ctl-extra-looking-values-forgery/forged_uncommitted_ctl_withdrawal_mle.json`).

The identical bug also breaks `ValidityCircuit` (`src/circuits/validity/block_hash_chain/validity_circuit.rs:154`), `ChannelCloseCircuit`, `CloseAssetBackingCircuit`, `CancelCloseCircuit`, `WithdrawalClaimCircuit`, and `PostCloseClaimCircuit`.

**Reproduction**

Run the Foundry PoC from `contracts/` against the real, unmodified `IntmaxRollup.sol`, `PinnedMleVerifierV2`, and `MleVerifierV2`:

```bash
forge test \
  --match-path test/plonky2-keccak-uncommitted-ctl-extra-looking-values-forgery.t.sol \
  -vv
```

> **Note on verification config:** Upstream `contracts/test/data/withdrawal_mle_config.json` was generated **without** `--features authenticated-tail-receive`, so this test loads the matching `--features authenticated-tail-receive` config (`contracts/test/data/plonky2-keccak-uncommitted-ctl-extra-looking-values-forgery/forged_withdrawal_mle_config.json`) generated directly from unmodified commit `8a126b9584c7ec010b18515eb5615dba8fa643f4`.

Verified output (Solc 0.8.29, `via_ir = true`, offline):

```text
Ran 1 test for test/plonky2-keccak-uncommitted-ctl-extra-looking-values-forgery.t.sol:Plonky2KeccakUncommittedCtlDrainPoC
[PASS] test_uncommittedCtl_drainsIntmaxRollup() (gas: 73097484)
Logs:
  finalize gas (lifecycle validity proof): 6512714
  forged withdrawNative gas: 6422911
  forged compact proof bytes: 123828

Suite result: ok. 1 passed; 0 failed; 0 skipped; finished in 87.46ms (61.14ms CPU time)
```

Programmatic fixture generation (`examples/plonky2-keccak-uncommitted-ctl-extra-looking-values-forgery/main.rs` swaps `plonky2_keccak`'s two witness generators in `WithdrawalCircuit.data.prover_only.generators` with zero `.patch` files, zero vendoring of `plonky2_keccak`, and zero `src/` edits):

```bash
cargo run --release --features authenticated-tail-receive --example plonky2-keccak-uncommitted-ctl-extra-looking-values-forgery
```

Verified output (exit code `0`):

```text
[poc] building deterministic lifecycle withdrawal chain (authenticated-tail-receive)...
[poc] proving forged WithdrawalCircuit (uncommitted CTL extra_looking_values) target=0x1ead065ac9ae178dbb49de227a92cecabbc3efc0aa7810966864a9322c867da9...
PASS: generated forged_withdrawal_mle_config.json and forged_uncommitted_ctl_withdrawal_mle.json
```

# When

This vulnerability holds unconditionally whenever a circuit uses `plonky2_keccak`'s `BuilderKeccak256::keccak256()` with `not-constrain-keccak` disabled (the production configuration in `Cargo.toml:55`), including `--features authenticated-tail-receive` builds targeting the pinned `plonky2_keccak` (`25077861`) and `polygon-plonky2` (`47cd45fd`) commits. For the L1 withdrawal drain, the only prerequisite is that at least one finalized state root exists in `IntmaxRollup.isFinalizedStateRoot` and the rollup holds ETH or ERC-20 deposits.

# Who

Any unprivileged attacker with zero starting balance, no private keys, no co-signer collusion, and no channel membership. Generating the forged proof requires only standard CPU hardware and succeeds in a single attempt with probability `1 - O(2^-64)`.

# Recommendation

1. **Observe all `extra_looking_values` into the Fiat-Shamir challenger before squeezing `ctl_challenges`:** In `plonky2_keccak::keccak_stark::prover::prove`, `verifier::verify`, and `verifier::recursive_verifier`, deterministically sort `extra_looking_values` by CTL index and absorb every element of every row into `challenger` (via `observe_elements` / `observe_element`) **before** calling `get_grand_product_challenge_set` / `get_grand_product_challenge_set_target`. Note that merely adding 32-bit range checks on `state[8..50]` is **not** sufficient, because 42 unconstrained 32-bit words still provide 1,344 bits of freedom against 128 bits of linear CTL constraints.
2. **Fix the independent `KeccakStark` AIR boolean under-constraint as well:** Fixing only the Fiat-Shamir transcript still leaves `KeccakStark` forgeable via non-boolean trace cells; both issues must be remediated and the pinned `plonky2_keccak` revision updated (followed by regenerating all pinned L1 verification keys).
