# Severity

Critical

# Kind of Vulnerability

Zero-Knowledge

# User story

Whenever a user sends a single transfer inside a channel or between channels, their wallet publishes a zero-knowledge proof intended to prove they authorized the transfer without revealing their secret signing key. Because that proof is far too small for the security parameters used to verify it, it does not actually hide the key. Anyone who sees just one transfer proof—such as a relay, network observer, or any other channel member—can mathematically recover the user's entire secret key in a fraction of a second and impersonate that user permanently.

For a delegate who initiates a partial withdrawal (burn) to Ethereum L1, the consequences are immediate loss of funds: an attacker who previously saw one transfer from that delegate can intercept the unsigned burn request before co-signers approve it, swap the destination Ethereum address to their own, forge a valid authorization proof with the stolen key, collect honest co-signatures, and withdraw 100% of the user's burned funds on L1. The stolen key also lets an attacker re-sign previously dropped or expired channel transfers and force co-signers to execute them.

# Eligibility

This vulnerability is in scope and qualifies as **Critical** because it breaks zero-knowledge hiding on a live production STARK proof (`Poseidon2HashSigAir` under `RegevSecurityLevel::Production`), enabling:

1. **Direct theft of user funds on L1** via burn (partial withdrawal) recipient hijacking using the recovered `BabyBearSecretKey` (`sk_b`).
2. **Forged zero-knowledge proofs accepted by honest co-signers** (`verify_hash_sig`, `verify_channel_tx_sender_hash_sig`, `verify_inter_channel_tx_sender_hash_sig`, `verify_aggregate_manifest`).

This issue is not a known issue and is distinct from any test-only or `NoLookupPoseidon2Air` notes.

# What

INTMAX3 authorizes intra-channel and inter-channel transfers with `Poseidon2HashSigAir` (`src/regev/hash_sig.rs`), a Plonky3 STARK proving knowledge of a member's 9-limb `BabyBearSecretKey` (`sk_b`, ~278 bits of entropy) matching the public key `pk_b` and message digest `m`. The trace broadcasts all 9 limbs of `sk_b` verbatim across every row (`src/regev/hash_sig.rs:1296-1300`).

`prove_hash_sig` (`src/regev/transfer_stark.rs:1011-1020`) runs under `RegevSecurityLevel::Production.config()` (`zk_config()`), which wraps `TwoAdicFriPcs` in `HidingFriPcs`. `HidingFriPcs::commit` (`vendor/p3-fri-0.5.3/src/hiding_pcs.rs:107-125`) interleaves `h = mat.height()` random rows with the `h` trace rows, producing a polynomial `P(X)` of degree `< 2h` per column (randomization degree `h`).

However, `Poseidon2HashSigAir` hardcodes `HASH_SIG_HEIGHT = 8` (`src/regev/hash_sig.rs:939-942`):

```rust
pub(crate) const HASH_SIG_REAL_ROWS: usize = 1 + SIG_BLOCKS; // 5
pub(crate) const HASH_SIG_HEIGHT: usize = HASH_SIG_REAL_ROWS.next_power_of_two(); // 8
```

Therefore:

- Each secret-key column polynomial `P(X)` has degree `< 2h = 16` (`h = 8` random rows), evaluated on a blowup-4 LDE domain of size `16 * 4 = 64` (`log_blowup = 2`).
- `ZkFriSpec::PRODUCTION` (`vendor/regev-plonky3-5495eda/src/config.rs:148-154`) performs **`num_queries = 42`** FRI queries, each opening a full row of the main trace LDE matrix—including all 9 `sk_b` columns—at a publicly derivable point `x_k = g * omega_{64}^{bitrev_6(idx_k)}`.
- Across 42 draws from a 64-element domain, the expected number of distinct opened points is `64 * (1 - (63/64)^42) ≈ 31` (with probability of `< 16` distinct points below `10^{-10}`), plus 8 additional linear constraints from `trace_local` / `trace_next` at `zeta` / `zeta_next`.

Per ePrint 2024/1037 Theorem 6, honest-verifier zero-knowledge requires randomization degree `h >= |Q_bar|` (here `num_queries + 2 * 4 = 50`). Because `h = 8 << 50` and the opened evaluations heavily overdetermine the degree-15 polynomial (`~31 >= 16 = 2h`), Lagrange interpolation over any 16 distinct opened `(x_k, y_k)` pairs evaluated at `X = 1` recovers every limb of `sk_b` exactly.

**Downstream Exploitation**

1. **Direct L1 Theft on Partial Withdrawal (Burn)**: In `build_burn_send_token_at_base_nonce_decrypted` (`src/wallet_core.rs:3121`), `destination_recipient_pk` is the fixed public constant `RegevPk::padding()`, and `verify_channel_update_decrypted` (`src/regev/transfer_stark.rs:3002-3057`) does **not** bind `receiver_deltas[0].receiver_pk_g` (the L1 withdrawal address). Thus `inter_channel_tx.sender_hash_sig` is the sole binding between the delegate and `withdrawal_l1_address`. Holding the delegate's recovered `sk_b`, an attacker intercepts the unsigned `InterChannelDebitPayload`, replaces `receiver_pk_g` with `0xAttacker`, recomputes the public hashes and proposed state, reuses the unmodified `channel_update_zkp`, forges a valid production `sender_hash_sig`, and obtains N-of-N Falcon signatures from honest co-signers (`verify_inter_channel_send_transition_with_lookup` at `src/wallet_core.rs:4377`, invoked from `src/bin/channel_member.rs:13045`).
2. **Stale / Cancelled `ChannelTx` Replay**: Because `verify_channel_tx_decrypted` does not bind `prev.digest` or `nonce`, an attacker with `sk_b` can take any dropped, timed-out, or rolled-back `ChannelTx` (while `before` is unchanged), update `anchor_digest`, forge a fresh `sender_hash_sig`, and replay it to honest co-signers.

**PoC**

Run the standalone PoC against the unmodified `intmax3_zkp` crate (no patches or feature flags required):

```bash
cargo run --release --example hash-sig-stark-insufficient-zk-hiding-sk-recovery
```

# When

This vulnerability holds unconditionally for **every** production `Poseidon2HashSigAir` proof (`ChannelTx.sender_hash_sig` or `InterChannelTx.sender_hash_sig`) generated by `prove_hash_sig(RegevSecurityLevel::Production, ...)`, because `HASH_SIG_HEIGHT = 8` is hardcoded while `ZkFriSpec::PRODUCTION` performs `42` FRI queries over a `64`-element LDE domain (probability of fewer than 16 distinct queried indices is `< 10^{-10}`).

Burn hijacking additionally requires that the attacker can intercept or relay the delegate's subsequent unsigned `InterChannelDebitPayload` before N-of-N Falcon co-signing.

# Who

Any passive observer, relay, coordinator, counterparty, or single malicious co-signer who sees a single `ChannelTx` or `InterChannelTx` proof containing `sender_hash_sig` can recover the sender's `BabyBearSecretKey` (`sk_b`) and forge arbitrary valid A11 proofs in milliseconds on a single CPU core. For burn hijacking, any relay, MITM, or single malicious co-signer can steal 100% of a delegate's burned L1 funds even when all remaining co-signers are honest.

# Recommendation

1. Increase `HASH_SIG_HEIGHT` in `src/regev/hash_sig.rs` from `8` to at least `64` (preferably `128` for safety margin), so that `HidingFriPcs::commit` adds `h >= 64 > |Q_bar| = 50` random rows per column (the existing `SEL_PAD` rows already pad `5..HASH_SIG_HEIGHT`).
2. Add a compile-time assertion ensuring `HASH_SIG_HEIGHT >= ZkFriSpec::PRODUCTION.num_queries + 2 * 4` so future parameter changes cannot reintroduce `h < |Q_bar|`.
3. Implement `Zeroize` + `Drop` on `BabyBearSecretKey` (`src/regev/hash_sig.rs:171`) and zeroize `baby_seed` in `MemberKeys::generate_with_falcon` (`src/wallet_core.rs:214`).
4. Independently consider binding `receiver_deltas[0].receiver_pk_g` (or the full burn descriptor) inside the E-2 withdrawal statement so `sender_hash_sig` is not the sole binding on the L1 withdrawal address.
