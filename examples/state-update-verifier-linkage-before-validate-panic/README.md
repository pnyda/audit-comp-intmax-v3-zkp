# Severity

Medium

# Kind of Vulnerability

DoS

# User story

When participants in a payment channel exchange a proposed balance update, each participant's wallet or signing service checks the update before agreeing to sign it. If the update is corrupted or invalid, the verifier is supposed to politely reject it with an error message and carry on.

Instead, a participant or intermediary can alter a single number in the proposed encrypted balance table. Because the verifier tries to compute the update's fingerprint before checking whether those encrypted numbers are properly formed, it crashes outright instead of returning an error. In a compiled native release binary, that crash immediately aborts the process; in a browser wallet session that runs co-signing, it traps the WebAssembly module and kills the active session until the user reloads the page. Even if the sender's own transaction authorization is genuine and untouched, an intermediary can still tamper with the proposed next balance state and trigger the crash on demand.

# Eligibility

This vulnerability violates normative rule **C34** (`doc/design_spec.md:227-229`), which requires that numbers decoded from any wire encoding be canonical and that decoding peer-supplied data never panic—malformed input must return an ordinary error before verification. It affects production Rust verifier and wallet entry points (`src/circuits/channel/state_update_verifier.rs`, `src/wallet_core.rs`, `src/wasm_wallet.rs`, and `src/bin/channel_member.rs`).

Deployment and deduplication notes for triage:

- All seven `*UpdateWitness::verify` implementations share the exact same linkage-before-validation ordering bug, and the `RegevCiphertext::digest()` assertion on unchecked `serde`-deserialized input is the same incomplete-C04 root cause as related C04 digest-before-validate findings (`wallet_sign_state`, `verify_l1_deposit_import_transition`, and `verify_token_register_state_transition`).
- On HTTP relay and API routes (`api/routes/channel-send.js:14,57`, `hosting/wallet/wallet-relay.js:391,399,1200`), `channel_member` is spawned per request as a one-shot CLI subprocess whose error helper `die()` exits with status `1` (`src/bin/channel_member.rs:1628-1631`), so `SIGABRT` fails only that request rather than bringing down the server or freezing funds for 24 hours. In the browser, `wallet-worker.js:55,71` exposes `wallet_sign_state` and `wallet_cosign` to `hosting/wallet/wallet.html`.

# Vulnerability

All seven `*UpdateWitness::verify` methods in `src/circuits/channel/state_update_verifier.rs` invoke `verify_state_linkage(&self.prev_state, &self.next_state)?` **before** calling `verify_balance_state_common` or `verify_balance_state_shared` (where `prev_state.balance_state.validate()` and `next_state.balance_state.validate()` run):

1. `InChannelTransferUpdateWitness::verify` (`:409` vs `:410`)
2. `InterChannelSendUpdateWitness::verify` (`:637` vs `:638`)
3. `InterChannelFundImportUpdateWitness::verify` (`:862` vs `:863`)
4. `L1DepositImportUpdateWitness::verify` (`:1027` vs `:1028`)
5. `ReceiverBundleApplyUpdateWitness::verify` (`:1112` vs `:1113`)
6. `BalanceRefreshUpdateWitness::verify` (`:1315` vs `:1316`)
7. `TokenRegisterUpdateWitness::verify` (`:1462` vs `:1466`)

`verify_state_linkage` (`src/circuits/channel/state_update_verifier.rs:1555-1585`) calls `prev_state.signing_digest()` (`:1574`) and `next_state.signing_digest()` (`:1579`). Computing `ChannelState::signing_digest()` hashes the balance state's encrypted balances via `RegevCiphertext::digest()` (`src/regev/encrypt.rs:149-153`), which unconditionally panics on any non-canonical ciphertext:

```rust
pub fn digest(&self) -> Bytes32 {
    assert!(
        self.validate().is_ok(),
        "digest() on an invalid RegevCiphertext"
    );
```

By contrast, `verify_balance_state_shared` (`src/circuits/channel/state_update_verifier.rs:1635`) only calls `prev_state.balance_state.validate()` and `next_state.balance_state.validate()` at `:1641-1648`, after `verify_state_linkage` has already returned (note that `verify_regev_pk_root` at `:1741-1760` already validates `regev_pks` before hashing and is unaffected).

Because `RegevCiphertext` (`src/regev/encrypt.rs:53-57`) derives `Deserialize` without enforcing `validate()` (`:82-97`, which checks `c1.len() == REGEV_N`, `c2.len() == REGEV_N`, and every coefficient `< REGEV_Q`), a malformed ciphertext passes `serde_json::from_str` and reaches `verify_state_linkage` unchecked. The same root cause also affects sibling entry points:

- `wallet_core::verify_send_transition` (`src/wallet_core.rs:1780-1846`) validates `payload.members[*].regev_pk` (`:1823`), then delegates to `verify_send_core` (`:1876-1946`), which validates `channel_tx.enc_amount` (`:1891-1894`) and verifies the sender's A11 hash-sig (`:1919`) over `ChannelTx::signing_digest` (`src/common/channel.rs:878-900`, IMPA-v2 / `PAY_DOMAIN_V2`, called at `src/wallet_core.rs:1898-1906`), but never validates `next_for_check.balance_state` before calling `witness.verify(&verifier)` (`:1942-1943`). Live callers include `wasm_wallet::wallet_cosign` (`src/wasm_wallet.rs:955,964`) and `channel_member::cosign_gate` (`src/bin/channel_member.rs:11886,11895`).
- `wallet_core::verify_token_register_state_transition` (`src/wallet_core.rs:5391-5409`) passes an unvalidated `proposed_next` directly into `TokenRegisterUpdateWitness::verify()` (`:5405-5406`).
- `wallet_core::verify_l1_deposit_import_transition` (`src/wallet_core.rs:5278-5354`) calls `import_state.signing_digest()` (`:5345`) without validating `import_state.balance_state`.
- `wasm_wallet::wallet_sign_state` (`src/wasm_wallet.rs:293`) calls `state.signing_digest()` (`:296`) before `state.balance_state.validate()` (`:315`).
- `channel_member::cmd_finalize` (`src/bin/channel_member.rs:13173-13205`) calls `verify_all_signatures(..., &next_state)` (`:13182`) before `verify_snapshot(&state.snapshot, None)` (`:13185`).

# Exploit

The panic is triggered whenever an untrusted, JSON- or struct-decoded `ChannelState` (or `SendPayload` / `*UpdateWitness`) carries at least one non-canonical `RegevCiphertext` in `balance_state.enc_balances` (for example, a coefficient `>= REGEV_Q` or a wrong-length/empty `c1` or `c2` vector):

1. **In-channel send co-sign path (`verify_send_transition`, `verify_send_transition_as_recipient`, `wallet_cosign`, `cosign_gate`):** Any active channel participant (co-signer or delegate) can craft a valid A11-signed `channel_tx` paired with a tampered `proposed_next_state`, or any network relay or peer can mutate `proposed_next_state` on an honest sender's already-signed `SendPayload` because `ChannelTx::signing_digest` covers only `channel_tx.enc_amount` and not `proposed_next_state`.
   - `serde_json::from_str` accepts the malformed ciphertext because `RegevCiphertext` derives `Deserialize` without calling `validate()`.
   - `verify_send_transition` validates `payload.members[*].regev_pk` (`:1823`), and `verify_send_core` validates `channel_tx.enc_amount` (`:1891-1894`) and verifies the valid sender A11 signature (`:1919`).
   - `InChannelTransferUpdateWitness::verify` calls `verify_state_linkage` (`state_update_verifier.rs:409`) before `verify_balance_state_common` (`:410`), hashing the tampered `proposed_next_state` via `RegevCiphertext::digest()` and hitting `assert!(self.validate().is_ok(), "digest() on an invalid RegevCiphertext")`.
2. **Signature-free paths (`TokenRegisterUpdateWitness::verify`, `verify_token_register_state_transition`, `verify_l1_deposit_import_transition`, `wallet_sign_state`, and the remaining `*UpdateWitness::verify` entry points, plus `cmd_finalize` on an unvalidated `next_state`):** Any party able to supply a malformed state JSON or witness to a caller invoking those entry points triggers the same panic without holding any channel key or signature.

In native release builds, `[profile.release]` sets `panic = "abort"` (`Cargo.toml:337`), so the panic aborts the process with `SIGABRT` instead of unwinding. In `wasm32` browser sessions (`wallet_cosign` and `wallet_sign_state`), it raises an `unreachable` trap that terminates the active session until the page is reloaded.

# Reproduction

`examples/state-update-verifier-linkage-before-validate-panic/main.rs` uses only unmodified public `intmax3_zkp` APIs and programmatically generated fixtures (no `Cargo.toml` or `src/` edits, no patch files, and no feature flags required). It exercises two cases:

1. `poc_linkage_panics_on_noncanonical_proposed_next_state_ct` builds a 2-member + 1-delegate channel and an honest A11-signed `SendPayload` (verifying it cleanly as a control), sets `payload.proposed_next_state.balance_state.enc_balances[1][0].c1[0] = REGEV_Q`, round-trips the payload through `serde_json`, and confirms `verify_send_transition` panics.
2. `poc_token_register_gate_panics_on_noncanonical_proposed_ct` builds a canonical `token_register_next_state` proposal (verifying it cleanly as a control), sets `proposed.balance_state.enc_balances[0][0].c2 = Vec::new()` (no signature required), and confirms `verify_token_register_state_transition` panics.

Run in the default debug (`unwind`) profile so `std::panic::catch_unwind` can observe the panic message and exit with status `0`:

```bash
cargo run --offline --example state-update-verifier-linkage-before-validate-panic
```

Note on release builds: `[profile.release]` sets `panic = "abort"` (`Cargo.toml:337`), so the exact same panic aborts native release binaries with `SIGABRT` rather than unwinding, and raises an `unreachable` trap in `wasm32` browser sessions (`wallet_cosign` / `wallet_sign_state`).

Verified output (exit code `0`):

```text
CONTROL: honest SendPayload verified

thread 'main' panicked at src/regev/encrypt.rs:150:9:
digest() on an invalid RegevCiphertext
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
POC: verify_send_transition PANICKED: digest() on an invalid RegevCiphertext
CONTROL: honest TokenRegister proposal verified

thread 'main' panicked at src/regev/encrypt.rs:150:9:
digest() on an invalid RegevCiphertext
POC: verify_token_register_state_transition PANICKED: digest() on an invalid RegevCiphertext
OK: both unvalidated-next_state linkage panics reproduced cleanly
```

# Fix

1. Validate `prev_state.balance_state.validate()` and `next_state.balance_state.validate()` at the very start of `verify_state_linkage` (`src/circuits/channel/state_update_verifier.rs:1555-1585`)—or invoke `verify_balance_state_shared` / `verify_balance_state_common` before `verify_state_linkage` in all seven `*UpdateWitness::verify` implementations—so malformed ciphertexts always return `Err(ChannelStateUpdateError::InvalidCiphertextTransition(...))`.
2. Call `next_for_check.balance_state.validate()` at the top of `wallet_core::verify_send_core` (`src/wallet_core.rs:1891`) alongside `channel_tx.enc_amount.validate()`, validate `import_state.balance_state.validate()` before `import_state.signing_digest()` in `wallet_core::verify_l1_deposit_import_transition` (`src/wallet_core.rs:5345`), and move `state.balance_state.validate()` (`src/wasm_wallet.rs:315`) above `state.signing_digest()` (`src/wasm_wallet.rs:296`) in `wasm_wallet::wallet_sign_state`.
3. In `src/bin/channel_member.rs::cmd_finalize` (`:13182-13185`), validate `next_state.balance_state` and run structural snapshot checks before invoking `verify_all_signatures`.
