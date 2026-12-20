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

# What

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

By contrast, `verify_balance_state_shared` (`src/circuits/channel/state_update_verifier.rs:1635-1648`) only calls `prev_state.balance_state.validate()` and `next_state.balance_state.validate()` after `verify_state_linkage` has already returned (note that `verify_regev_pk_root` at `:1741-1760` already validates `regev_pks` before hashing and is unaffected).

Because `RegevCiphertext` derives `Deserialize` without enforcing `validate()`, a malformed ciphertext (for example, a coefficient `>= REGEV_Q` or an empty `c1`/`c2` vector) passes `serde_json::from_str` and reaches `verify_state_linkage` unchecked:

- **In-channel send co-sign path (`src/wallet_core.rs:1780-1946`):** `verify_send_transition` validates `payload.members[*].regev_pk` (`:1823`), and `verify_send_core` validates `channel_tx.enc_amount` (`:1891-1894`) and verifies the sender's A11 hash-sig over `ChannelTx::signing_digest` (`PAY_DOMAIN_V2` / IMPA-v2, `:1898-1919`). Because `ChannelTx::signing_digest` covers only `channel_tx.enc_amount` and not `proposed_next_state`, an attacker can leave an honest `channel_tx` and signature untouched, mutate one coefficient inside `payload.proposed_next_state.balance_state.enc_balances`, and trigger the panic inside `witness.verify(&verifier)` (`:1942-1943`). Live callers include `wasm_wallet::wallet_cosign` (`src/wasm_wallet.rs:955,964`) and `channel_member::cosign_gate` (`src/bin/channel_member.rs:11886,11895`).
- **Additional sibling sites with the same root cause:**
  - `wallet_core::verify_token_register_state_transition` (`src/wallet_core.rs:5391-5409`) passes an unvalidated `proposed_next` directly into `TokenRegisterUpdateWitness::verify()` (`:5405-5406`), panicking with zero signature required.
  - `wallet_core::verify_l1_deposit_import_transition` (`src/wallet_core.rs:5278-5354`) calls `import_state.signing_digest()` (`:5345`) without validating `import_state.balance_state`.
  - `wasm_wallet::wallet_sign_state` (`src/wasm_wallet.rs:293-325`) calls `state.signing_digest()` (`:296`) before `state.balance_state.validate()` (`:315`), trapping the WASM module on an untrusted genesis JSON with no prior channel state or signature required.
  - `channel_member::cmd_finalize` (`src/bin/channel_member.rs:13173-13185`) calls `verify_all_signatures(..., &next_state)` (`:13182`) before `verify_snapshot(&state.snapshot, None)` (`:13185`).

Proof of Concept: `examples/state-update-verifier-linkage-before-validate-panic/main.rs` uses only unmodified public `intmax3_zkp` APIs and programmatically generated fixtures (no `Cargo.toml` or `src/` edits, no patch files). Run in the default debug (`unwind`) profile so `std::panic::catch_unwind` can observe the panic message and exit with status `0`:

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

# When

This vulnerability holds whenever a caller passes an untrusted, JSON- or struct-decoded `ChannelState` (or `SendPayload` / `*UpdateWitness`) whose `balance_state.enc_balances` contains at least one non-canonical `RegevCiphertext` (for example, a coefficient `>= REGEV_Q` or a wrong-length `c1`/`c2` vector) into:

- Any of the seven `*UpdateWitness::verify` implementations in `src/circuits/channel/state_update_verifier.rs`.
- `verify_send_transition` / `verify_send_transition_as_recipient` (including `wasm_wallet::wallet_cosign` and `channel_member::cosign_gate`), provided `channel_tx` carries a valid sender A11 signature over a canonical `enc_amount`.
- `verify_token_register_state_transition`, `verify_l1_deposit_import_transition`, or `wasm_wallet::wallet_sign_state`, with no signature required.
- `channel_member::cmd_finalize` on an unvalidated `next_state`.

# Who

- **In-channel send path (`verify_send_transition`, `wallet_cosign`, `cosign_gate`):** Any active channel participant (co-signer or delegate) can craft a valid A11-signed `channel_tx` paired with a tampered `proposed_next_state`, or any network relay or peer can mutate `proposed_next_state` on an honest sender's already-signed `SendPayload` because the sender's IMPA-v2 signature does not cover `proposed_next_state`.
- **Signature-free paths (`TokenRegisterUpdateWitness::verify`, `verify_token_register_state_transition`, `verify_l1_deposit_import_transition`, `wallet_sign_state`, and the other `*UpdateWitness::verify` entry points):** Any party able to supply a proposed state JSON or witness to a caller invoking those entry points can trigger the panic without holding any channel key or signature.

# Recommendation

1. Validate `prev_state.balance_state.validate()` and `next_state.balance_state.validate()` at the very start of `verify_state_linkage` (`src/circuits/channel/state_update_verifier.rs:1555-1585`)—or invoke `verify_balance_state_shared` / `verify_balance_state_common` before `verify_state_linkage` in all seven `*UpdateWitness::verify` implementations—so malformed ciphertexts always return `Err(ChannelStateUpdateError::InvalidCiphertextTransition(...))`.
2. Call `next_for_check.balance_state.validate()` at the top of `wallet_core::verify_send_core` (`src/wallet_core.rs:1891`) alongside `channel_tx.enc_amount.validate()`, validate `import_state.balance_state.validate()` before `import_state.signing_digest()` in `wallet_core::verify_l1_deposit_import_transition` (`src/wallet_core.rs:5345`), and move `state.balance_state.validate()` (`src/wasm_wallet.rs:315`) above `state.signing_digest()` (`src/wasm_wallet.rs:296`) in `wasm_wallet::wallet_sign_state`.
3. In `src/bin/channel_member.rs::cmd_finalize` (`:13182-13185`), validate `next_state.balance_state` and run structural snapshot checks before invoking `verify_all_signatures`.
