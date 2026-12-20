# Severity

High

# Kind of Vulnerability

Liveness

# User story

Suppose Alice opens a payment channel with Bob. Behind the scenes, Bob's coordinator asks Alice's wallet to sign the channel's initial state, which includes a tiny stray number in an unused token slot that is supposed to be empty. Alice's wallet checks her own balance and keys, accepts the initial state, and signs it.

Later, Alice deposits money into the channel. If Bob ever goes offline or refuses to cooperate, the system is supposed to let Alice safely close the channel on-chain (including through the 24-hour auto-close path) and withdraw her funds. Instead, when anyone tries to close the channel, the on-chain verifier always rejects the close because the signed initial state's unused slot does not match the empty-padded balance record backed on-chain. Every close attempt fails the same way—cooperative close, challenge replacement, and auto-close alike—so a single uncooperative participant can hold Alice's deposited funds hostage indefinitely unless everyone later cooperates on a manual burn transfer.

# Eligibility

This vulnerability breaks the protocol's liveness and completeness guarantee for channel closure: a single stalling co-signer can hold all channel escrow hostage indefinitely past the intended 24-hour auto-close window. It affects production signing, proving, and L1 settlement code (`src/wasm_wallet.rs`, `src/circuits/channel/close_circuit.rs`, `src/circuits/channel/close_asset_backing_circuit.rs`, `contracts/src/ChannelSettlementVerifier.sol`, `contracts/src/ChannelSettlementManager.sol`, and `contracts/src/CloseFundingMaterializer.sol`), requires no privileged L1 role or cryptographic break, and violates the documented single-co-signer stalling guarantee. Note: the genesis-signing admission gap (missing `channel_fund.amounts` validation in `wallet_sign_state`) is the underlying root cause; this report documents how a nonzero inactive padding value propagates into an unbackable close-time `IMTF` digest and permanently bricks every L1 close path.

# Vulnerability

The token-funds digest (`IMTF`, domain `TOKEN_FUNDS_DIGEST_DOMAIN`) is a fixed-width 92-word `keccak256` preimage over `[TOKEN_FUNDS_DIGEST_DOMAIN, token_registry(10), token_count, amounts(10 x U256)]`. Both Rust (`src/common/channel.rs:582-595`) and Solidity (`contracts/src/ChannelSettlementVerifier.sol:291-312`, `contracts/src/CloseFundingMaterializer.sol:726-740`) always hash all ten slots regardless of `token_count`.

When a channel's N-of-N-signed state has `token_count = k < 10` and a nonzero value in an unused slot `channel_fund.amounts[t]` for some `t >= k`, the L1 close pipeline becomes permanently bricked:

1. **Genesis admission accepts nonzero `channel_fund.amounts` padding:** `wallet_sign_state` (`src/wasm_wallet.rs:293-353`) verifies `state.digest`, `slot`, genesis `(epoch == 1, state_version == 0)`, `balance_state.validate()` (`src/common/balance_state.rs:781-816`, which only validates `balance_state.token_registry` padding and does not include `channel_fund.amounts`), exit-key digests, active ciphertext shape, its own recipient/Regev key, and own-slot decryption. It never checks that `state.channel_fund.amounts` is zero-padded beyond `token_count` (or matches genesis balances). An honest browser co-signer therefore signs the malformed genesis, yielding an N-of-N signed state.
2. **State transitions preserve the nonzero tail:** `ensure_funds_unchanged_except` (`src/circuits/channel/state_update_verifier.rs:2068-2084`) and `ensure_same_channel_fund` (`src/circuits/channel/state_update_verifier.rs:2194-2204`) forbid changing any non-resolved `channel_fund.amounts[t]`, so the nonzero inactive slot persists into every successor state of the channel.
3. **`ChannelCloseCircuit` hashes the unconstrained full vector:** `ChannelCloseCircuit` builds the monotone `token_active_bits` prefix (`src/circuits/channel/close_circuit.rs:612-629`), but only uses it to gate duplicate-registry checks (`:639-645`). It leaves inactive `token_registry[t]` and `channel_fund_amounts[t]` unconstrained; its comment at `:637-638` claiming inactive positions are zero-padded by construction does not hold for `channel_fund.amounts` (only `token_registry` is zero-checked natively by `BalanceState::validate()`). `fill_witness` copies `state.channel_fund.amounts` verbatim (`:1072-1074`), and the `IMTF` recompute (`:779-789`) hashes all ten slots.
4. **`CloseAssetBackingCircuit` can only attest a zero-padded, escrow-backed `IMTF`:** `CloseAssetBackingCircuit` explicitly zeroes inactive `token_registry[t]` and `fund_amounts[t]` (`src/circuits/channel/close_asset_backing_circuit.rs:561-573`) and rebuilds the channel's real `private_state.asset_tree_root` from the canonical empty root over the active prefix (`:586-614`). In `CloseFundingMaterializer`, `attestSignedHeadBacking` (`contracts/src/CloseFundingMaterializer.sol:388-406`) records receipts keyed by `_backingStatementKey` (`:687-704`), which hashes `(BACKING_STATEMENT_DOMAIN, block.chainid, address(this), address(rollup), manager, channelId, settledTxChain, tokenFundsDigest)`. Because `CloseAssetBackingCircuit` binds `fund_amounts` to the real `asset_tree_root` and forces inactive slots to zero, no valid `CloseAssetBacking` proof can ever produce the signed full-vector `IMTF` (by keccak collision resistance).
5. **Every L1 close path reverts `BackingProofNotAttested`:** `ChannelSettlementManager.submitCloseIntent` (`contracts/src/ChannelSettlementManager.sol:1106-1112`) delegates to `_checkCloseProof` (`:1815-1853`), which verifies the close proof (with `ChannelSettlementVerifier._expectedCloseLimbs` at `contracts/src/ChannelSettlementVerifier.sol:389-392` recomputing `IMTF` over the full supplied arrays), extracts the strict-bound `IMTF` limbs `95..102`, and calls `closeFundingMaterializer.requireSignedHeadBacking(uint32(channelId), intent.finalSettledTxChain, fundsDigest)` (`contracts/src/CloseFundingMaterializer.sol:430-454`). Because the malformed state's `IMTF` can never be attested, `requireSignedHeadBacking` reverts `BackingProofNotAttested` for every state of the channel (cooperative close, replacement close, and 24-hour auto-close). The native close-funding builder also refuses such a head with `"inactive fund-vector positions must be zero"` (`src/close_funding.rs:151-158`).
6. **Defense-in-depth note on `_finalizeClose` / `_materialize`:** `ChannelSettlementManager._finalizeClose` (`contracts/src/ChannelSettlementManager.sol:1522-1532`) records per-token caps only for `t < tc` while hashing the full `pendingClose.channelFundAmounts` into `finalizedTokenFundsDigest`. `CloseFundingMaterializer._materialize` (`contracts/src/CloseFundingMaterializer.sol:625-639`) reconstructs zero-initialized arrays over `i < tokenCount` and re-hashes with `_tokenFundsDigest`, so even if a malformed close were somehow finalized with a hypothetical backing receipt for the full-vector digest, materialization would still revert `ChannelExitTokenFundsDigestMismatch`. (This secondary path is unreachable under current admission because `requireSignedHeadBacking` already blocks close.)
7. **Generalization:** Because `CloseAssetBackingCircuit` binds `fund_amounts` to the real `private_state.asset_tree_root`, the same permanent close-lane brick occurs for *any* phantom `channel_fund.amounts` offset signed at genesis (including an active slot), not only an inactive padding slot.

Note that simply constraining the inactive tail to zero in `ChannelCloseCircuit` does *not* unbrick an already-signed malformed channel: proving close would then fail inside the circuit rather than at L1 admission.

# Exploit

**Who and preconditions:** Any malicious coordinator or co-signer can trigger this with no privileged L1 role, validator collusion, or cryptographic attack, whenever:

- A channel's genesis `ChannelState` is prepared with `token_count < 10` and a nonzero value in an inactive `channel_fund.amounts[t]` slot (`t >= token_count`) — or any phantom offset in `channel_fund.amounts` that does not match the escrowed balance state.
- An honest browser co-signer signs that genesis via `wallet_sign_state` (which omits `channel_fund.amounts` validation) and the remaining co-signers sign as well, producing an N-of-N state.
- At least one participant subsequently refuses to cooperate on a manual burn-lane exit while funds are escrowed in the channel.

**Attack steps:**

1. The malicious coordinator/co-signer constructs a genesis `ChannelState` (epoch `1`, `state_version == 0`, `token_count = 1`, `token_registry = [0, 0, ...]`) with valid member keys, ciphertexts, and slot-0 balance, sets an inactive slot such as `channel_fund.amounts[1] = 1` (or any nonzero `X`), and recomputes `state.digest = state.signing_digest()`.
2. The honest browser co-signer calls `wallet_sign_state` (`src/wasm_wallet.rs:293-353`) on the malformed genesis. Because `balance_state.validate()` checks only `token_registry` padding and `wallet_sign_state` never inspects `channel_fund.amounts`, the honest wallet signs it. The malicious co-signer signs as well, yielding a valid N-of-N genesis.
3. The channel is registered on L1 and receives deposits. Every subsequent transition preserves `channel_fund.amounts[1] = X` because `ensure_funds_unchanged_except` and `ensure_same_channel_fund` forbid mutating non-resolved slots.
4. When any party attempts to close (cooperative close, challenge replacement, or the 24-hour auto-close head), the close proof commits to the full-vector `IMTF` including `amounts[1] = X`, whereas any `CloseAssetBacking` proof over the real `asset_tree_root` produces an `IMTF` with `amounts[1] = 0`.
5. `ChannelSettlementManager.submitCloseIntent` reverts `BackingProofNotAttested` in `requireSignedHeadBacking` for every state of the channel. The malicious co-signer then stalls on any manual burn-lane exit, holding all escrowed funds hostage indefinitely past the 24-hour auto-close window.

# Reproduction

Two standalone PoCs are included and generate all inputs programmatically:

1. **Solidity L1 PoC:** `contracts/test/channel-close-inactive-token-padding-imtf-freeze.t.sol` (symlinked at `examples/channel-close-inactive-token-padding-imtf-freeze/channel-close-inactive-token-padding-imtf-freeze.t.sol`) exercises the unmodified production `ChannelSettlementVerifier`, `CloseFundingMaterializer`, and `IntmaxRollup` contracts (mocking only the external MLE proof adapters via `MockPinnedMleVerifierV2` and the Manager getters via the existing `LyingManager` stub from `MaterializerTrustBoundary.t.sol`). It shows that:
   - With `token_count = 1`, `registry = [0, ...]`, and `amounts = [75, 1, 0, ...]`, `verifier.tokenFundsDigest` produces two distinct digests (`closeImtf != zeroPadImtf`).
   - After attesting `zeroPadImtf` on `CloseFundingMaterializer`, `hasSignedHeadBacking` returns `true` for `zeroPadImtf` and `false` for `closeImtf`, and `requireSignedHeadBacking(CHANNEL_ID, SETTLED_CHAIN, closeImtf)` reverts `BackingProofNotAttested` while `zeroPadImtf` is accepted.
   - Even if a close were finalized with `finalizedTokenFundsDigest = closeImtf` and active-prefix storage `(tokenCount = 1, amount = 75)`, `materializeSignedHead` reverts `ChannelExitTokenFundsDigestMismatch`, leaving `materializedChannelExit(CHANNEL_ID) == 0` and all `5 ether` locked in `rollup.totalEscrowed()`.

Run from `contracts/`:

```bash
forge test --match-path test/channel-close-inactive-token-padding-imtf-freeze.t.sol -vv
```

Verified output (exit code `0`):

```text
Ran 1 test for test/channel-close-inactive-token-padding-imtf-freeze.t.sol:ChannelCloseInactiveTokenPaddingImtfFreezeTest
[PASS] test_inactiveTokenPaddingDivergesCloseImtfAndBricksCloseAdmission() (gas: 1320787)
Logs:
  close-side IMTF (full signed vector, amounts[1]=1): 0x6dfcf3385e306c47ba73bd9aa945dbffb13ac335da167e6f90955e4d6862a558
  zero-padded backing IMTF (amounts[1]=0): 0x0b333031f9dddb79a26f0b786daca62ffb1f839a6b2aef9df9c6134f5770c491
  PASS: requireSignedHeadBacking(closeImtf) reverted BackingProofNotAttested
  PASS: requireSignedHeadBacking(zeroPadImtf) accepted
  PASS: materializeSignedHead(forced closeImtf) reverted ChannelExitTokenFundsDigestMismatch
  locked rollup.totalEscrowed() wei: 5000000000000000000

Suite result: ok. 1 passed; 0 failed; 0 skipped; finished in 3.44ms (781.21µs CPU time)
```

2. **Companion Rust PoC:** `examples/channel-close-inactive-token-padding-imtf-freeze/main.rs` (enabled via the off-by-default `poc-imtf-wasm-wallet` Cargo feature flag exposing `wasm_wallet` on native targets, configured via `required-features` in `Cargo.toml`) demonstrates `wallet_sign_state(0)` signing a malformed genesis with `amounts[1] = 1`, both `IMTF` digests matching the Solidity test byte-for-byte, and `build_close_funding_proposal` rejecting the malformed head.

Run from the repository root:

```bash
cargo run --release --features poc-imtf-wasm-wallet --example channel-close-inactive-token-padding-imtf-freeze
```

Verified output (exit code `0`):

```text
RUST wallet_sign_state(0) signed malformed genesis (token_count=1, amounts[0]=75, amounts[1]=1); verify_all_signatures OK
RUST close-side full-vector IMTF = 0x6dfcf3385e306c47ba73bd9aa945dbffb13ac335da167e6f90955e4d6862a558
RUST zero-padded IMTF = 0x0b333031f9dddb79a26f0b786daca62ffb1f839a6b2aef9df9c6134f5770c491
RUST build_close_funding_proposal rejected malformed head: inactive fund-vector positions must be zero
```

# Fix

1. **Fix the genesis admission gap (primary fix):** Validate `state.channel_fund.amounts` at genesis signing time in `wallet_sign_state` (`src/wasm_wallet.rs:293-353`)—and ideally via a shared `ChannelState::validate()` helper used across all genesis acceptance paths—requiring inactive slots `channel_fund.amounts[token_count..]` to be zero and active genesis fund amounts to match the expected genesis balances (e.g., all zero before deposits, or verified against the genesis balance state). This prevents both inactive-tail and active-slot phantom `channel_fund.amounts` offsets from being signed.
2. **Constrain inactive slots in `ChannelCloseCircuit` (defense-in-depth / hygiene):** Mirror `CloseAssetBackingCircuit` (`src/circuits/channel/close_asset_backing_circuit.rs:561-573`) in `src/circuits/channel/close_circuit.rs:612-645` by enforcing `inactive * token_registry[t] == 0` and `inactive * channel_fund_amounts[t].limb == 0`, matching the invariant claimed by the comment at `:637-638`. (On its own, this does not unbrick an already-signed malformed channel.)
3. **Fail closed on L1 as defense-in-depth:** In `ChannelSettlementManager` (`submitCloseIntent` at `:1106-1112` and `_finalizeClose` at `:1522-1532`), explicitly reject any `intent.tokenRegistry[t] != 0` or `intent.channelFundAmounts[t] != 0` for `t >= intent.tokenCount`, eliminating the latent mismatch where `_finalizeClose` stores only `t < tc` while hashing all ten slots.
