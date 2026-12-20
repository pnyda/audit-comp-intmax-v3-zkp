# Severity

High

# Kind of Vulnerability

DoS

# User story

Imagine Alice and Carol both use a shared payment channel through a wallet relay. Alice starts a partial withdrawal to move some of her funds back to Ethereum Layer 1. Behind the scenes, the relay generates a valid cryptographic proof and sends the payout transaction to Ethereum so the contract credits Alice's balance.

Because anyone on Ethereum is allowed to submit that valid payout proof, two ordinary situations break the relay permanently:

- **Anyone watching the Ethereum mempool can copy the pending transaction and pay a slightly higher gas fee so it lands first.** Alice still gets credited on-chain, but the relay's copy of the transaction fails because the payout was already processed.
- **Alice herself can download her payout receipt and submit it early using her own Ethereum key**, following the wallet's documented self-payout flow before the relay sends its transaction.

In either case, the relay cannot recognize that Alice's payout already succeeded on-chain. It gets stuck retrying forever, keeps the withdrawal marked as unfinished, and blocks **every** future partial withdrawal on the channel—not just for Alice, but for Carol and every other user sharing that channel. Partial withdrawals remain frozen until an operator manually inspects and deletes internal relay state files.

# Eligibility

This vulnerability is in scope for the INTMAX V3 audit competition as a High-severity griefing / denial-of-service issue affecting the production L1 withdrawal flow (`contracts/src/IntmaxRollup.sol`) and the production partial-withdrawal payout orchestrator (`src/partial_withdrawal_payout.rs`, `src/bin/channel_member.rs`, `api/routes/partial-withdrawal.js`, `hosting/wallet/wallet-relay.js`, and `api/lib/burn-operation.js`).

An unprivileged L1 observer with zero channel access and zero capital (only gas for a single front-run transaction) can indefinitely freeze all partial withdrawals on a target channel (>= 24 hours, until manual operator filesystem recovery). The same permanent channel freeze also occurs without an attacker when an honest user follows the documented `GET /payout-receipt` self-payout workflow. It is not covered by the known issues, intended-behaviour exclusions, or prior findings.

# What

On L1, `IntmaxRollup.withdrawNative(ws, withdrawalProver, compactProof)` (`contracts/src/IntmaxRollup.sol:1820-1838`) and `IntmaxRollup.withdrawERC20(ws, withdrawalProver, compactProof)` (`contracts/src/IntmaxRollup.sol:1856-1871`) are permissionless. Their shared verifier `_verifyWithdrawalSet` (`contracts/src/IntmaxRollup.sol:1924-1969`) binds the `withdrawalProver` calldata argument to the proof's `pisHash` (`contracts/src/IntmaxRollup.sol:1967-1968`), never to `msg.sender`. Any Ethereum account holding the calldata can submit the payout, set `withdrawalNullifierUsed[w.nullifier] = true` via `_consumeWithdrawalGuard` (`contracts/src/IntmaxRollup.sol:1914-1917`), emit `NativeWithdrawn` / `Erc20Withdrawn`, and credit the proved recipient. A second submission reverts with `WithdrawalNullifierUsed()`.

Off-chain, however, `PartialWithdrawalPayoutStore` (`src/partial_withdrawal_payout.rs`) and `channel_member pw-finalize` (`src/bin/channel_member.rs`) assume that only the local broadcaster's own transaction may consume the nullifier, and permanently fail closed with no reconciliation path if another transaction consumes it first:

1. **Vector A — Unprivileged L1 mempool front-running:**
   When `pw-finalize` persists a `BroadcastIntent` and broadcasts `withdrawNative` / `withdrawERC20`, any mempool observer can copy the exact calldata and submit it first from another EOA. The attacker's transaction succeeds and consumes the nullifier; the relay's transaction mines second and reverts (`status = 0`). On every retry, `reconcile_confirmed_l1_call` (`src/bin/channel_member.rs:20875-20908`) returns the relay's reverted receipt from `current.payout_tx_hashes` (or by scanning blocks for `(caller, nonce)`). `store.confirm_payout` (`src/bin/channel_member.rs:20231-20233`) then fails in `validate_payout_confirmation` (`src/partial_withdrawal_payout.rs:816-831`), which permanently rejects `!receipt.success` with `InvalidRequest("payout receipt failed or targets the wrong chain/rollup/function")`. Even if `reconcile_confirmed_l1_call` returned `None`, `src/bin/channel_member.rs:20087-20092` unconditionally aborts when `chain_state.nullifier_used` is `true`.

2. **Vector B — Honest user submitting `payout-receipt` before the relay broadcasts:**
   Both `GET /api/v1/channel/:ch/partial-withdrawal/payout-receipt` (`api/routes/partial-withdrawal.js:68-86`) and `GET /api/pw-payout-receipt` (`hosting/wallet/wallet-relay.js:1822-1838`, linked from `hosting/wallet/wallet-live.html:2514-2518`) serve the self-sufficient payout proof as soon as proving finishes—before `pw-finalize` has persisted `payout_broadcast`. If the burner runs `channel_member pw-finalize` with their own L1 key before the relay calls `pw-finalize`, `withdrawalNullifierUsed[nullifier]` is already `true` when the relay runs. `partial_withdrawal_resume_action` (`src/partial_withdrawal_payout.rs:237-260`) sees `candidate.payout_broadcast.is_none() && state.nullifier_used == true` and permanently returns `Err(PartialWithdrawalPayoutError::Conflict("withdrawal nullifier is used but no durable payout broadcast intent exists"))`.

In both vectors, `pw_payout_store.bin` remains stuck with `!active.is_complete()`. `PartialWithdrawalPayoutStore::prepare` (`src/partial_withdrawal_payout.rs:325-342`) refuses every new candidate while `!active.is_complete()`. The settlement loop (`hosting/wallet/pw-settlement.js:84-140`) retries indefinitely on the same failure, the `partial_withdrawal` ticket never reaches its terminal state `settle_done` (`api/lib/tickets.js:6-10`), and `api/lib/burn-operation.js:33-36` rejects every subsequent partial withdrawal on the channel with HTTP 409 (`resolve the active partial withdrawal before burning again`).

**Proof of Concept:**

- **Solidity PoC (unmodified L1 contract):** `contracts/test/pw-finalize-permissionless-frontrun-wedges-channel-burns.t.sol` (symlinked at `examples/pw-finalize-permissionless-frontrun-wedges-channel-burns/pw-finalize-permissionless-frontrun-wedges-channel-burns.t.sol`) inherits `WithdrawNativeE2EBase`, runs the real fixture lifecycle against unmodified `IntmaxRollup` with real pinned MLE/WHIR verifier adapters (`lifecycle.json`, `lifecycle_validity_mle.json`, `withdrawal_mle.json`, and `withdrawal_payout.json`, generated programmatically by the repository's `cargo run --bin generate_withdrawal_fixture --release`), and proves that:
  1. A zero-balance `mempoolObserver` EOA submits the relay's exact `withdrawNative` calldata first; it succeeds, sets `withdrawalNullifierUsed[nullifier] == true`, credits `pendingWithdrawals[recipient]`, and debits `totalEscrowed` once.
  2. The `intendedRelay`'s identical `withdrawNative` call reverts with `IntmaxRollup.WithdrawalNullifierUsed.selector`, leaving `pendingWithdrawals` and `totalEscrowed` unchanged.
- **Mock boundary:** Only the repository test helper `TestProofDaVerifier` and `vm.blobhashes` stand in for blob-DA verification while posting lifecycle blocks, matching `WithdrawNativeE2E.t.sol`.
- **Off-chain Rust evidence:** Running `cargo test --release --features authenticated-tail-receive --lib --offline partial_withdrawal_payout` executes `partial_withdrawal_payout_resume_is_proof_only` (`src/partial_withdrawal_payout.rs:1381-1404`), which directly asserts that `partial_withdrawal_resume_action(&fresh, state(true))` returns `Err(PartialWithdrawalPayoutError::Conflict(_))`.

Run the Solidity PoC from `contracts/`:

```bash
forge test --match-path test/pw-finalize-permissionless-frontrun-wedges-channel-burns.t.sol -vv
```

# When

This vulnerability holds whenever:

- A partial withdrawal on a channel has produced a valid payout proof targeting an anchor state root finalized on `IntmaxRollup`.
- Either (a) any L1 observer copies the relay's pending `withdrawNative` or `withdrawERC20` calldata from the public mempool and submits it first with a higher gas price before the relay's transaction mines, or (b) the user (or any third party holding the receipt from `GET /payout-receipt` or `GET /api/pw-payout-receipt`) submits the payout on L1 before the relay persists its `payout_broadcast` intent.

# Who

- **Vector A:** Any unprivileged Ethereum account monitoring the public mempool. No channel membership, relay access, cryptographic break, or capital beyond gas for a single `withdrawNative` / `withdrawERC20` call is required.
- **Vector B:** Any honest user following the wallet's documented `payout-receipt` self-payout workflow. No attacker is required.

# Recommendation

When `withdrawalNullifierUsed(candidate.artifacts.withdrawal.nullifier)` is `true` at a finalized L1 checkpoint—whether `candidate.payout_broadcast` is absent (Vector B) or the locally broadcast transaction reverted (Vector A)—reconcile the payout by querying finalized `IntmaxRollup` logs for `NativeWithdrawn(recipient, amount, nullifier, blockNumber)` or `Erc20Withdrawn(recipient, tokenIndex, amount, nullifier, blockNumber)` matching the proof-committed `(recipient, token_index, amount, nullifier)`.

Because `IntmaxRollup`'s single-use nullifier and emitted event guarantee that the proved recipient was credited on L1 regardless of which EOA paid gas, accept that finalized external payout in `PartialWithdrawalPayoutStore` (recording the external transaction hash, block hash, and checkpoint instead of requiring `receipt.from == intent.caller` and `receipt.success`) and advance the candidate to `ContinueAfterPayout` / `recipient_pull_delegated`. This preserves crash-safe verification while eliminating permanent channel wedging from permissionless submission.
