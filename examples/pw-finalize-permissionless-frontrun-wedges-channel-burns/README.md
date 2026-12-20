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

# Vulnerability

On L1, `IntmaxRollup.withdrawNative(ws, withdrawalProver, compactProof)` (`contracts/src/IntmaxRollup.sol:1820-1838`) and `IntmaxRollup.withdrawERC20(ws, withdrawalProver, compactProof)` (`contracts/src/IntmaxRollup.sol:1856-1871`) are permissionless. Their shared verifier `_verifyWithdrawalSet` (`contracts/src/IntmaxRollup.sol:1924-1969`) binds the `withdrawalProver` calldata argument to the proof's `pisHash` (`contracts/src/IntmaxRollup.sol:1967-1968`), never to `msg.sender`. Any Ethereum account holding the calldata can submit the payout, set `withdrawalNullifierUsed[w.nullifier] = true` via `_consumeWithdrawalGuard` (`contracts/src/IntmaxRollup.sol:1914-1917`), emit `NativeWithdrawn` (`contracts/src/IntmaxRollup.sol:261`) or `Erc20Withdrawn` (`contracts/src/IntmaxRollup.sol:607-613`), and credit the proved recipient. A second submission reverts with `WithdrawalNullifierUsed()`.

Off-chain, however, `PartialWithdrawalPayoutStore` (`src/partial_withdrawal_payout.rs`) and `channel_member pw-finalize` (`cmd_pw_finalize` / `run_partial_withdrawal_payout` in `src/bin/channel_member.rs:19834, 19949`) assume that only the local broadcaster's own transaction may consume the nullifier, and permanently fail closed with no reconciliation path if another transaction consumes it first:

1. **Vector A — Unprivileged L1 mempool front-running (after `payout_broadcast` is journaled):**
   When `pw-finalize` persists a `BroadcastIntent` and broadcasts `withdrawNative` / `withdrawERC20`, `reconcile_confirmed_l1_call` (`src/bin/channel_member.rs:20875-20908`) returns the relay's reverted receipt from `current.payout_tx_hashes` (or by scanning canonical blocks for `(caller, nonce)`). `store.confirm_payout` (`src/bin/channel_member.rs:20231-20233`) then fails in `validate_payout_confirmation` (`src/partial_withdrawal_payout.rs:816-831`), which permanently rejects `!receipt.success` with `PartialWithdrawalPayoutError::InvalidRequest("payout receipt failed or targets the wrong chain/rollup/function")`. Even if `reconcile_confirmed_l1_call` returned `None`, `src/bin/channel_member.rs:20087-20092` unconditionally aborts via `die(...)` when `chain_state.nullifier_used` is `true`.

2. **Vector B — Honest user submitting `payout-receipt` early (before `payout_broadcast` is journaled):**
   Both `GET /api/v1/channel/:ch/partial-withdrawal/payout-receipt` (`api/routes/partial-withdrawal.js:68-86`, documented as self-sufficient at lines `64-66`) and `GET /api/pw-payout-receipt` (`hosting/wallet/wallet-relay.js:1822-1837`, linked from `hosting/wallet/wallet-live.html:2514-2518`) serve the payout proof as soon as proving finishes—before `pw-finalize` calls `mark_payout_broadcast` (`src/bin/channel_member.rs:20152-20154`). When `candidate.payout_broadcast.is_none() && state.nullifier_used == true`, `partial_withdrawal_resume_action` (`src/partial_withdrawal_payout.rs:237-260`) permanently returns `Err(PartialWithdrawalPayoutError::Conflict("withdrawal nullifier is used but no durable payout broadcast intent exists"))`.

In both vectors, `pw_payout_store.bin` (`src/bin/channel_member.rs:19996`) remains stuck with `!active.is_complete()`. `PartialWithdrawalPayoutStore::prepare` (`src/partial_withdrawal_payout.rs:325-342`) refuses every new candidate while `!active.is_complete()`. The settlement loop (`hosting/wallet/pw-settlement.js:84-140`) retries indefinitely on the same failure, the `partial_withdrawal` ticket never reaches its terminal state `settle_done` (`api/lib/tickets.js:6-10`), and `api/lib/burn-operation.js:33-36` rejects every subsequent partial withdrawal on the channel with HTTP 409 (`resolve the active partial withdrawal before burning again`).

# Exploit

This vulnerability is exploitable whenever a partial withdrawal on a channel has produced a valid payout proof targeting an anchor state root finalized on `IntmaxRollup`:

1. **Vector A — Zero-capital L1 mempool front-running** (attacker: any unprivileged Ethereum EOA monitoring the public mempool; no channel membership, relay access, cryptographic break, or capital beyond gas for a single `withdrawNative` / `withdrawERC20` call):
   - Any user on the channel performs a partial withdrawal.
   - When the relay's `pw-finalize` persists `BroadcastIntent` (`src/bin/channel_member.rs:20145-20154`) and broadcasts `withdrawNative(ws, withdrawalProver, compactProof)` or `withdrawERC20(...)`, the observer copies the exact calldata from the public mempool and submits it to `IntmaxRollup` from its own EOA with a higher priority fee.
   - The observer's transaction mines first, sets `withdrawalNullifierUsed[nullifier] = true`, credits the proved recipient, and debits escrow once.
   - The relay's transaction mines second and reverts with `WithdrawalNullifierUsed()` (`status = 0`).
   - `pw-finalize` persists the reverted transaction hash (`src/bin/channel_member.rs:20192-20194`), reads the failed receipt, and calls `store.confirm_payout(...)` (`src/bin/channel_member.rs:20231-20233`), which fails permanently in `validate_payout_confirmation` (`src/partial_withdrawal_payout.rs:816-831`).
   - Every subsequent retry via `hosting/wallet/pw-settlement.js:84-140` finds the same reverted receipt in `current.payout_tx_hashes` (or dies at `src/bin/channel_member.rs:20087-20092`), keeping `pw_payout_store.bin` non-complete and causing `api/lib/burn-operation.js:33-36` to reject all future partial withdrawals on the channel with HTTP 409 until manual operator filesystem recovery.

2. **Vector B — Honest user self-payout via `payout-receipt`** (no attacker required; triggered by following the documented self-payout workflow):
   - A user initiates a partial withdrawal; the relay proves it and exposes `pw_artifacts.json`, `pw_producer.json`, and `burn_cosigned.json` via `GET /api/v1/channel/:ch/partial-withdrawal/payout-receipt` or `GET /api/pw-payout-receipt`.
   - Once the anchor finalizes, the user runs `ROLLUP=<rollup> channel_member pw-finalize <rpc_url>` with their own L1 key before the relay runs `mark_payout_broadcast`.
   - When the relay's `pw-finalize` later runs, it sees `candidate.payout_broadcast.is_none() && state.nullifier_used == true`, hits `partial_withdrawal_resume_action` (`src/partial_withdrawal_payout.rs:237-260`) -> `Err(PartialWithdrawalPayoutError::Conflict("withdrawal nullifier is used but no durable payout broadcast intent exists"))`, and permanently wedges the channel's partial-withdrawal pipeline in the same way.

# Reproduction

- **Solidity PoC (unmodified L1 contract):** `contracts/test/pw-finalize-permissionless-frontrun-wedges-channel-burns.t.sol` (symlinked at `examples/pw-finalize-permissionless-frontrun-wedges-channel-burns/pw-finalize-permissionless-frontrun-wedges-channel-burns.t.sol`) inherits `WithdrawNativeE2EBase`, runs the real fixture lifecycle against unmodified `IntmaxRollup` with real pinned MLE/WHIR verifier adapters (`PinnedMleVerifierV2`) loaded from `contracts/test/data/` (`lifecycle.json`, `lifecycle_validity_mle.json`, `lifecycle_validity_mle_config.json`, `withdrawal_mle.json`, `withdrawal_mle_config.json`, and `withdrawal_payout.json`, generated programmatically by `cargo run --bin generate_withdrawal_fixture --release`), and proves that:
  1. A zero-balance `mempoolObserver` EOA submits the relay's exact `withdrawNative` calldata first; it succeeds, sets `withdrawalNullifierUsed[nullifier] == true`, credits `pendingWithdrawals[recipient]`, and debits `totalEscrowed` once.
  2. The `intendedRelay`'s identical `withdrawNative` call reverts with `IntmaxRollup.WithdrawalNullifierUsed.selector`, leaving `pendingWithdrawals` and `totalEscrowed` unchanged.
- **Mock boundary:** Only the repository test helper `TestProofDaVerifier` (`contracts/test/helpers/ProofDaTestHelper.sol`) and `vm.blobhashes` stand in for blob-DA verification while posting lifecycle blocks, matching `WithdrawNativeE2EBase.sol`. The test self-skips if the fixture files are absent.
- **Run the Solidity PoC from `contracts/`:**

```bash
cargo run --release --example pw-finalize-permissionless-frontrun-wedges-channel-burns
cd contracts && forge test --match-path test/pw-finalize-permissionless-frontrun-wedges-channel-burns.t.sol -vv
```

- **Off-chain Rust evidence:** Running the crate's existing unit test exercises `partial_withdrawal_payout_resume_is_proof_only` (`src/partial_withdrawal_payout.rs:1381-1404`), which directly asserts that `partial_withdrawal_resume_action(&fresh, state(true))` returns `Err(PartialWithdrawalPayoutError::Conflict(_))` (Vector B):

```bash
cargo test --release --features authenticated-tail-receive --lib --offline partial_withdrawal_payout
```

# Fix

When `withdrawalNullifierUsed(candidate.artifacts.withdrawal.nullifier)` is `true` at a finalized L1 checkpoint—whether `candidate.payout_broadcast` is absent (Vector B), the locally broadcast transaction reverted (Vector A), or `reconcile_confirmed_l1_call` returned `None`—reconcile the payout by querying finalized `IntmaxRollup` logs for `NativeWithdrawn(address indexed recipient, uint256 amount, bytes32 indexed nullifier, uint64 blockNumber)` or `Erc20Withdrawn(address indexed recipient, uint32 indexed tokenIndex, uint256 amount, bytes32 indexed nullifier, uint64 blockNumber)` matching the proof-committed `(recipient, token_index, amount, nullifier)`.

Because `IntmaxRollup`'s single-use nullifier and emitted event guarantee that the proved recipient was credited on L1 regardless of which EOA paid gas, accept that finalized external payout in `PartialWithdrawalPayoutStore`—recording the external transaction hash, block hash, and finalized checkpoint instead of requiring `receipt.from == intent.caller`, `receipt.success`, or a pre-broadcast `credit_after - credit_before` delta (which does not exist in Vector B and can also mismatch if the recipient pulls before finality)—and advance the candidate to `ContinueAfterPayout` / `recipient_pull_delegated` (via `mark_recipient_pull_delegated`). This preserves crash-safe verification (chain ID, rollup address, finalized checkpoint coverage, finalized anchor root, and exact event parameters) while eliminating permanent channel wedging from permissionless submission.
