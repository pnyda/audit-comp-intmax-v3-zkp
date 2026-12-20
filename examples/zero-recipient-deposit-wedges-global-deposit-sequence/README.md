# Severity

High

# Kind of Vulnerability

Liveness

# User story

Anyone on Ethereum can send a single zero-cost transaction to the rollup contract that deposits 0 ETH to an empty (all-zero) recipient address. The rollup contract accepts this transaction and assigns it the next position in the global deposit queue.

However, the off-chain service responsible for processing deposits in strict order refuses to accept any deposit whose recipient address is all zeros. Because every deposit on the rollup must be processed one after another without skipping any position, that single empty deposit gets permanently stuck at the front of the line. Every legitimate user who deposits ETH or tokens afterwards has their funds held in the rollup contract, unable to be credited to their channel until operators deploy a code fix or redeploy the rollup. The attack costs nothing beyond gas for one transaction, requires no special permissions, and can be repeated immediately after any manual cleanup.

# Eligibility

This vulnerability is an admission mismatch spanning the production L1 rollup contract (`contracts/src/IntmaxRollup.sol`), the production Rust block producer (`src/block_producer.rs`, `src/block_producer_service.rs`, `src/bin/block_producer_service.rs`), the journal-only CLI parser (`src/bin/channel_member.rs`), and the public-chain deposit sequencer (`api/lib/deposit-sequencer.js`, wired from `hosting/wallet/wallet-relay.js`).

It should be noted transparently for scope review that the permanent wedge emerges from the composition of the L1 contract and the off-chain deposit pipeline:

- In `contracts/src/IntmaxRollup.sol`, `deposit()` accepts `recipient == bytes32(0)` with `amount == 0` and `msg.value == 0`, consuming a sequential `depositIndex` and emitting `Deposited`. That L1 behavior alone would be harmless without the off-chain requirement.
- In `src/block_producer.rs`, `ProductionBlockProducer::produce_deposit_block()` unconditionally rejects `recipient == Bytes32::default()` and enforces strict contiguous `deposit_index == self.witness.deposit_counts`.
- In `api/lib/deposit-sequencer.js`, `run()` has no error handling around `journal()`, leaves the unjournalable entry persisted in `state.pending[index]`, and retries it indefinitely. Even bypassing `api/lib/deposit-sequencer.js` via `api/lib/deposit-pipeline.js` hits the same producer-side index stall.

Because it is a permissionless, zero-value L1 griefing attack that indefinitely freezes the global deposit lane across every channel served by the shared producer (without stealing funds or affecting already-imported balances), it is rated High rather than Critical. It is distinct from known issues and prior findings concerning zero-amount deposit hygiene or checkpoint-pair registration races (`PendingChainsMoved`).

# Vulnerability

The public-chain relay processes all L1 deposits through a single global, index-ordered pipeline (`api/lib/deposit-sequencer.js:4-22`, documented in `doc/docs/deploy-runbook.md:407-415`). Every deposit emitted by `IntmaxRollup` must be journaled into the shared `block_producer_service` strictly in contiguous `depositIndex` order across all channels at once. The sequencer's `journal()` helper exists specifically so that deposits not belonging to any relay channel still advance the producer index (`api/lib/deposit-sequencer.js:166-174`).

A hard admission mismatch exists between L1 and the block producer:

1. **L1 accepts zero-recipient, zero-value deposits (`contracts/src/IntmaxRollup.sol:1266-1320`):**
   `IntmaxRollup.deposit(bytes32 recipient, uint32 tokenIndex, uint256 amount, bytes32 auxData)` checks only value matching for ETH (`msg.value == amount` when `tokenIndex == ETH_TOKEN_INDEX`) or token registration and measured transfer balance for ERC-20s. It never checks `recipient != bytes32(0)` (unlike `registerChannel`, which rejects zero identities via `_requireValidIdentities` at `contracts/src/IntmaxRollup.sol:1384, 1435-1443`). Calling `deposit(bytes32(0), 0, 0, bytes32(0))` with `msg.value == 0` succeeds, increments `depositCount`, updates `_pendingDepositHashChain`, stores `_depositRecords[idx]`, records a pending-chains checkpoint via `_recordPendingChainsCheckpoint()`, and emits `Deposited(idx, msg.sender, bytes32(0), 0, 0, bytes32(0), newHash)` (`contracts/src/IntmaxRollup.sol:202-210, 1306-1319`).

2. **The journal-only CLI passes the zero recipient through (`src/bin/channel_member.rs:18873-18995`):**
   `inspect_l1_deposit_journal_only` explicitly documents that every deposit, "whatever its recipient," must be journaled "or every later deposit stalls" (`src/bin/channel_member.rs:18873-18878`). It decodes `recipient` via `Bytes32::from_hex` (`src/bin/channel_member.rs:18972-18980`; `src/ethereum_types/u32limb_trait.rs:97-101`), which accepts an all-zero 32-byte word unchanged.

3. **The block producer unconditionally rejects a zero recipient and cannot skip indices (`src/block_producer.rs:366-381`):**

   ```rust
   pub fn produce_deposit_block(
       &mut self,
       request: &ProductionDepositRequest,
       timestamp: u64,
   ) -> Result<Deposit, ProductionBlockProducerError> {
       if request.recipient == Bytes32::default() {
           return Err(ProductionBlockProducerError::InvalidRegistration(
               "deposit recipient must be non-zero".to_string(),
           ));
       }
       if request.deposit_index != self.witness.deposit_counts {
           return Err(ProductionBlockProducerError::WalletAuthorization(format!(
               "L1 deposit index {} is stale or skipped; producer expects {}",
               request.deposit_index, self.witness.deposit_counts
           )));
       }
   ```

   `BlockProducerService::post_deposit` (`src/block_producer_service.rs:1016-1034`) delegates through `apply_and_persist` (`src/block_producer_service.rs:1693-1716`) and `apply_action` (`src/block_producer_service.rs:1804-1806`) to `produce_deposit_block`. When it returns an error, `apply_and_persist` leaves disk and memory state unchanged, and the daemon loop (`src/bin/block_producer_service.rs:389-412`) emits an error response and keeps running with `nextDepositIndex` frozen at the poisoned index.

4. **The deposit sequencer persists and retries the poisoned index indefinitely (`api/lib/deposit-sequencer.js:166-174, 225-262, 267-300`):**
   `run()` persists scanned deposits via `writeState(state)` at line 234 before entering its processing loop (lines 236-257). For the oldest pending entry `i <= next`, if `entry.recipient` does not match any relay channel, `credit()` is skipped and `journal()` is called at line 252. `journal()` has no error handling (unlike `credit()` at lines 205-218). The producer's rejection throws out of `run()` before `state.outcomes` is recorded, `delete state.pending[index]` runs, and `writeState(state)` persists the removal (lines 254-256). Every subsequent 20-second tick (`api/lib/deposit-sequencer.js:302-306`), restart, or browser `importThrough()` call (lines 267-300, wired by `hosting/wallet/wallet-relay.js:1547-1609, 2150-2151`) retries the same index and fails identically.

5. **Alternate import paths cannot bypass the stuck producer index:**
   Both `journalBackingDeposit` (`api/lib/deposit-pipeline.js:165`) and `importL1Deposit` (`api/lib/deposit-pipeline.js:190`) call `producer.postDeposit(...)` directly. Because `produce_deposit_block` has no mechanism to skip an index, any later legitimate deposit index is rejected with `L1 deposit index N is stale or skipped; producer expects K`.

# Exploit

**Prerequisites and attacker profile:**

- Any unprivileged Ethereum account able to pay gas for a single zero-value `IntmaxRollup.deposit` transaction can trigger this attack remotely and permissionlessly. No special state, channel membership, token approval, API credentials, timing window, or privileged role is required.
- The deployment runs `IntmaxRollup` together with the shared `block_producer_service` and, on public chains, the wallet relay's deposit sequencer started when `!isDevnet()` (`hosting/wallet/wallet-relay.js:2150-2151`).
- The attack is repeatable immediately after any manual reset or redeployment as long as the admission mismatch remains.

**Steps:**

1. Submit a zero-value transaction calling `IntmaxRollup.deposit(bytes32(0), 0, 0, bytes32(0))` with `msg.value == 0` (any registered ERC-20 token deposit with `recipient == bytes32(0)` produces the same result).
2. `deposit()` checks `msg.value == amount` (`0 == 0`), increments `depositCount` to `idx`, updates `_pendingDepositHashChain`, stores `_depositRecords[idx]`, records a checkpoint, and emits `Deposited(idx, msg.sender, bytes32(0), 0, 0, bytes32(0), newHash)` (`contracts/src/IntmaxRollup.sol:1278-1319`).
3. Once reorg-safe, the relay's deposit sequencer scans the `Deposited` log into `state.pending[idx]` and persists it via `writeState(state)` (`api/lib/deposit-sequencer.js:123-152, 233-234`). Because `bytes32(0)` matches no relay channel's `deposit_recipient`, `credit()` is skipped and `journal()` runs `channel_member inspect-l1-deposit ... --journal-only <idx>`.
4. `inspect_l1_deposit_journal_only` passes the all-zero recipient unchanged (`src/bin/channel_member.rs:18972-18989`) and `journal()` submits it to `block_producer_service` via `producer.postDeposit(...)`. `produce_deposit_block` rejects it with `deposit recipient must be non-zero` (`src/block_producer.rs:371-375`), throwing out of `run()` at line 252 before `state.pending[idx]` is cleared.
5. Every subsequent 20-second tick, process restart, or browser `POST /api/import-deposit` call (`hosting/wallet/wallet-relay.js:1547-1609`, returning HTTP 500 at line 1607) retries `state.pending[idx]` and fails identically. Every subsequent legitimate deposit (already pending or newly submitted) remains queued behind `idx` and escrowed in `IntmaxRollup`, and direct calls through `api/lib/deposit-pipeline.js` fail with `L1 deposit index N is stale or skipped; producer expects <idx>`.

# Reproduction

Two complementary zero-mock PoCs reproduce both halves of the failure against unmodified production code:

- **Solidity (unmodified `IntmaxRollup`):** `contracts/test/zero-recipient-deposit-wedges-global-deposit-sequence.t.sol` (symlinked at `examples/zero-recipient-deposit-wedges-global-deposit-sequence/zero-recipient-deposit-wedges-global-deposit-sequence.t.sol`) deploys unmodified `IntmaxRollup` wired with real `PinnedMleVerifierV2` adapters (from `FixtureLib.loadMleConfig()` and `FixtureLib.loadWithdrawalMleConfig()`) and real `BlobKZGVerifierExt`, verifies `IntmaxRollup.Deposited.selector` matches the `DEPOSITED_TOPIC0` watched by `api/lib/deposit-sequencer.js:29`, calls `deposit(bytes32(0), 0, 0, bytes32(0))` from an unprivileged EOA with zero ETH, asserts `depositCount` increments and `Deposited` is emitted with `recipient == bytes32(0)`, `tokenIndex == 0`, and `amount == 0`, and confirms a subsequent 1 ETH deposit receives index `beforeCount + 1` and increments `totalEscrowed` to `1 ether` strictly behind the poisoned entry. Run from `contracts/`:

  ```bash
  forge test --match-path test/zero-recipient-deposit-wedges-global-deposit-sequence.t.sol -vv
  ```

- **End-to-end live Anvil + Node.js + real Rust binaries:** `examples/zero-recipient-deposit-wedges-global-deposit-sequence/main.js` spawns a fresh local `anvil` (chain id `31337`), deploys unmodified `IntmaxRollup` with real `PinnedMleVerifierV2` adapters and `BlobKZGVerifierExt` via `contracts/script/Deploy.s.sol:Deploy` (`--broadcast --slow`), runs unmodified `channel_member setup-backing` (with `SETUP_BACKING_EMPTY_GENESIS=1`) to create a real backed channel directory, sends both real L1 deposit transactions (attacker's 0-ETH zero-recipient deposit and Alice's 1-ETH deposit to channel 7's `deposit_recipient`), mines 12 blocks to satisfy `minConfirmations()`, and drives unmodified `api/lib/deposit-sequencer.js`, `api/lib/cli.js`, `api/lib/block-producer.js`, `channel_member inspect-l1-deposit --journal-only`, and `block_producer_service` with zero stubs or `require.cache` overrides. It confirms that: (1) `block_producer_service` rejects index 0 with `deposit recipient must be non-zero` and leaves `nextDepositIndex = 0`; (2) two consecutive `sequencer.run()` calls keep `pending = ['0', '1']` in `producer/deposit-sequencer.json` and reject identically; (3) `sequencer.importThrough()` for legitimate deposit #1 fails with the same error; and (4) posting the CLI-inspected legitimate deposit #1 directly to the producer fails with `stale or skipped; producer expects 0`. On success it prints `RESULT: PASS: zero-recipient deposit on live Anvil permanently wedges the real producer and deposit sequencer` and exits `0`. Run from the repository root (after building both binaries with `cargo build --release --features authenticated-tail-receive --bin block_producer_service --bin channel_member`, or setting `BLOCK_PRODUCER_BIN` / `CHANNEL_MEMBER_BIN`; requires `anvil`, `cast`, and `forge` on `PATH` or under `~/.foundry/bin`):

  ```bash
  node examples/zero-recipient-deposit-wedges-global-deposit-sequence/main.js
  ```

# Fix

1. **Align L1 admission with the block producer (primary fix):** Reject `recipient == bytes32(0)` in `IntmaxRollup.deposit` (`contracts/src/IntmaxRollup.sol:1266-1320`). Because `IntmaxRollup` is close to the EIP-170 bytecode size limit (see `_requireValidIdentities` at `contracts/src/IntmaxRollup.sol:1437-1443`), check contract size after adding the guard (reusing a compact revert if needed). Alternatively, if zero-recipient deposits must remain representable on L1, remove the `recipient == Bytes32::default()` rejection in `ProductionBlockProducer::produce_deposit_block` (`src/block_producer.rs:371-375`) so non-creditable zero-recipient deposits can still be journaled and advance `deposit_counts` — note that changing only the JS sequencer is insufficient because the producer enforces strict index contiguity.
2. **Harden `api/lib/deposit-sequencer.js`:** Handle deterministic producer rejections in `journal()` (`api/lib/deposit-sequencer.js:168-174`) rather than leaving `state.pending[index]` poisoned in an infinite retry loop; halt with an explicit operator alert and documented recovery procedure if the contiguous-index invariant cannot be satisfied.
3. **Add regression tests:** Add a Foundry test asserting `IntmaxRollup.deposit(bytes32(0), 0, 0, bytes32(0))` reverts, and a sequencer test ensuring a rejected journal entry cannot silently retry forever.
