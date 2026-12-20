# Severity

High

# Kind of Vulnerability

Smart Contract

# User story

If a user deposits more than about 18.4467 ETH—or more than about 18.4467 tokens of any 18-decimal ERC-20 such as WETH or DAI—directly into the INTMAX V3 rollup contract on Ethereum, the deposit is accepted and the user's funds are transferred into escrow. However, the off-chain channel software refuses to import any deposit above that threshold, and if the user tries to recover the unimported deposit after closing the channel, the smart contract's refund function rejects it outright. Because there is no deposit cancellation or admin rescue function on the rollup contract, the entire deposit is permanently locked with no way for the user to ever get it back.

# Eligibility

This vulnerability directly affects the in-scope L1 smart contracts (`contracts/src/IntmaxRollup.sol` and `contracts/src/CloseFundingMaterializer.sol`) as well as the channel deposit-import code (`src/bin/channel_member.rs` and `src/wallet_core.rs`). It causes permanent freezing of user funds on Ethereum L1 above a low, realistic threshold (`type(uint64).max = 18,446,744,073,709,551,615` base units, or ~18.4467 ETH / 18-decimal ERC-20 tokens). Although the official browser UI enforces a client-side `MAX_U64` check before signing, the rollup contract is permissionless and accepts arbitrary `uint256` deposits from multisigs, smart contract wallets, scripts, and alternative clients. This defect is distinct from any in-channel Regev ciphertext overflow past `2^64` (which concerns homomorphic additions on existing cells rather than `IntmaxRollup.deposit` and `CloseFundingMaterializer.claimLateDeposit`).

# What

There is an end-to-end width mismatch between the L1 deposit escrow and the deposit import and closed-channel refund paths:

1. **Unbounded `uint256` deposit acceptance (`contracts/src/IntmaxRollup.sol:1266-1320`).** `IntmaxRollup.deposit(bytes32 recipient, uint32 tokenIndex, uint256 amount, bytes32 auxData)` accepts any `uint256` `amount` for both native ETH (`tokenIndex == ETH_TOKEN_INDEX`, line 1280) and registered ERC-20 tokens (`escrowedByToken[tokenIndex] += amount`, line 1303). It does not enforce `amount <= type(uint64).max` or `amount > 0`.

2. **Permanent lock on the sole closed-channel refund lane (`contracts/src/CloseFundingMaterializer.sol:535-573`).** When a channel closes without importing a deposit, the only recovery path is `CloseFundingMaterializer.claimLateDeposit`. Although `LateDepositCircuit` (`src/circuits/channel/late_deposit_circuit.rs:67-69, 167`) exposes all eight `u32` limbs of the full `U256` `deposit.amount` at public inputs `pi[40..48]` and `IntmaxRollup.creditChannelExit(address manager, uint32 tokenIndex, uint256 amount)` (`contracts/src/IntmaxRollup.sol:862-869`) already accepts `uint256`, `claimLateDeposit` unconditionally reverts with `InvalidLateDeposit()` whenever any upper limb `pi[40..46]` is non-zero (`contracts/src/CloseFundingMaterializer.sol:559-562`):
```solidity
for (uint256 i = 40; i < 46; ++i) {
    if (pi[i] != 0) revert InvalidLateDeposit();
}
uint64 amount = uint64((pi[46] << 32) | pi[47]);
```
   The `LateDepositClaimed` event (`contracts/src/CloseFundingMaterializer.sol:212-213`) also narrows `amount` to `uint64`. In `IntmaxRollup`, escrow is debited only in `_creditNativeEscrow` and `_creditTokenEscrow` (`contracts/src/IntmaxRollup.sol:871-879`) via `creditChannelExit`, `withdrawNative` (`line 1820`), or `withdrawERC20` (`line 1856`). A closed channel cannot submit new withdrawal burns, and `IntmaxRollup` exposes no deposit cancellation or emergency rescue function, so the deposited amount stays permanently frozen in escrow.

3. **Open-channel refusal and silent `mod 2^64` truncation.** The production co-signer CLI importer refuses any deposit exceeding `u64::MAX` (`src/bin/channel_member.rs:18845-18846`, calling `abi_word_u64`), so the deposit cannot be imported even while the channel is still open. In addition, direct callers of `wallet_core::build_l1_deposit_import` (`src/wallet_core.rs:5059-5073`) and `wallet_core::verify_l1_deposit_import_transition` (`src/wallet_core.rs:5278-5293`) compute:
```rust
let amount = deposit.amount.to_u32_vec();
let amount_u64 = (amount[BYTES32_LEN - 2] as u64) << 32 | amount[BYTES32_LEN - 1] as u64;
```
   without asserting that the upper six `u32` limbs are zero, silently truncating `deposit.amount mod 2^64` while `ReceiveDepositCircuit` commits the full 256-bit amount to the asset tree.

4. **Proof of Concept.** The Foundry test `contracts/test/ext-in-h-02-l1-deposit-exceeding-u64-max-locked-on-closed-channel.t.sol` (symlinked from `examples/ext-in-h-02-l1-deposit-exceeding-u64-max-locked-on-closed-channel/ext-in-h-02-l1-deposit-exceeding-u64-max-locked-on-closed-channel.t.sol`) executes the unmodified `IntmaxRollup`, `ChannelSettlementManager`, `ChannelSettlementVerifier`, and `CloseFundingMaterializer` contracts. Only the MLE cryptographic verifier adapters are mocked using the repository's standard `MockPinnedMleVerifierV2`. In `test_depositAboveU64MaxIsPermanentlyLockedAfterChannelClose`, a `19 ether` deposit succeeds into `totalEscrowed`, the channel is registered, closed, and materialized, and `claimLateDeposit` reverts with `InvalidLateDeposit()` because upper limb `pi[45]` is `1`. `totalEscrowed` remains `19 ether`, `pendingWithdrawals(depositor)` remains `0`, and `IntmaxRollup.withdraw(1)` (`contracts/src/IntmaxRollup.sol:1738`) reverts with `NothingToWithdraw()`. A companion control test (`test_controlSubU64DepositIsRefundableThroughSameLane`) runs the identical flow for `1_000_000` wei and confirms the refund succeeds and pays out cleanly. Run from `contracts/`:

```bash
forge test --offline --match-path test/ext-in-h-02-l1-deposit-exceeding-u64-max-locked-on-closed-channel.t.sol -vv
```

The secondary Rust paths (`channel_member.rs` refusal and `wallet_core.rs` truncation) and the ERC-20 deposit variant (which shares the same `deposit` acceptance and `claimLateDeposit` upper-limb gate) are confirmed by static code inspection and are not separately executed by the Solidity PoC.

# When

This vulnerability holds whenever:

- A deposit is submitted to `IntmaxRollup.deposit()` with `amount > type(uint64).max` (`18,446,744,073,709,551,615` base units, i.e., ~18.4467 ETH or ~18.4467 units of an 18-decimal ERC-20), for either native ETH (`tokenIndex == 0`) or any registered ERC-20 token; and
- The target channel is already closed, or later closes without the deposit being imported (which is unavoidable under the standard co-signer CLI importer because it refuses deposits above `u64::MAX`).

Because the deposit hash chain and escrow balance are updated immediately on L1, the lock becomes irreversible once the deposit transaction confirms and recovery is sought via `claimLateDeposit`.

# Who

Any depositor interacting directly with `IntmaxRollup.deposit()` on Ethereum L1—such as a user depositing from a multisig, hardware wallet, smart contract wallet, bridge/aggregator contract, script, or alternative client—can trigger this lock on their own funds. Because the official browser wallet (`hosting/wallet/wallet-live.html:380,475,489,644,3508`) enforces `<= MAX_U64` client-side before signing, triggering the issue does not occur through the standard browser UI and does not require a malicious third party; it affects any legitimate L1 caller sending more than ~18.4467 ETH or 18-decimal ERC-20 tokens in a single deposit transaction.

# Recommendation

1. **Support full `uint256` refunds in `CloseFundingMaterializer.claimLateDeposit` (`contracts/src/CloseFundingMaterializer.sol:559-573`).** Remove the `pi[40..46] != 0` revert loop, decode the full amount as `uint256 amount = uint256(_limbsToBytes32(pi, 40))`, and widen `LateDepositClaimed.amount` (`contracts/src/CloseFundingMaterializer.sol:212-213`) from `uint64` to `uint256`. `IntmaxRollup.creditChannelExit` and `LateDepositCircuit` already support full 256-bit amounts, so this also unblocks recovery for any deposit already stuck in escrow.
2. **Enforce deposit bounds in `IntmaxRollup.deposit` (`contracts/src/IntmaxRollup.sol:1266-1320`).** If single deposits above `type(uint64).max` are not supported by the channel layer, revert when `amount == 0 || amount > type(uint64).max` so funds can never enter escrow in an unimportable state.
3. **Reject wide amounts in `src/wallet_core.rs` (`build_l1_deposit_import` at line 5072 and `verify_l1_deposit_import_transition` at line 5292).** Explicitly check that `amount[..BYTES32_LEN - 2].iter().all(|&w| w == 0)` and return an error rather than silently truncating modulo `2^64`.
