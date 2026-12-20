# Severity

Medium

# Kind of Vulnerability

DoS

# User story

When the project team deploys a new rollup on Ethereum, they have to send a sequence of setup transactions over time—first deploying the main rollup contract, then deploying the companion contracts that let users safely close their channels and withdraw funds, and finally linking those contracts together.

Because the rollup contract starts accepting deposits immediately upon creation, anyone watching the blockchain can send a single tiny deposit worth 1 wei (essentially free, aside from normal transaction gas) to an unusable empty address before the setup finishes. That 1 wei becomes permanently stuck in the rollup's accounting. When the team tries to run the final step that links the channel-exit contracts, the rollup sees that it already holds a nonzero balance and refuses to finish setup forever. The team has to throw away the entire deployment and start over—and an attacker can repeat the exact same trick on every new deployment attempt.

No existing user funds are stolen or frozen (the attack only works before the rollup is set up), so it is a deployment-blocking griefing issue rather than a theft.

# Eligibility

This vulnerability affects the unmodified production L1 contract `contracts/src/IntmaxRollup.sol` and all shipped multi-transaction deployment scripts (`contracts/script/Deploy.s.sol`, `contracts/script/DeployCloseCli.s.sol`, `contracts/script/DeployWalletSettlement.s.sol`, and `contracts/script/DeployPartialWithdrawalE2E.s.sol`, as documented in `doc/docs/deploy-runbook.md:194-199`).

It is a permissionless, negligible-cost (1 wei plus gas) permanent griefing / DoS attack that renders a newly deployed `IntmaxRollup` unable to attach its `CloseFundingMaterializer` or register any real `ChannelSettlementManager`, forcing full redeployment of the rollup and settlement stack and remaining repeatable on every attempt. Under the competition severity rubric, permanent inability to operate via griefing without theft of existing user funds corresponds to Medium severity.

It is distinct from prior findings and known issues: while `IntmaxRollup.sol:816-823` intentionally guards materializer installation with `totalEscrowed != 0 || registeredTokenCount != 0` (pass-3 H2 fix), the corresponding admission check blocking deposits while `_channelExitMaterializer == address(0)` is missing from `deposit()`.

# Vulnerability

To ensure depositors can inspect the set-once exit satellite before placing value in escrow, `IntmaxRollup.registerSettlementManager(address manager)` (`contracts/src/IntmaxRollup.sol:800-839`) enforces `totalEscrowed == 0 && registeredTokenCount == 0` when `_channelExitMaterializer` is still unset (line 823), before storing `_channelExitMaterializer = materializer` (line 824) and calling `materializer.bindManager(manager)` (lines 828-836):

```solidity
if (installed == address(0)) {
    if (totalEscrowed != 0 || registeredTokenCount != 0) revert InvalidChannelExitManager();
    _channelExitMaterializer = materializer;
} else if (installed != materializer) {
    revert InvalidChannelExitManager();
}
```

`registerToken()` (`contracts/src/IntmaxRollup.sol:625-637`) is gated by `_requireDeployer()`, so only the deployer can increment `registeredTokenCount` (line 635), and `contracts/script/RegisterTokens.s.sol:82-94` explicitly checks that `channelExitMaterializer()` is nonzero first unless `ALLOW_NO_SETTLEMENT_STACK` is set.

In contrast, `IntmaxRollup.deposit()` (`contracts/src/IntmaxRollup.sol:1266-1320`) is completely permissionless from the moment `IntmaxRollup` is constructed and does not check `_channelExitMaterializer != address(0)`:

```solidity
function deposit(bytes32 recipient, uint32 tokenIndex, uint256 amount, bytes32 auxData)
    external
    payable
    releaseRuntime
    nonReentrant
{
    if (tokenIndex == ETH_TOKEN_INDEX) {
        if (msg.value != amount) revert EthDepositValueMismatch();
        totalEscrowed += amount;
    } else {
```

Its only environment guard is `releaseRuntime` (`contracts/src/IntmaxRollup.sol:179-186`), which calls `_requireReleaseRuntime()` to enforce `block.chainid == deploymentChainId`.

Because `CloseFundingMaterializer` pins `IntmaxRollup` as its `immutable rollup` (`contracts/src/CloseFundingMaterializer.sol:193, 253`) and `ChannelSettlementManager` pins `registry` (`contracts/src/ChannelSettlementManager.sol:656`) and `closeFundingMaterializer` (`contracts/src/ChannelSettlementManager.sol:785`) as `immutable` constructor arguments, `IntmaxRollup` cannot receive `_channelExitMaterializer` in its constructor. All shipped deployment scripts call `registerSettlementManager()` in a later transaction after `IntmaxRollup` is already deployed:

- `contracts/script/Deploy.s.sol:55-69` deploys `IntmaxRollup` alone (configuring only `setKzgVerifier` and `setBlockProducer`).
- `contracts/script/DeployCloseCli.s.sol:225` enforces `require(existingRollup != address(0) || block.chainid == 31337, "public settlement requires existing rollup")` on public chains because the backing bundle is scoped to the already-deployed rollup address, and calls `rollup.registerSettlementManager(address(manager))` at line 429.
- `doc/docs/deploy-runbook.md:194-199` specifies a 13-transaction existing-rollup attach sequence ending in `registerSettlementManager`.
- Local-devnet scripts `contracts/script/DeployWalletSettlement.s.sol` (chain ID `31337`, reading `ROLLUP` at lines 58-59 and calling `registerSettlementManager` at line 160) and `contracts/script/DeployPartialWithdrawalE2E.s.sol` (chain ID `31337`, deploying `IntmaxRollup` at line 67 and calling `registerSettlementManager` at line 148) follow the same multi-transaction pattern.

The only code line that decrements `totalEscrowed` in `IntmaxRollup.sol` is line 872 inside `_creditNativeEscrow` (lines 871-874), which is called only by:

- `creditChannelExit` (`contracts/src/IntmaxRollup.sol:862-869`, line 865), restricted to `msg.sender == _channelExitMaterializer` (still `address(0)`).
- `withdrawNative` (`contracts/src/IntmaxRollup.sol:1820-1838`, line 1835), requiring a valid `WithdrawalCircuit` proof via `_verifyWithdrawalSet`.

Therefore, any unspendable 1-wei native deposit made before `registerSettlementManager()` lands permanently locks `totalEscrowed >= 1` and prevents `_channelExitMaterializer` from ever being installed.

# Exploit

Preconditions:

- `IntmaxRollup` is deployed on a public chain with `_channelExitMaterializer == address(0)` and `totalEscrowed == 0`.
- `IntmaxRollup` deployment and `registerSettlementManager(address(manager))` are not executed atomically in the same transaction (which matches all shipped deployment flows, including the multi-transaction existing-rollup attach sequence documented in `doc/docs/deploy-runbook.md:194-199`).

Any unprivileged Ethereum account—requiring no keys, channel membership, or protocol roles—can execute the following steps:

1. Wait for the `IntmaxRollup` deployment transaction to land on-chain (or observe the deployer's pending `registerSettlementManager()` transaction in the public mempool). In the production existing-rollup attach workflow, this window spans minutes to hours between `Deploy.s.sol` and the final step of `DeployCloseCli.s.sol`.
2. Call `deposit()` with 1 wei of ETH and an unspendable recipient such as `bytes32(0)` (or any arbitrary `bytes32` with an unknown preimage):

   ```solidity
   rollup.deposit{value: 1}(bytes32(0), 0, 1, bytes32(0));
   ```

   This executes `totalEscrowed += amount` at `contracts/src/IntmaxRollup.sol:1280`, setting `totalEscrowed` to `1` while leaving `_channelExitMaterializer` at `address(0)`. In the Foundry PoC trace, this `deposit()` call frame uses `197,584` gas (excluding standalone transaction base and calldata gas).

3. When the deployer subsequently calls `rollup.registerSettlementManager(address(manager))` for any real manager returning a nonzero `closeFundingMaterializer()`, `contracts/src/IntmaxRollup.sol:823` evaluates `totalEscrowed != 0` and reverts with `InvalidChannelExitManager()`.
4. Because `bytes32(0)` is unspendable, no valid `WithdrawalCircuit` proof can debit the 1 wei via `withdrawNative`, and `creditChannelExit` cannot run while `_channelExitMaterializer == address(0)`. `totalEscrowed` can never return to `0`, so `_channelExitMaterializer` remains permanently unset and no real `ChannelSettlementManager` can ever bind to this `IntmaxRollup`.
5. The deployer must abandon and redeploy `IntmaxRollup`, `CloseFundingMaterializer`, and `ChannelSettlementManager`. Because the attacker's cost is only 1 wei plus transaction gas, the attack is repeatable against every subsequent non-atomic deployment attempt.

# Reproduction

The Foundry PoC at `contracts/test/l1-deposit-frontrun-bricks-materializer.t.sol` (symlinked as `examples/l1-deposit-frontrun-bricks-materializer/l1-deposit-frontrun-bricks-materializer.t.sol`) tests the unmodified `IntmaxRollup` and `CloseFundingMaterializer` contracts alongside a minimal `DepositFrontrunMinimalManager` stub (exposing `closeFundingMaterializer()`, `registry()`, and `channelId()`) and `MockPinnedMleVerifierV2` for non-target verifier adapters:

- `test_baseline_registerSettlementManagerSucceeds` verifies that without the front-run, `registerSettlementManager` sets `rollup.channelExitMaterializer()` to the materializer and binds the manager on channel `1`.
- `test_attack_oneWeiDepositFrontrunBricksMaterializerInstallation` verifies that a 1-wei `deposit` from an unprivileged `attacker` sets `totalEscrowed()` to `1`, leaves `channelExitMaterializer()` at `address(0)`, and causes `registerSettlementManager` to revert with `InvalidChannelExitManager()`.

Run from `contracts/`:

```bash
forge test --match-path test/l1-deposit-frontrun-bricks-materializer.t.sol -vv
```

Observed output:

```text
Ran 2 tests for test/l1-deposit-frontrun-bricks-materializer.t.sol:L1DepositFrontrunBricksMaterializerTest
[PASS] test_attack_oneWeiDepositFrontrunBricksMaterializerInstallation() (gas: 254609)
[PASS] test_baseline_registerSettlementManagerSucceeds() (gas: 114223)
Suite result: ok. 2 passed; 0 failed; 0 skipped; finished in 2.37ms (240.47µs CPU time)
```

# Fix

Apply one (or both) of the following fixes:

1. **Gate `IntmaxRollup.deposit()` on materializer installation:** Require `_channelExitMaterializer != address(0)` before accepting native or ERC-20 deposits in `IntmaxRollup.deposit()` (`contracts/src/IntmaxRollup.sol:1266-1320`). If channel-less rollups need to accept deposits without a materializer, add a deployer-only one-way latch (for example, `sealWithoutMaterializer()`) so deposits remain closed until the deployer explicitly finalizes either mode.
2. **Deploy and bind atomically:** Deploy `IntmaxRollup`, `CloseFundingMaterializer`, the initial channel registration, `ChannelSettlementManager`, and the `registerSettlementManager()` call inside a single atomic factory transaction (or bind a precomputed CREATE2 materializer address in the `IntmaxRollup` constructor) so there is never an observable on-chain window where `IntmaxRollup` is live with `_channelExitMaterializer == address(0)`.
