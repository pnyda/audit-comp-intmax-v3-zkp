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

# What

To ensure depositors can inspect the set-once exit satellite before placing value in escrow, `IntmaxRollup.registerSettlementManager(address manager)` (`contracts/src/IntmaxRollup.sol:800-839`) enforces `totalEscrowed == 0 && registeredTokenCount == 0` before setting `_channelExitMaterializer` (line 824) and calling `materializer.bindManager(manager)` (lines 828-836):

```solidity
if (installed == address(0)) {
    if (totalEscrowed != 0 || registeredTokenCount != 0) revert InvalidChannelExitManager();
    _channelExitMaterializer = materializer;
} else if (installed != materializer) {
    revert InvalidChannelExitManager();
}
```

`registerToken()` (`contracts/src/IntmaxRollup.sol:625-637`) is protected by `_requireDeployer()`, so only the deployer can increment `registeredTokenCount` (and `contracts/script/RegisterTokens.s.sol:82-94` explicitly checks that the settlement stack is attached first).

In contrast, `IntmaxRollup.deposit()` (`contracts/src/IntmaxRollup.sol:1266-1320`) is completely permissionless from the moment `IntmaxRollup` is constructed:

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

Its only access guard is `releaseRuntime` (`contracts/src/IntmaxRollup.sol:179-186`), which checks `block.chainid == deploymentChainId`. It does not require `_channelExitMaterializer != address(0)`.

Because `CloseFundingMaterializer` (`contracts/src/CloseFundingMaterializer.sol:253`) and `ChannelSettlementManager` (`contracts/src/ChannelSettlementManager.sol:656, 785`) both pin the rollup as an `immutable` constructor argument, `IntmaxRollup` cannot receive `_channelExitMaterializer` in its constructor. In the shipped deployment flows, `registerSettlementManager()` is called in a later transaction after `IntmaxRollup` is already live:

- `contracts/script/Deploy.s.sol:55-69` deploys `IntmaxRollup` alone.
- `contracts/script/DeployCloseCli.s.sol:225` requires `existingRollup != address(0) || block.chainid == 31337` on public chains because the backing bundle is scoped to the already-deployed rollup address, and attaches the settlement stack ending with `rollup.registerSettlementManager(address(manager))` at line 429.
- `doc/docs/deploy-runbook.md:194-199` specifies a 13-transaction existing-rollup attach sequence ending in `registerSettlementManager`.
- `contracts/script/DeployWalletSettlement.s.sol:160` and `contracts/script/DeployPartialWithdrawalE2E.s.sol:148` likewise call `registerSettlementManager` after deploying `IntmaxRollup`, `CloseFundingMaterializer`, and `ChannelSettlementManager`.

During this window—which spans minutes to hours in the production existing-rollup attach workflow, or even a single mempool front-run—any unprivileged address can execute:

```solidity
rollup.deposit{value: 1}(bytes32(0), 0, 1, bytes32(0));
```

This increments `totalEscrowed` to `1` (`contracts/src/IntmaxRollup.sol:1280`). The only paths that decrement `totalEscrowed` in `IntmaxRollup.sol` are `_creditNativeEscrow` via `creditChannelExit` (lines 862-874, restricted to `msg.sender == _channelExitMaterializer`, which is still `address(0)`) and `_creditNativeEscrow` via `withdrawNative` (lines 1820-1838, requiring a valid withdrawal proof for the deposited recipient). Because `bytes32(0)` (or any arbitrary `bytes32` with an unknown preimage) is unspendable, `totalEscrowed` can never return to `0`. Every subsequent call to `registerSettlementManager()` for a real manager reverts permanently with `InvalidChannelExitManager()`.

The Foundry PoC at `contracts/test/l1-deposit-frontrun-bricks-materializer.t.sol` (symlinked inside this directory) exercises the unmodified `IntmaxRollup` and `CloseFundingMaterializer` contracts using a minimal manager stub and `MockPinnedMleVerifierV2` for non-target verifier adapters:

- `test_baseline_registerSettlementManagerSucceeds` verifies that without the front-run, `registerSettlementManager` installs `_channelExitMaterializer` and binds the manager.
- `test_attack_oneWeiDepositFrontrunBricksMaterializerInstallation` verifies that a 1-wei `deposit` from an unprivileged attacker sets `totalEscrowed` to `1`, leaves `channelExitMaterializer()` as `address(0)`, and causes `registerSettlementManager` to revert with `InvalidChannelExitManager()`.

Run from `contracts/`:

```bash
forge test --match-path test/l1-deposit-frontrun-bricks-materializer.t.sol -vv
```

# When

This vulnerability holds whenever:

- `IntmaxRollup` has been deployed on a public chain with `_channelExitMaterializer == address(0)` and `totalEscrowed == 0`.
- `IntmaxRollup` deployment and `registerSettlementManager(address(manager))` are not executed atomically within the same transaction (which is true for all shipped deployment scripts and the production 13-transaction attach sequence documented in `doc/docs/deploy-runbook.md:194-199`).

# Who

Any unprivileged Ethereum account able to pay 1 wei plus transaction gas (~130k gas) can execute this attack permissionlessly during the deployment window or by front-running `registerSettlementManager()` in the public mempool, and can repeat it against every subsequent redeployment attempt. No keys, channel membership, or protocol roles are required.

# Recommendation

Apply one (or both) of the following fixes:

1. **Gate `IntmaxRollup.deposit()` on materializer installation:** Require `_channelExitMaterializer != address(0)` before accepting native or ERC-20 deposits in `IntmaxRollup.deposit()` (`contracts/src/IntmaxRollup.sol:1266-1320`). If channel-less rollups need to accept deposits without a materializer, add a deployer-only one-way latch (for example, `sealWithoutMaterializer()`) so deposits remain closed until the deployer explicitly finalizes either mode.
2. **Deploy and bind atomically:** Deploy `IntmaxRollup`, `CloseFundingMaterializer`, the initial channel registration, `ChannelSettlementManager`, and the `registerSettlementManager()` call inside a single atomic factory transaction (or bind a precomputed CREATE2 materializer address in the `IntmaxRollup` constructor) so there is never an observable on-chain window where `IntmaxRollup` is live with `_channelExitMaterializer == address(0)`.
