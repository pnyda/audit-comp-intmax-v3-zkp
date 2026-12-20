# INTMAX3 - bug reports

Found with [fourfold](https://github.com/defuse/fourfold)

## Vulnerabilities

### Critical

- [`hash-sig-stark-insufficient-zk-hiding-sk-recovery`](examples/hash-sig-stark-insufficient-zk-hiding-sk-recovery/README.md): Because `Poseidon2HashSigAir` uses too few randomization rows (`HASH_SIG_HEIGHT = 8`) for 42 FRI queries, any observer of a single transfer proof can recover the sender's full 278-bit `BabyBearSecretKey` and forge arbitrary transfer or burn proofs.
- [`plonky2-keccak-stark-missing-boolean-constraints-forgery`](examples/plonky2-keccak-stark-missing-boolean-constraints-forgery/README.md): Missing boolean constraints on bit-level columns in `plonky2_keccak`'s `KeccakStark` AIR allow an unprivileged attacker to forge a withdrawal proof (with CTLs passing) and drain 100% of `IntmaxRollup` escrow in a single `withdrawNative` transaction.
- [`plonky2-keccak-uncommitted-ctl-extra-looking-values-forgery`](examples/plonky2-keccak-uncommitted-ctl-extra-looking-values-forgery/README.md): `plonky2_keccak` fails to observe `extra_looking_values` in its Fiat-Shamir transcript and leaves 42 output state words unconstrained, allowing an unprivileged attacker to forge arbitrary `keccak256` outputs and drain 100% of `IntmaxRollup` escrow.

### High

- [`channel-close-inactive-token-padding-imtf-freeze`](examples/channel-close-inactive-token-padding-imtf-freeze/README.md): Missing validation of inactive `channel_fund.amounts` slots at genesis signing and in `ChannelCloseCircuit` creates a permanent `IMTF` digest mismatch against `CloseAssetBackingCircuit`, bricking all L1 close paths (including 24-hour auto-close).
- [`empty-genesis-head-unclosable-bind-floor`](examples/empty-genesis-head-unclosable-bind-floor/README.md): On a shared rollup where a channel binds at a non-zero block height before its first import, its genesis head can never produce a valid `CloseAssetBacking` proof, permanently freezing deposits until a new N-of-N import head is signed.
- [`plonky3-hiding-fri-quotient-repartition`](examples/plonky3-hiding-fri-quotient-repartition/README.md): `HidingFriPcs` and `HidingMmcs` do not bind the matrix widths of quotient-chunk and random-codeword openings, allowing a prover to shift columns across boundaries and break the Fiat-Shamir commitment binding of `verify_hash_sig` and Regev transfer STARKs.
- [`pw-finalize-permissionless-frontrun-wedges-channel-burns`](examples/pw-finalize-permissionless-frontrun-wedges-channel-burns/README.md): Because `withdrawNative`/`withdrawERC20` are permissionless and the payout store treats any used nullifier as a fatal error without reconciling the payout event, an unprivileged observer can front-run a partial withdrawal and permanently wedge subsequent channel burns.
- [`unrecorded-pending-chains-pair-registration-wedge`](examples/unrecorded-pending-chains-pair-registration-wedge/README.md): The block producer can post a deposit batch whose `(depositHashChain, channelRegHashChain)` pair was never checkpointed by `IntmaxRollup`, causing `postBlockAndSubmitGuarded` to revert with `PendingChainsMoved` with no on-chain repair path.
- [`zero-recipient-deposit-wedges-global-deposit-sequence`](examples/zero-recipient-deposit-wedges-global-deposit-sequence/README.md): `IntmaxRollup.deposit` accepts a zero-value deposit to the zero recipient address, which the block producer rejects forever as index 0, wedging the global sequential deposit queue for all later legitimate deposits.

### Medium

- [`ext-in-h-02-l1-deposit-exceeding-u64-max-locked-on-closed-channel`](examples/ext-in-h-02-l1-deposit-exceeding-u64-max-locked-on-closed-channel/README.md): `IntmaxRollup.deposit` accepts `uint256` amounts above `type(uint64).max`, whereas `CloseFundingMaterializer.claimLateDeposit` rejects any deposit with non-zero upper limbs, permanently locking amounts above ~18.4467 ETH (or 18-decimal tokens) on closed channels.
- [`ext-in-m-02-producer-stalls-finalization-12h-zero-bond-forfeiture`](examples/ext-in-m-02-producer-stalls-finalization-12h-zero-bond-forfeiture/README.md): Because `_postBlock` does not cap `subBlocks.length` and timeout removal rolls back the entire suffix in one transaction, a producer can stack enough batches right before expiry to push timeout cleanup past EIP-7825's 16.77M gas cap, doubling the pause from ~12 hours to ~24 hours even after admin revocation.
- [`fraud-evasion-unattestable-blob-layout`](examples/fraud-evasion-unattestable-blob-layout/README.md): `BlobKZGVerifierExt` does not enforce canonical `SimpleCoder` blob layouts or attestable payload size at posting time, letting a producer post unattestable or EIP-7825-oversized blobs that stall finalization and evade fraud conviction until the 12-hour timeout with zero bond forfeiture.
- [`fraud-proof-evasion-replayed-valid-proof`](examples/fraud-proof-evasion-replayed-valid-proof/README.md): `_verifyFraud` treats `MLE_PI_MISMATCH` as non-convicting, allowing a malicious producer to replay any prior valid proof onto a broken batch to evade slashing for the full 12-hour window and recover 100% of its bond at timeout.
- [`fraudconfirmed-timeout-conflated-forces-channel-freeze`](examples/fraudconfirmed-timeout-conflated-forces-channel-freeze/README.md): `IntmaxRollup.fraudProof` emits the same unscoped `FraudConfirmed` event for both proven fraud and harmless 12-hour timeout removals, causing every co-signer and delegate node on a shared rollup to enter defensive/exit mode and freeze channels.
- [`l1-deposit-frontrun-bricks-materializer`](examples/l1-deposit-frontrun-bricks-materializer/README.md): A single 1-wei `deposit` front-running `registerSettlementManager` permanently sets `totalEscrowed > 0`, making `IntmaxRollup` refuse to install the `CloseFundingMaterializer`-backed settlement manager.
- [`late-incoming-unregistered-token-freeze`](examples/late-incoming-unregistered-token-freeze/README.md): `CloseFundingMaterializer.claimLateIncoming` requires the incoming token to already be in the closed channel's `finalizedTokenRegistry`, permanently freezing late inter-channel transfers of any rollup-registered token that was not active in the receiving channel before close.
- [`state-update-verifier-linkage-before-validate-panic`](examples/state-update-verifier-linkage-before-validate-panic/README.md): All seven `*UpdateWitness::verify` methods compute `signing_digest()` before calling `balance_state.validate()`, causing a single malformed `RegevCiphertext` coefficient in a proposed channel update to panic instead of returning a clean validation error.

## Directory structure

Each directory inside `examples/` represents a vulnerability. `examples/<name>/README.md` describes an issue. If a PoC is written in Rust, `examples/<name>/main.rs` is the entrypoint. If a PoC is written in Solidity, `contracts/test/<name>.t.sol` is the entrypoint. If a PoC is written in bash, `examples/<name>/main.sh` is the entrypoint. If a PoC is written in Node.js, `examples/<name>/main.js` is the entrypoint. If a PoC is written in Python, `examples/<name>/main.py` is the entrypoint.

## Rust compiler cache (Kache)

Cargo uses [Kache](https://github.com/kunobi-ninja/kache) through
`.cargo/config.toml`. Install it before building:

```bash
# Kache needs Rust 1.95+ to install from source, independently of this repo's older nightly.
# Run outside the repo so its wrapper is not used while installing Kache itself.
cd ~
cargo +stable install kache --locked
kache doctor --probe
```

Alternatively, use a [prebuilt package](https://ninja.kunobi.com/docs/kache/getting-started/installation).
Keep both `kache` and its matching `kache-engine` on `PATH`. No global `kache init`
is required: this repository already configures the compiler wrapper. Then run the
usual Cargo commands from the repository; `kache stats --last-build` reports reuse.

To build without Kache (including before installing it), use
`RUSTC_WRAPPER= cargo build --release`.
