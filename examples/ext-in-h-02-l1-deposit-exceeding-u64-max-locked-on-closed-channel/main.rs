//! Generates real, zero-mock MLE/WHIR proofs for
//! `ext-in-h-02-l1-deposit-exceeding-u64-max-locked-on-closed-channel`:
//!   1. `ExtendedPublicState` at block 0 containing three deposits in `deposit_tree_root`:
//!      - index 0: 1 wei bootstrap deposit imported into channel 9's Balance proof so the
//!        Balance proof's `public_state == ext.inner`.
//!      - index 1: 19 ETH (`19_000_000_000_000_000_000 > u64::MAX`) unimported deposit.
//!      - index 2: 1_000_000 wei (`<= u64::MAX`) unimported control deposit.
//!   2. Real `ChannelCloseCircuit` MLE/WHIR proof + config + descriptor for channel 9.
//!   3. Real `CloseAssetBackingCircuit` MLE/WHIR proof + config for channel 9.
//!   4. Real `LateDepositCircuit` MLE/WHIR proof + config for the 19 ETH deposit (`pi[45] == 1`).
//!   5. Real `LateDepositCircuit` MLE/WHIR proof for the 1_000_000 wei control deposit (`pi[45] == 0`).
//!
//! Run:
//!   cargo run --release --features "close-fixture-bin authenticated-tail-receive" \
//!     --example ext-in-h-02-l1-deposit-exceeding-u64-max-locked-on-closed-channel

use std::{fs, path::Path};

use intmax3_zkp::{
    circuits::{
        balance::{
            balance_pis::BalanceFullPublicInputs,
            common::{
                account_state::AccountState,
                deposit_witness::DepositWitness,
                recipient::calculate_recipient_from_user_id,
                update_private_state::UpdatePrivateState,
                update_public_state::UpdatePublicState,
            },
            receive_deposit_circuit::ReceiveDepositWitness,
        },
        channel::{
            close_asset_backing_circuit::{
                CLOSE_ASSET_BACKING_PUBLIC_INPUTS_LEN, CloseAssetBackingCircuit,
                CloseAssetBackingPublicInputs, CloseAssetBackingWitness,
            },
            close_circuit::test_fixture,
            close_pis::{CHANNEL_CLOSE_PUBLIC_INPUTS_LEN, ChannelClosePublicInputs},
            late_deposit_circuit::{
                LATE_DEPOSIT_PI_AMOUNT, LateDepositCircuit, LateDepositPublicInputs,
            },
        },
        validity::block_hash_chain::ext_public_state::ExtendedPublicState,
    },
    common::{
        balance_state::BalanceState,
        channel::ChannelFund,
        channel_id::ChannelId,
        deposit::Deposit,
        private_state::FullPrivateState,
        public_state::PublicState,
        salt::Salt,
        trees::{
            channel_tree::{ChannelLeaf, ChannelTree, SendLeaf, SendTree},
            deposit_tree::DepositTree,
            public_state_tree::PublicStateTree,
        },
        u63::{BlockNumber, U63},
    },
    constants::{CHANNEL_TREE_HEIGHT, PUBLIC_STATE_TREE_HEIGHT, SEND_TREE_HEIGHT},
    ethereum_types::{
        address::Address,
        bytes32::Bytes32,
        u32limb_trait::U32LimbTrait as _,
        u256::U256,
    },
    public_close_prover::{wrap_and_export_backing_mle, wrap_and_export_circuit_mle},
    utils::conversion::ToU64,
};
use plonky2::{
    field::goldilocks_field::GoldilocksField, plonk::config::PoseidonGoldilocksConfig,
};
use serde::Serialize;

type F = GoldilocksField;
type C = PoseidonGoldilocksConfig;
const D: usize = 2;

const CHANNEL_ID: u32 = 9;
const BOOTSTRAP_WEI: u64 = 1;
const CONTROL_WEI: u64 = 1_000_000;
/// 19 ETH = 19_000_000_000_000_000_000 wei > u64::MAX (18_446_744_073_709_551_615).
const OVERFLOW_WEI: u128 = 19_000_000_000_000_000_000;

fn u256_from_u128(v: u128) -> U256 {
    let mut limbs = [0u32; 8];
    limbs[4] = (v >> 96) as u32;
    limbs[5] = (v >> 64) as u32;
    limbs[6] = (v >> 32) as u32;
    limbs[7] = v as u32;
    U256::from_u32_slice(&limbs).expect("valid U256")
}

#[derive(Serialize)]
struct Descriptor {
    channel_id: u32,
    genesis_ext_commitment: String,
    depositor: String,
    bootstrap_amount: String,
    overflow_amount: String,
    overflow_nullifier: String,
    control_amount: String,
    control_nullifier: String,
    control_next_commitment: String,
    initial_balance_commitment: String,
    close_nonce: u64,
    final_epoch: u64,
    final_small_block_number: u64,
    close_freeze_nonce: u64,
    final_channel_state_digest: String,
    final_balance_state_h1: String,
    channel_fund_intmax_state_root: String,
    burn_tx_hash: String,
    close_withdrawal_digest: String,
    snapshot_medium_block_number: u64,
    final_state_version: u64,
    final_settled_tx_chain: String,
    final_settled_tx_accumulator_root: String,
    close_intent_digest: String,
    member_set_commitment: String,
    member_count: u32,
    delegate_count: u32,
    member_pk_gs: Vec<String>,
    channel_fund_amounts: Vec<String>,
    token_registry: Vec<u32>,
    token_count: u8,
    token_funds_digest: String,
}

fn main() -> anyhow::Result<()> {
    let out_dir = Path::new(
        "contracts/test/data/ext-in-h-02-l1-deposit-exceeding-u64-max-locked-on-closed-channel",
    );
    fs::create_dir_all(out_dir)?;

    eprintln!("[ext-in-h-02] Step 1: build Balance + Close + Backing + LateDeposit circuits");
    let fx = test_fixture::fixture();
    let balance_vd = fx.balance_processor.balance_vd();
    let backing_circuit = CloseAssetBackingCircuit::<F, C, D>::new(&balance_vd);
    let late_deposit_circuit = LateDepositCircuit::<F, C, D>::new(&balance_vd);

    let channel_id = ChannelId::new(CHANNEL_ID as u64).unwrap();
    use rand::SeedableRng as _;
    let mut rng = rand::rngs::StdRng::seed_from_u64(0xE2_0002);
    let salt = Salt::default();
    let dep_salt_0 = Salt::default();
    let dep_salt_1 = Salt::rand(&mut rng);
    let dep_salt_2 = Salt::rand(&mut rng);
    let depositor = Address::from_u32_slice(&[0xdead_beef, 0x1111_2222, 0x3333_4444, 0x5555_6666, 0x7777_8888]).unwrap();

    // Build DepositTree with 3 deposits at block 0:
    //   0: 1 wei bootstrap (imported before close)
    //   1: 19 ETH (> u64::MAX, unimported)
    //   2: 1_000_000 wei (<= u64::MAX, unimported control)
    let dep_bootstrap = Deposit {
        deposit_index: U63::new(0).unwrap(),
        block_number: BlockNumber::new(0).unwrap(),
        depositor,
        recipient: calculate_recipient_from_user_id(channel_id, dep_salt_0),
        token_index: 0,
        amount: U256::from(BOOTSTRAP_WEI),
        aux_data: Bytes32::default(),
    };
    let dep_overflow = Deposit {
        deposit_index: U63::new(1).unwrap(),
        block_number: BlockNumber::new(0).unwrap(),
        depositor,
        recipient: calculate_recipient_from_user_id(channel_id, dep_salt_1),
        token_index: 0,
        amount: u256_from_u128(OVERFLOW_WEI),
        aux_data: Bytes32::default(),
    };
    let dep_control = Deposit {
        deposit_index: U63::new(2).unwrap(),
        block_number: BlockNumber::new(0).unwrap(),
        depositor,
        recipient: calculate_recipient_from_user_id(channel_id, dep_salt_2),
        token_index: 0,
        amount: U256::from(CONTROL_WEI),
        aux_data: Bytes32::default(),
    };

    let mut deposit_tree = DepositTree::init();
    deposit_tree.push(dep_bootstrap.clone());
    deposit_tree.push(dep_overflow.clone());
    deposit_tree.push(dep_control.clone());
    let deposit_tree_root = deposit_tree.get_root();

    // ChannelTree with authenticated tail at prev_block_r = 0 for channel 9.
    let mut send_tree = SendTree::new(SEND_TREE_HEIGHT);
    let send_leaf = SendLeaf {
        cur: BlockNumber::new(0).unwrap(),
        ..SendLeaf::default()
    };
    send_tree.push(send_leaf.clone());
    let send_merkle_proof = send_tree.prove(0);
    let channel_leaf = ChannelLeaf {
        index: send_tree.len() as u32,
        prev: BlockNumber::new(0).unwrap(),
        send_tree_root: send_tree.get_root(),
        member_pubkeys_root: ChannelLeaf::default().member_pubkeys_root,
    };
    let mut channel_tree = ChannelTree::new(CHANNEL_TREE_HEIGHT);
    channel_tree.update(channel_id.as_u64(), channel_leaf.clone());
    let user_merkle_proof = channel_tree.prove(channel_id.as_u64());
    let account_tree_root = channel_tree.get_root();
    let account_state = AccountState::new(
        channel_id,
        account_tree_root,
        send_leaf,
        0,
        send_merkle_proof,
        channel_leaf,
        user_merkle_proof,
    )?;

    // PublicStateTree containing PublicState::default() at index 0.
    let old_ps = PublicState::default();
    let mut ps_tree = PublicStateTree::new(PUBLIC_STATE_TREE_HEIGHT);
    ps_tree.push(old_ps.clone());
    let ps_merkle_proof = ps_tree.prove(0);
    let new_ps = PublicState {
        block_number: BlockNumber::new(0).unwrap(),
        timestamp: 1,
        account_tree_root,
        deposit_tree_root,
        prev_public_state_root: ps_tree.get_root(),
    };
    let ext = ExtendedPublicState {
        inner: new_ps.clone(),
        ..Default::default()
    };
    let ext_root = ext.commitment();

    // Step 2: Prove initial Balance -> receive bootstrap 1-wei deposit to anchor at `ext`.
    eprintln!("[ext-in-h-02] Step 2: prove Balance (initial + 1-wei bootstrap at ext)");
    let init_bal = fx.balance_processor.prove_initial(channel_id, salt)?;
    let mut full_ps = FullPrivateState::new(salt);
    let prev_private = full_ps.to_private_state();
    let nf0 = dep_bootstrap.nullifier();
    let nf0_proof = full_ps.nullifier_tree.prove_and_insert(nf0)?;
    let asset0_proof = full_ps.asset_tree.prove(0);
    let prev_bal_0 = full_ps.asset_tree.get_leaf(0);
    full_ps.asset_tree.update(0, prev_bal_0 + dep_bootstrap.amount);
    full_ps.prev_private_commitment = prev_private.commitment();
    let upd_priv_0 = UpdatePrivateState::new(
        0,
        dep_bootstrap.amount,
        nf0,
        &prev_private,
        &nf0_proof,
        prev_bal_0,
        &asset0_proof,
    )?;
    let dep0_witness = DepositWitness::new(
        channel_id,
        deposit_tree_root,
        dep_salt_0,
        dep_bootstrap.clone(),
        deposit_tree.prove(0),
    )?;
    let upd_pub_0 = UpdatePublicState::new(new_ps.clone(), old_ps, Some(ps_merkle_proof))?;
    let recv0_witness = ReceiveDepositWitness {
        prev_balance_proof: init_bal,
        update_public_state: upd_pub_0,
        new_block_r: BlockNumber::new(0).unwrap(),
        account_state: account_state.clone(),
        deposit_witness: dep0_witness,
        update_private_state: upd_priv_0,
    };
    let closed_bal_proof = fx.balance_processor.prove_receive_deposit(&recv0_witness)?;
    let closed_bal_pis = BalanceFullPublicInputs::<F, C, D>::from_u64_slice(
        &closed_bal_proof.public_inputs.to_u64_vec(),
        &balance_vd.common.config,
    )?
    .pis;
    assert_eq!(closed_bal_pis.public_state, ext.inner);
    assert_eq!(closed_bal_pis.private_commitment, full_ps.to_private_state().commitment());
    let initial_bal_commitment = late_deposit_circuit.balance_commitment(&closed_bal_proof)?;

    // Step 3: Prove real ChannelCloseCircuit MLE proof.
    eprintln!("[ext-in-h-02] Step 3: prove ChannelCloseCircuit + wrap/MLE");
    let member_count = test_fixture::TEST_ACTIVE_MEMBERS;
    let member_keys = test_fixture::deterministic_falcon_keys(CHANNEL_ID, member_count);
    let token_registry = BalanceState::single_token_registry(0);
    let token_count: u8 = 1;
    let amounts = ChannelFund::single_token_amounts(U256::from(BOOTSTRAP_WEI));
    let close_witness = test_fixture::build_close_full_witness_over_balance_proof(
        CHANNEL_ID,
        &member_keys,
        ext_root,
        closed_bal_pis.settled_tx_chain,
        token_registry,
        token_count,
        amounts,
        closed_bal_proof.clone(),
    );
    let close_proof = fx.close_circuit.prove(&close_witness)?;
    fx.close_circuit.data.verify(close_proof.clone())?;
    let close_limbs: Vec<u64> =
        close_proof.public_inputs[..CHANNEL_CLOSE_PUBLIC_INPUTS_LEN].to_u64_vec();
    let close_pis = ChannelClosePublicInputs::from_u64_slice(&close_limbs)?;
    let close_mle = wrap_and_export_circuit_mle(&fx.close_circuit.data, &close_proof)?;
    fs::write(out_dir.join("close_intent_mle.json"), &close_mle.mle_json)?;
    fs::write(
        out_dir.join("close_intent_mle_config.json"),
        &close_mle.mle_config_json,
    )?;

    // Step 4: Prove real CloseAssetBackingCircuit MLE proof.
    eprintln!("[ext-in-h-02] Step 4: prove CloseAssetBackingCircuit + wrap/MLE");
    let final_state = &close_witness.close.final_channel_state;
    let backing_witness =
        CloseAssetBackingWitness::<F, C, D>::from_full_private_state_and_channel_state(
            &full_ps,
            final_state,
            closed_bal_proof.clone(),
            ext.clone(),
            &balance_vd,
        )?;
    let backing_proof = backing_circuit.prove(&backing_witness)?;
    backing_circuit.data.verify(backing_proof.clone())?;
    let backing_limbs: Vec<u64> =
        backing_proof.public_inputs[..CLOSE_ASSET_BACKING_PUBLIC_INPUTS_LEN].to_u64_vec();
    let backing_pis = CloseAssetBackingPublicInputs::from_u64_slice(&backing_limbs)?;
    assert_eq!(backing_pis.token_funds_digest, close_pis.token_funds_digest);
    let backing_mle = wrap_and_export_backing_mle(&backing_circuit, &backing_proof)?;
    fs::write(out_dir.join("backing_mle.json"), &backing_mle.mle_json)?;
    fs::write(
        out_dir.join("backing_mle_config.json"),
        &backing_mle.mle_config_json,
    )?;

    // Step 5: Prove real LateDepositCircuit MLE proof #1 (19 ETH > u64::MAX -> pi[45] == 1).
    eprintln!("[ext-in-h-02] Step 5: prove LateDepositCircuit (19 ETH > u64::MAX) + wrap/MLE");
    let mut ps_overflow = full_ps.clone();
    let prev_priv_1 = ps_overflow.to_private_state();
    let nf_overflow = dep_overflow.nullifier();
    let nf_overflow_proof = ps_overflow.nullifier_tree.prove_and_insert(nf_overflow)?;
    let asset_overflow_proof = ps_overflow.asset_tree.prove(0);
    let prev_bal_1 = ps_overflow.asset_tree.get_leaf(0);
    let upd_priv_overflow = UpdatePrivateState::new(
        0,
        dep_overflow.amount,
        nf_overflow,
        &prev_priv_1,
        &nf_overflow_proof,
        prev_bal_1,
        &asset_overflow_proof,
    )?;
    let dep_overflow_witness = DepositWitness::new(
        channel_id,
        deposit_tree_root,
        dep_salt_1,
        dep_overflow.clone(),
        deposit_tree.prove(1),
    )?;
    let recv_overflow_witness = ReceiveDepositWitness {
        prev_balance_proof: closed_bal_proof.clone(),
        update_public_state: UpdatePublicState::new(new_ps.clone(), new_ps.clone(), None)?,
        new_block_r: BlockNumber::new(0).unwrap(),
        account_state: account_state.clone(),
        deposit_witness: dep_overflow_witness,
        update_private_state: upd_priv_overflow,
    };
    let late_overflow_proof = late_deposit_circuit.prove(&recv_overflow_witness, &ext)?;
    late_deposit_circuit.data.verify(late_overflow_proof.clone())?;
    let overflow_raw = late_overflow_proof.public_inputs.to_u64_vec();
    assert_eq!(
        overflow_raw[LATE_DEPOSIT_PI_AMOUNT + 5],
        1,
        "19 ETH must spill into upper limb pi[45] == 1"
    );
    let overflow_stmt = LateDepositPublicInputs::from_u64_slice(&overflow_raw)?;
    assert_eq!(overflow_stmt.amount, u256_from_u128(OVERFLOW_WEI));
    let late_overflow_mle =
        wrap_and_export_circuit_mle(&late_deposit_circuit.data, &late_overflow_proof)?;
    fs::write(
        out_dir.join("late_deposit_overflow_mle.json"),
        &late_overflow_mle.mle_json,
    )?;
    fs::write(
        out_dir.join("late_deposit_mle_config.json"),
        &late_overflow_mle.mle_config_json,
    )?;

    // Step 6: Prove real LateDepositCircuit MLE proof #2 (1_000_000 wei control -> pi[45] == 0).
    eprintln!("[ext-in-h-02] Step 6: prove LateDepositCircuit (1_000_000 wei control) + wrap/MLE");
    let mut ps_control = full_ps.clone();
    let prev_priv_2 = ps_control.to_private_state();
    let nf_control = dep_control.nullifier();
    let nf_control_proof = ps_control.nullifier_tree.prove_and_insert(nf_control)?;
    let asset_control_proof = ps_control.asset_tree.prove(0);
    let prev_bal_2 = ps_control.asset_tree.get_leaf(0);
    let upd_priv_control = UpdatePrivateState::new(
        0,
        dep_control.amount,
        nf_control,
        &prev_priv_2,
        &nf_control_proof,
        prev_bal_2,
        &asset_control_proof,
    )?;
    let dep_control_witness = DepositWitness::new(
        channel_id,
        deposit_tree_root,
        dep_salt_2,
        dep_control.clone(),
        deposit_tree.prove(2),
    )?;
    let recv_control_witness = ReceiveDepositWitness {
        prev_balance_proof: closed_bal_proof,
        update_public_state: UpdatePublicState::new(new_ps.clone(), new_ps, None)?,
        new_block_r: BlockNumber::new(0).unwrap(),
        account_state,
        deposit_witness: dep_control_witness,
        update_private_state: upd_priv_control,
    };
    let late_control_proof = late_deposit_circuit.prove(&recv_control_witness, &ext)?;
    late_deposit_circuit.data.verify(late_control_proof.clone())?;
    let control_raw = late_control_proof.public_inputs.to_u64_vec();
    assert_eq!(control_raw[LATE_DEPOSIT_PI_AMOUNT + 5], 0);
    let control_stmt = LateDepositPublicInputs::from_u64_slice(&control_raw)?;
    let late_control_mle =
        wrap_and_export_circuit_mle(&late_deposit_circuit.data, &late_control_proof)?;
    fs::write(
        out_dir.join("late_deposit_control_mle.json"),
        &late_control_mle.mle_json,
    )?;

    let desc = Descriptor {
        channel_id: CHANNEL_ID,
        genesis_ext_commitment: ext_root.to_string(),
        depositor: depositor.to_hex(),
        bootstrap_amount: BOOTSTRAP_WEI.to_string(),
        overflow_amount: OVERFLOW_WEI.to_string(),
        overflow_nullifier: nf_overflow.to_string(),
        control_amount: CONTROL_WEI.to_string(),
        control_nullifier: nf_control.to_string(),
        control_next_commitment: control_stmt.next_balance_commitment.to_string(),
        initial_balance_commitment: initial_bal_commitment.to_string(),
        close_nonce: close_pis.close_nonce,
        final_epoch: close_pis.final_epoch,
        final_small_block_number: close_pis.final_small_block_number,
        close_freeze_nonce: close_pis.close_freeze_nonce,
        final_channel_state_digest: close_pis.final_channel_state_digest.to_string(),
        final_balance_state_h1: close_pis.final_balance_state_h1.to_string(),
        channel_fund_intmax_state_root: close_pis.channel_fund_intmax_state_root.to_string(),
        burn_tx_hash: close_pis.burn_tx_hash.to_string(),
        close_withdrawal_digest: close_pis.close_withdrawal_digest.to_string(),
        snapshot_medium_block_number: close_pis.snapshot_medium_block_number,
        final_state_version: close_pis.final_state_version,
        final_settled_tx_chain: close_pis.final_settled_tx_chain.to_string(),
        final_settled_tx_accumulator_root: close_pis.final_settled_tx_accumulator_root.to_string(),
        close_intent_digest: close_pis.close_intent_digest.to_string(),
        member_set_commitment: close_pis.member_set_commitment.to_string(),
        member_count: close_pis.member_count as u32,
        delegate_count: close_pis.delegate_count,
        member_pk_gs: close_witness
            .member_auth
            .iter()
            .map(|a| a.pk_g.to_string())
            .collect(),
        channel_fund_amounts: final_state
            .channel_fund
            .amounts
            .iter()
            .map(|a| a.to_string())
            .collect(),
        token_registry: final_state.balance_state.token_registry.to_vec(),
        token_count: final_state.balance_state.token_count,
        token_funds_digest: close_pis.token_funds_digest.to_string(),
    };
    fs::write(
        out_dir.join("descriptor.json"),
        serde_json::to_string_pretty(&desc)?,
    )?;

    println!(
        "Wrote zero-mock fixtures to {} (close={} B, backing={} B, late_19eth={} B, late_ctrl={} B)",
        out_dir.display(),
        close_mle.compact_proof.len(),
        backing_mle.compact_proof.len(),
        late_overflow_mle.compact_proof.len(),
        late_control_mle.compact_proof.len()
    );
    Ok(())
}
