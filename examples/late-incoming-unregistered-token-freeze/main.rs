//! Generates real, zero-mock MLE/WHIR proofs and EIP-4844 KZG sidecar for
//! `late-incoming-unregistered-token-freeze`:
//!   1. Real 5-block rollup lifecycle (`BlockWitnessGenerator` + `ValidityCircuit` MLE + KZG):
//!      - Block 1: register channel 1 (sender)
//!      - Block 2: register channel 2 (receiver, which later closes with `token_registry = [0, 55]`)
//!      - Block 3: L1 deposit of `TOKEN = 55` (`1_000_000`) into channel 1
//!      - Block 4: L1 deposit of `OTHER_TOKEN = 99` (`1_000_000`) into channel 1
//!      - Block 5: channel 1 sends a single `Tx` with two C2C transfers to channel 2:
//!        * transfer 0: `OTHER_TOKEN = 99`, amount `1_000_000`, `aux_data = tx_leaf_other`
//!        * transfer 1: `TOKEN = 55`, amount `1_000_000`, `aux_data = tx_leaf_reg`
//!   2. Real `ChannelCloseCircuit` MLE/WHIR proof + config for channel 2 with
//!      `token_registry = [0, 55, 0..]` (`token_count = 2`), `regev_pk_digests[0]` bound to
//!      Alice's Regev public key, and `recipients[0] = alice`.
//!   3. Real `CloseAssetBackingCircuit` MLE/WHIR proof + config for channel 2 at genesis (`block_r = 0`).
//!   4. Two real `LateIncomingCircuit` MLE/WHIR proofs (wrapping `PostCloseClaimCircuit::new_late_binding()`):
//!      - `late_incoming_other_mle.json`: `OTHER_TOKEN = 99` (valid proof, rejected by L1 materializer)
//!      - `late_incoming_reg_mle.json`: `TOKEN = 55` (valid proof, accepted & paid out by L1 materializer)
//!
//! Run:
//!   cargo run --release --features "close-fixture-bin authenticated-tail-receive" \
//!     --example late-incoming-unregistered-token-freeze

use std::{fs, path::Path};

use c_kzg::{BYTES_PER_BLOB, Blob, FIELD_ELEMENTS_PER_BLOB};
use intmax3_zkp::{
    circuits::{
        balance::{
            balance_processor::BalanceProcessor,
            common::recipient::calculate_recipient_from_user_id,
            spend_circuit::SpendCircuit,
        },
        channel::{
            close_asset_backing_circuit::{
                CLOSE_ASSET_BACKING_PUBLIC_INPUTS_LEN, CloseAssetBackingCircuit,
                CloseAssetBackingPublicInputs, CloseAssetBackingWitness,
            },
            close_circuit::{
                ChannelCloseCircuit, ChannelCloseFullWitness, MemberCloseAuth, test_fixture,
            },
            close_pis::{
                CHANNEL_CLOSE_PUBLIC_INPUTS_LEN, ChannelClosePublicInputs, ChannelCloseWitness,
            },
            late_incoming_circuit::{LateIncomingCircuit, LateIncomingPublicInputs},
            post_close_claim_circuit::{PostCloseClaimCircuit, PostCloseClaimFullWitness},
            post_close_claim_pis::PostCloseClaimPublicInputs,
        },
        test_utils::{
            balance_witness_generator::{
                BalanceWitnessGenerator, ReceiveDepositData, ReceiveTransferData, SendTxData,
            },
            block_witness_generator::{
                BlockTxV2Witness, BlockWitnessGenerator, BlockWitnessGeneratorHandle,
                ChannelMemberKeys, TEST_ACTIVE_MEMBERS,
            },
        },
        validity::block_hash_chain::{
            block_chain_pis::BlockChainPublicInputs,
            block_hash_chain_processor::BlockHashChainProcessor,
            validity_circuit::{ValidityCircuit, ValidityPublicInputs},
        },
    },
    common::{
        balance_state::{BalanceState, tx_leaf_hash},
        channel::{
            ChannelFund, ChannelState, CloseIntent, CloseWithdrawal, MemberSignature,
            PostCloseIncomingClaim, inter_channel_tx_hash,
        },
        channel_id::ChannelId,
        deposit::Deposit,
        salt::Salt,
        transfer::Transfer,
        trees::{transfer_tree::TransferTree, tx_tree::TxTree, tx_v2_tree::TxV2Tree},
        tx::{Tx, TxClass, TxV2},
        u63::BlockNumber,
    },
    constants::MAX_CHANNEL_TOKENS,
    ethereum_types::{address::Address, bytes32::Bytes32, u32limb_trait::U32LimbTrait as _, u256::U256},
    falcon_sig::{
        FALCON_N, FalconSignature,
        agg::{FalconAggCircuit, FalconAggWitness},
        agg_list::AggListCircuit,
        batch::FalconBatchAggCircuit,
    },
    regev::{
        RegevCiphertext, REGEV_N, REGEV_Q,
        encrypt::encrypt_amount,
        keys::channel_keygen,
    },
    utils::{
        conversion::ToU64,
        mle_prover::{
            export_mle_v2_config_json, export_mle_v2_json, prove_with_mle_v2, setup_mle_vk_v2,
            verify_mle_proof_v2,
        },
        poseidon_hash_out::PoseidonHashOut,
        trees::incremental_merkle_tree::IncrementalMerkleTree,
        wrapper::WrapperCircuit,
    },
    wallet_core::SETTLED_TX_ACCUMULATOR_HEIGHT,
};
use plonky2::{
    field::goldilocks_field::GoldilocksField,
    iop::witness::{PartialWitness, WitnessWrite as _},
    plonk::config::PoseidonGoldilocksConfig,
};
use rand::{SeedableRng as _, rngs::StdRng};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const PAYLOAD_BYTES_PER_FE: usize = 31;

type F = GoldilocksField;
type C = PoseidonGoldilocksConfig;
const D: usize = 2;

const CHANNEL_SENDER: u32 = 1;
const CHANNEL_RECEIVER: u32 = 2;
const TOKEN: u32 = 55;
const OTHER_TOKEN: u32 = 99;
const AMOUNT: u64 = 1_000_000;

#[derive(Serialize)]
struct MemberFixture {
    channel_id: u32,
    bp_member_slot: u8,
    member_pk_gs: Vec<String>,
    member_pk_bs: Vec<String>,
    regev_pk_digests: Vec<String>,
    recipients: Vec<String>,
}

#[derive(Serialize)]
struct DepositFixture {
    depositor: String,
    recipient: String,
    token_index: u32,
    amount: String,
    aux_data: String,
}

#[derive(Serialize)]
struct BlockFixture {
    channel_id: u32,
    timestamp: u64,
    tx_tree_root: String,
    key_ids: Vec<u32>,
    block_number: u64,
}

#[derive(Serialize)]
struct VpiFixture {
    initial_block_number: u64,
    initial_block_chain: String,
    initial_ext_commitment: String,
    final_block_number: u64,
    final_block_chain: String,
    final_ext_commitment: String,
    prover: String,
}

fn encode_simple_coder(payload: &[u8]) -> Vec<Blob> {
    assert!(!payload.is_empty(), "payload must be non-empty");
    let payload_fes = payload.len().div_ceil(PAYLOAD_BYTES_PER_FE);
    let total_fes = 1 + payload_fes;
    let blob_count = total_fes.div_ceil(FIELD_ELEMENTS_PER_BLOB);
    assert!(blob_count <= 2, "payload needs {blob_count} blobs (max 2)");

    let mut blobs = Vec::with_capacity(blob_count);
    for blob_idx in 0..blob_count {
        let mut raw = [0u8; BYTES_PER_BLOB];
        if blob_idx == 0 {
            raw[1..9].copy_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        let local_start = if blob_idx == 0 { 1 } else { 0 };
        let global_base = blob_idx * FIELD_ELEMENTS_PER_BLOB;
        for local in local_start..FIELD_ELEMENTS_PER_BLOB {
            let src = (global_base + local - 1) * PAYLOAD_BYTES_PER_FE;
            if src >= payload.len() {
                break;
            }
            let take = (payload.len() - src).min(PAYLOAD_BYTES_PER_FE);
            let dst = local * 32 + 1;
            raw[dst..dst + take].copy_from_slice(&payload[src..src + take]);
        }
        blobs.push(Blob::from_bytes(&raw).expect("valid 131072-byte blob"));
    }
    blobs
}

fn versioned_hash(commitment: &[u8; 48]) -> [u8; 32] {
    let mut h: [u8; 32] = Sha256::digest(commitment).into();
    h[0] = 0x01;
    h
}

fn write_kzg_sidecar(validity_mle_json: &str, out_dir: &Path) -> anyhow::Result<()> {
    let v: Value = serde_json::from_str(validity_mle_json)?;
    let compact_hex = v["compactProof"]["bytes"]
        .as_str()
        .expect("missing compactProof.bytes");
    let proof_bytes = hex::decode(compact_hex.strip_prefix("0x").unwrap_or(compact_hex))?;
    let blobs = encode_simple_coder(&proof_bytes);
    let settings = intmax3_zkp::blob_sidecar::settings();
    let mut versioned_hashes = Vec::with_capacity(blobs.len());
    let mut sidecars = Vec::with_capacity(blobs.len() * 96);
    for (i, blob) in blobs.iter().enumerate() {
        let commitment = settings
            .blob_to_kzg_commitment(blob)
            .unwrap_or_else(|e| panic!("blob {i} commitment failed: {e:?}"));
        let comm_bytes = commitment.to_bytes();
        let proof = settings
            .compute_blob_kzg_proof(blob, &comm_bytes)
            .unwrap_or_else(|e| panic!("blob {i} KZG proof failed: {e:?}"));
        let proof_bytes_48 = proof.to_bytes();
        assert!(settings.verify_blob_kzg_proof(blob, &comm_bytes, &proof_bytes_48)?);
        let vh = versioned_hash(comm_bytes.as_ref());
        versioned_hashes.push(format!("0x{}", hex::encode(vh)));
        sidecars.extend_from_slice(comm_bytes.as_slice());
        sidecars.extend_from_slice(proof_bytes_48.as_slice());
    }
    let out_json = json!({
        "proof_length": proof_bytes.len(),
        "blob_count": blobs.len(),
        "versioned_hashes": versioned_hashes,
        "sidecars": format!("0x{}", hex::encode(&sidecars)),
    });
    fs::write(out_dir.join("kzg_sidecar.json"), serde_json::to_string_pretty(&out_json)?)?;
    Ok(())
}

#[derive(Serialize)]
struct Descriptor {
    channel_id: u32,
    token_index: u32,
    other_token_index: u32,
    amount: u64,
    alice: String,
    genesis_state_root: String,
    final_state_root: String,
    registration1: MemberFixture,
    registration2: MemberFixture,
    deposit_reg: DepositFixture,
    deposit_other: DepositFixture,
    blocks: Vec<BlockFixture>,
    vpis: VpiFixture,
    close_nonce: u64,
    final_epoch: u64,
    final_small_block_number: u64,
    close_freeze_nonce: u64,
    final_channel_state_digest: String,
    final_balance_state_h1: String,
    channel_fund_amounts: Vec<String>,
    token_registry: Vec<u32>,
    token_count: u8,
    channel_fund_intmax_state_root: String,
    burn_tx_hash: String,
    close_withdrawal_digest: String,
    snapshot_medium_block_number: u64,
    final_state_version: u64,
    final_settled_tx_chain: String,
    final_settled_tx_accumulator_root: String,
    initial_balance_commitment: String,
    other_nullifier: String,
    reg_nullifier: String,
    reg_next_commitment: String,
}

fn dummy_ciphertext(seed: u32) -> RegevCiphertext {
    RegevCiphertext {
        c1: (0..REGEV_N as u32)
            .map(|i| seed.wrapping_mul(2_654_435_761).wrapping_add(i) % REGEV_Q)
            .collect(),
        c2: (0..REGEV_N as u32)
            .map(|i| seed.wrapping_mul(40_503).wrapping_add(1000 + i) % REGEV_Q)
            .collect(),
    }
}

fn member_fixture(member_keys: &ChannelMemberKeys, channel_id_u32: u32) -> MemberFixture {
    let mut member_pk_gs = Vec::with_capacity(TEST_ACTIVE_MEMBERS);
    let mut member_pk_bs = Vec::with_capacity(TEST_ACTIVE_MEMBERS);
    let mut regev_pk_digests = Vec::with_capacity(TEST_ACTIVE_MEMBERS);
    let mut recipients = Vec::with_capacity(TEST_ACTIVE_MEMBERS);
    for i in 0..TEST_ACTIVE_MEMBERS {
        let leaf = member_keys.member_tree.get_leaf(i as u64);
        let recipient = Address::from_u32_slice(
            &[0x3333_0000u32
                .wrapping_add(channel_id_u32.wrapping_mul(16))
                .wrapping_add(i as u32); 5],
        )
        .unwrap();
        member_pk_gs.push(Bytes32::from(leaf.pk_g).to_string());
        member_pk_bs.push(Bytes32::from(leaf.pk_b).to_string());
        regev_pk_digests.push(Bytes32::from(leaf.regev_pk_digest).to_string());
        recipients.push(recipient.to_string());
    }
    MemberFixture {
        channel_id: channel_id_u32,
        bp_member_slot: 0,
        member_pk_gs,
        member_pk_bs,
        regev_pk_digests,
        recipients,
    }
}

fn wrap_and_export_from_vd(
    vd: &plonky2::plonk::circuit_data::VerifierCircuitData<F, C, D>,
    proofs: &[&plonky2::plonk::proof::ProofWithPublicInputs<F, C, D>],
) -> anyhow::Result<(String, Vec<String>)> {
    let wrapper = WrapperCircuit::<F, C, C, D>::new(vd);
    let cfg_json = export_mle_v2_config_json(&wrapper.data)?;
    let vk = setup_mle_vk_v2::<F, C, D>(&wrapper.data);
    let mut mle_jsons = Vec::with_capacity(proofs.len());
    for proof in proofs {
        let wrapped = wrapper.prove(proof)?;
        wrapper.data.verify(wrapped)?;
        let mut pw = PartialWitness::new();
        pw.set_proof_with_pis_target(&wrapper.wrap_proof, proof)?;
        let mle = prove_with_mle_v2::<F, C, D>(&wrapper.data, pw)?;
        verify_mle_proof_v2(&wrapper.data, &vk, &mle.proof)?;
        mle_jsons.push(export_mle_v2_json(&mle.proof, &vk, &wrapper.data)?);
    }
    Ok((cfg_json, mle_jsons))
}

fn main() -> anyhow::Result<()> {
    let out_dir = Path::new("contracts/test/data/late-incoming-unregistered-token-freeze");
    fs::create_dir_all(out_dir)?;

    let supported_user_counts = vec![2u32];

    // Deterministic RNGs.
    let mut rng = StdRng::seed_from_u64(0x1A7E_0001);
    let mut regev_rng = {
        use rand010::SeedableRng as _;
        rand_chacha010::ChaCha20Rng::seed_from_u64(0x1A7E_0002)
    };

    // Regev keys for channel 2's active members (slot 0 = Alice).
    let (alice_regev_pk, alice_regev_sk) = channel_keygen(&mut regev_rng);
    let (bob_regev_pk, _) = channel_keygen(&mut regev_rng);
    let (carol_regev_pk, _) = channel_keygen(&mut regev_rng);
    let alice_regev_digest = Bytes32::from(alice_regev_pk.poseidon_digest());

    let ch1_id = ChannelId::new(CHANNEL_SENDER as u64).unwrap();
    let ch2_id = ChannelId::new(CHANNEL_RECEIVER as u64).unwrap();
    let ch2_sks = test_fixture::deterministic_falcon_keys(CHANNEL_RECEIVER, TEST_ACTIVE_MEMBERS);
    let ch1_sks = test_fixture::deterministic_falcon_keys(CHANNEL_SENDER, TEST_ACTIVE_MEMBERS);
    let source_pk_g = ch1_sks[0].pk_g();
    let receiver_pk_g = ch2_sks[0].pk_g();

    // Stage 1: Build Spend + Balance circuits locally, execute the 5-block lifecycle and
    // produce all Balance proofs + ReceiveTransferWitnesses, then DROP Spend + Balance!
    eprintln!("[late-inc] Stage 1: BalanceProcessor + 5-block lifecycle (drops immediately after)");
    let bwg = BlockWitnessGeneratorHandle::new(BlockWitnessGenerator::new(&supported_user_counts));
    let initial_ext_state = bwg.borrow().current_extended_public_state();
    let genesis_root = initial_ext_state.commitment();

    let (
        balance_vd,
        spend_vd,
        reg1_fx,
        reg2_fx,
        ch2_recipients,
        ch2_full_private_state,
        ch2_initial_balance_proof,
        deposit_reg,
        deposit_other,
        sender_delta_ct,
        delta_ct_other,
        delta_ct_reg,
        tx_leaf_other,
        tx_leaf_reg,
        tx_tree_root_bytes,
        final_ext_state,
        recv_witness_other,
        recv_witness_reg,
    ) = {
        let spend_circuit = SpendCircuit::<F, C, D>::new();
        let spend_vd = spend_circuit.data.verifier_data();
        let balance_processor = BalanceProcessor::<F, C, D>::new(&spend_vd);
        let balance_vd = balance_processor.balance_vd();

        let mut ch1_bal = BalanceWitnessGenerator::new(ch1_id, Salt::rand(&mut rng), bwg.clone(), &balance_processor)?;
        let ch2_bal = BalanceWitnessGenerator::new(ch2_id, Salt::rand(&mut rng), bwg.clone(), &balance_processor)?;
        let ch2_initial_balance_proof = ch2_bal.balance_proof.clone();
        let ch2_full_private_state = ch2_bal.full_private_state.clone();

        // Block 1: register ch2 (so ch2's SettlementManager can bind at genesis head 0 before
        // any blocks or tokens exist, keeping lastPostedBlock[2] == 0); Block 2: register ch1.
        let (member_keys1, member_keys2) = {
            let mut g = bwg.borrow_mut();
            let k2 = g.add_channel_registration(CHANNEL_RECEIVER);
            let k1 = g.add_channel_registration(CHANNEL_SENDER);
            g.add_registration_block(0)?;
            g.add_registration_block(0)?;
            (k1, k2)
        };
        let reg1_fx = member_fixture(&member_keys1, CHANNEL_SENDER);
        let reg2_fx = member_fixture(&member_keys2, CHANNEL_RECEIVER);
        let ch2_recipients: Vec<Address> = (0..TEST_ACTIVE_MEMBERS)
            .map(|i| {
                Address::from_u32_slice(
                    &[0x3333_0000u32
                        .wrapping_add(CHANNEL_RECEIVER.wrapping_mul(16))
                        .wrapping_add(i as u32); 5],
                )
                .unwrap()
            })
            .collect();

        // Block 3 (deposit TOKEN=55 into ch1) and Block 4 (deposit OTHER_TOKEN=99 into ch1).
        let depositor = Address::rand(&mut rng);
        let dep_salt_reg = Salt::rand(&mut rng);
        let dep_salt_other = Salt::rand(&mut rng);
        let dep_reg_recip = calculate_recipient_from_user_id(ch1_id, dep_salt_reg);
        let dep_other_recip = calculate_recipient_from_user_id(ch1_id, dep_salt_other);

        let deposit_reg = Deposit {
            deposit_index: Default::default(),
            block_number: Default::default(),
            depositor,
            recipient: dep_reg_recip,
            token_index: TOKEN,
            amount: U256::from(AMOUNT),
            aux_data: Bytes32::default(),
        };
        {
            let mut g = bwg.borrow_mut();
            g.add_deposit(depositor, dep_reg_recip, TOKEN, U256::from(AMOUNT), Bytes32::default())?;
            g.add_block(0, &[], 0, Bytes32::default())?;
        }
        let recv_dep_reg = ch1_bal.receive_deposit_witness(&ReceiveDepositData {
            receiver: dep_reg_recip,
            deposit_salt: dep_salt_reg,
        })?;
        let bal_after_dep_reg = balance_processor.prove_receive_deposit(&recv_dep_reg)?;
        ch1_bal.commit_receive_deposit(&bal_after_dep_reg, &recv_dep_reg)?;

        let deposit_other = Deposit {
            deposit_index: Default::default(),
            block_number: Default::default(),
            depositor,
            recipient: dep_other_recip,
            token_index: OTHER_TOKEN,
            amount: U256::from(AMOUNT),
            aux_data: Bytes32::default(),
        };
        {
            let mut g = bwg.borrow_mut();
            g.add_deposit(depositor, dep_other_recip, OTHER_TOKEN, U256::from(AMOUNT), Bytes32::default())?;
            g.add_block(0, &[], 0, Bytes32::default())?;
        }
        let recv_dep_other = ch1_bal.receive_deposit_witness(&ReceiveDepositData {
            receiver: dep_other_recip,
            deposit_salt: dep_salt_other,
        })?;
        let bal_after_dep_other = balance_processor.prove_receive_deposit(&recv_dep_other)?;
        ch1_bal.commit_receive_deposit(&bal_after_dep_other, &recv_dep_other)?;

        // Block 5: ch1 sends 1 Tx with TWO C2C transfers to ch2 (OTHER_TOKEN=99, TOKEN=55).
        let sender_proof_before_send = ch1_bal.balance_proof.clone();
        let sender_delta_ct = dummy_ciphertext(42);
        let delta_ct_other = encrypt_amount(&mut regev_rng, &alice_regev_pk, AMOUNT)?.0;
        let delta_ct_reg = encrypt_amount(&mut regev_rng, &alice_regev_pk, AMOUNT)?.0;
        let tx_leaf_other = tx_leaf_hash(
            source_pk_g,
            sender_delta_ct.digest(),
            receiver_pk_g,
            alice_regev_digest,
            delta_ct_other.digest(),
        );
        let tx_leaf_reg = tx_leaf_hash(
            source_pk_g,
            sender_delta_ct.digest(),
            receiver_pk_g,
            alice_regev_digest,
            delta_ct_reg.digest(),
        );

        let transfer_salt_other = Salt::rand(&mut rng);
        let transfer_salt_reg = Salt::rand(&mut rng);
        let transfer_other = Transfer {
            recipient: calculate_recipient_from_user_id(ch2_id, transfer_salt_other),
            token_index: OTHER_TOKEN,
            amount: U256::from(AMOUNT),
            aux_data: tx_leaf_other,
        };
        let transfer_reg = Transfer {
            recipient: calculate_recipient_from_user_id(ch2_id, transfer_salt_reg),
            token_index: TOKEN,
            amount: U256::from(AMOUNT),
            aux_data: tx_leaf_reg,
        };

        let spend_witness = ch1_bal.spend_witness(&[transfer_other.clone(), transfer_reg.clone()])?;
        let spend_proof = spend_circuit.prove(&spend_witness)?;

        let mut transfer_tree = TransferTree::init();
        transfer_tree.push(transfer_other.clone());
        transfer_tree.push(transfer_reg.clone());
        let transfer_merkle_other = transfer_tree.prove(0);
        let transfer_merkle_reg = transfer_tree.prove(1);
        let transfer_tree_root = transfer_tree.get_root();

        let tx = Tx {
            transfer_tree_root,
            nonce: ch1_bal.full_private_state.nonce,
        };
        let mut tx_tree = TxTree::init();
        tx_tree.update(ch1_id.as_u64(), tx.clone());
        let tx_merkle_proof = tx_tree.prove(ch1_id.as_u64());

        let tx_v2 = TxV2 {
            tx_class: TxClass::UserTransfer,
            transfer_tree_root,
            nonce: tx.nonce,
            channel_action_root: PoseidonHashOut::default(),
        };
        let mut tx_v2_tree = TxV2Tree::init();
        tx_v2_tree.update(ch1_id.as_u64(), tx_v2);
        let tx_tree_root_bytes: Bytes32 = tx_v2_tree.get_root().into();
        let tx_v2_merkle_proof = tx_v2_tree.prove(ch1_id.as_u64());

        let tx_v2_witness = BlockTxV2Witness {
            tx_v2_indices: vec![ch1_id.as_u64(), 0],
            tx_v2s: vec![tx_v2, TxV2::default()],
            tx_v2_merkle_proofs: vec![tx_v2_merkle_proof.clone(), tx_v2_merkle_proof.clone()],
            new_member_leaves: None,
            channel_action_indices: None,
            channel_actions: None,
            channel_action_merkle_proofs: None,
        };
        bwg.borrow_mut().add_block_with_tx_v2(
            CHANNEL_SENDER,
            &[1],
            1,
            tx_tree_root_bytes,
            Some(tx_v2_witness),
        )?;
        let final_ext_state = bwg.borrow().current_extended_public_state();

        let send_tx_witness = ch1_bal.send_tx_witness(&SendTxData {
            spend_proof: spend_proof.clone(),
            tx_tree_root: tx_tree_root_bytes,
            tx: tx.clone(),
            tx_merkle_proof: tx_merkle_proof.clone(),
            tx_v2: Some(tx_v2),
            tx_v2_merkle_proof: Some(tx_v2_merkle_proof.clone()),
            transfer: transfer_other.clone(),
            transfer_merkle_proof: transfer_merkle_other.clone(),
        })?;
        let ch1_after_send = balance_processor.prove_send_tx(&send_tx_witness)?;
        ch1_bal.commit_send_tx(&ch1_after_send, &send_tx_witness, &spend_witness)?;

        let recv_witness_other = ch2_bal.receive_transfer_witness(&ReceiveTransferData {
            to: ch2_id,
            transfer: transfer_other,
            sender_proof: sender_proof_before_send.clone(),
            spend_proof: spend_proof.clone(),
            tx_tree_root: tx_tree_root_bytes,
            tx: tx.clone(),
            tx_merkle_proof: tx_merkle_proof.clone(),
            transfer_index: 0,
            transfer_merkle_proof: transfer_merkle_other,
            transfer_salt: transfer_salt_other,
            tx_v2: Some(tx_v2),
            tx_v2_merkle_proof: Some(tx_v2_merkle_proof.clone()),
        })?;
        let recv_witness_reg = ch2_bal.receive_transfer_witness(&ReceiveTransferData {
            to: ch2_id,
            transfer: transfer_reg,
            sender_proof: sender_proof_before_send,
            spend_proof,
            tx_tree_root: tx_tree_root_bytes,
            tx,
            tx_merkle_proof,
            transfer_index: 1,
            transfer_merkle_proof: transfer_merkle_reg,
            transfer_salt: transfer_salt_reg,
            tx_v2: Some(tx_v2),
            tx_v2_merkle_proof: Some(tx_v2_merkle_proof),
        })?;

        (
            balance_vd,
            spend_vd,
            reg1_fx,
            reg2_fx,
            ch2_recipients,
            ch2_full_private_state,
            ch2_initial_balance_proof,
            deposit_reg,
            deposit_other,
            sender_delta_ct,
            delta_ct_other,
            delta_ct_reg,
            tx_leaf_other,
            tx_leaf_reg,
            tx_tree_root_bytes,
            final_ext_state,
            recv_witness_other,
            recv_witness_reg,
        )
    };
    let alice_addr = ch2_recipients[0];
    let final_state_root = final_ext_state.commitment();

    // Stage 2: ChannelCloseCircuit + wrap/MLE (drop each circuit before building the next).
    eprintln!("[late-inc] Stage 2: ChannelCloseCircuit + wrap/MLE");
    let mut token_registry = BalanceState::single_token_registry(0);
    token_registry[1] = TOKEN;
    let token_count: u8 = 2;
    let amounts = [U256::zero(); MAX_CHANNEL_TOKENS];
    let enc: Vec<_> = (0..TEST_ACTIVE_MEMBERS as u32).map(|i| dummy_ciphertext(1 + i)).collect();
    let final_balance_state = BalanceState {
        channel_id: ch2_id,
        member_count: TEST_ACTIVE_MEMBERS as u8,
        delegate_count: 0,
        enc_balances: BalanceState::pad_enc_balances_token0(&enc),
        regev_pk_digests: BalanceState::pad_regev_pk_digests(&[
            alice_regev_digest,
            Bytes32::from(bob_regev_pk.poseidon_digest()),
            Bytes32::from(carol_regev_pk.poseidon_digest()),
        ]),
        recipients: BalanceState::pad_recipients(&ch2_recipients),
        settled_tx_chain: Bytes32::default(),
        settled_tx_accumulator_root: Bytes32::default(),
        state_version: 9,
        pending_adds: BalanceState::pad_pending_adds_token0(&vec![0u32; TEST_ACTIVE_MEMBERS]),
        token_registry,
        token_count,
    };
    let final_state = ChannelState {
        channel_id: ch2_id,
        epoch: 3,
        small_block_number: 7,
        close_freeze_nonce: 0,
        channel_fund: ChannelFund {
            channel_id: ch2_id,
            amounts,
            intmax_state_root: genesis_root,
        },
        balance_state: final_balance_state.clone(),
        h2_tag: Bytes32::default(),
        shared_native_nullifier_root: Bytes32::from_u32_slice(&[3, 0, 0, 0, 0, 0, 0, 0]).unwrap(),
        unallocated_confirmed_incoming: U256::zero(),
        prev_digest: Bytes32::from_u32_slice(&[4, 0, 0, 0, 0, 0, 0, 0]).unwrap(),
        digest: Bytes32::default(),
        member_signatures: vec![MemberSignature {
            member_slot: 0,
            pk_g: receiver_pk_g,
            signature: vec![1],
        }],
    }
    .with_computed_digest();
    let close_tx = CloseWithdrawal {
        channel_id: ch2_id,
        final_channel_state_digest: final_state.digest,
        final_balance_state_h1: final_state.balance_state.h1(),
        intmax_state_root: genesis_root,
        burn_tx_hash: Bytes32::default(),
        burn_amount: U256::zero(),
        zkp: vec![1, 2, 3],
    };
    let close_intent = CloseIntent::new(&final_state, &close_tx)?;

    let (close_pis, close_vd, close_proof) = {
        let member_auth: Vec<MemberCloseAuth> = ch2_sks.iter().map(|k| MemberCloseAuth { pk_g: k.pk_g() }).collect();
        let hs: Vec<[u16; FALCON_N]> = ch2_sks.iter().map(|k| k.pk_coefficients()).collect();
        let sigs: Vec<FalconSignature> = ch2_sks.iter().map(|k| k.sign(final_state.digest)).collect();
        let signers: Vec<(&[u16; FALCON_N], &FalconSignature)> = hs.iter().zip(sigs.iter()).collect();
        let (agg_vd, agg_proof) = {
            let agg = FalconBatchAggCircuit::<F, C, D>::new();
            let p = agg.prove(&FalconAggWitness::for_signatures(final_state.digest, &signers))?;
            (agg.verifier_data(), p)
        };
        let close_circuit = ChannelCloseCircuit::<F, C, D>::new(&balance_vd, &agg_vd);
        let close_witness = ChannelCloseFullWitness {
            close: ChannelCloseWitness {
                final_channel_state: final_state.clone(),
                close_tx,
                close_intent: close_intent.clone(),
            },
            final_balance_proof: ch2_initial_balance_proof.clone(),
            member_auth,
            agg_proof,
        };
        let p = close_circuit.prove(&close_witness)?;
        close_circuit.data.verify(p.clone())?;
        let pis = ChannelClosePublicInputs::from_u64_slice(
            &p.public_inputs[..CHANNEL_CLOSE_PUBLIC_INPUTS_LEN].to_u64_vec(),
        )?;
        (pis, close_circuit.data.verifier_data(), p)
    };
    let close_intent_digest = close_pis.close_intent_digest;
    {
        let (cfg, mles) = wrap_and_export_from_vd(&close_vd, &[&close_proof])?;
        fs::write(out_dir.join("close_intent_mle_config.json"), &cfg)?;
        fs::write(out_dir.join("close_intent_mle.json"), &mles[0])?;
    }

    // Stage 3: CloseAssetBackingCircuit + wrap/MLE (drop backing before wrapping).
    eprintln!("[late-inc] Stage 3: CloseAssetBackingCircuit + wrap/MLE");
    let (initial_bal_commitment, backing_vd, backing_proof) = {
        let backing_circuit = CloseAssetBackingCircuit::<F, C, D>::new(&balance_vd);
        let backing_witness =
            CloseAssetBackingWitness::<F, C, D>::from_full_private_state_and_channel_state(
                &ch2_full_private_state,
                &final_state,
                ch2_initial_balance_proof,
                initial_ext_state.clone(),
                &balance_vd,
            )?;
        let p = backing_circuit.prove(&backing_witness)?;
        backing_circuit.data.verify(p.clone())?;
        let pis = CloseAssetBackingPublicInputs::from_u64_slice(
            &p.public_inputs[..CLOSE_ASSET_BACKING_PUBLIC_INPUTS_LEN].to_u64_vec(),
        )?;
        assert_eq!(pis.token_funds_digest, close_pis.token_funds_digest);
        (pis.balance_state_commitment, backing_circuit.data.verifier_data(), p)
    };
    {
        let (cfg, mles) = wrap_and_export_from_vd(&backing_vd, &[&backing_proof])?;
        fs::write(out_dir.join("backing_mle_config.json"), &cfg)?;
        fs::write(out_dir.join("backing_mle.json"), &mles[0])?;
    }

    // Stage 4: PostCloseClaimCircuit::new_late_binding() -> prove both bindings -> DROP!
    eprintln!("[late-inc] Stage 4: PostCloseClaimCircuit::new_late_binding() (2 bindings)");
    let (binding_vd, binding_proof_other, binding_proof_reg) = {
        let binding_circuit = PostCloseClaimCircuit::new_late_binding();
        let slot_tree = final_balance_state.slot_tree();
        let slot_inclusion = slot_tree.prove(0);
        let empty_acc = IncrementalMerkleTree::<Bytes32>::new(SETTLED_TX_ACCUMULATOR_HEIGHT);
        let dummy_acc_proof = empty_acc.prove(0);

        let prove_binding = |token_index: u32, delta_ct: &RegevCiphertext, tx_leaf: Bytes32| {
            let tx_hash = inter_channel_tx_hash(ch1_id, ch2_id, token_index, tx_tree_root_bytes, tx_leaf);
            let shared_nf = PostCloseIncomingClaim::derive_shared_native_nullifier(
                close_intent_digest,
                tx_hash,
                receiver_pk_g,
            );
            let binding_pis = PostCloseClaimPublicInputs {
                close_intent_digest,
                receiver_channel_id: ch2_id,
                incoming_tx_hash: tx_hash,
                receiver_pk_g,
                recipient: alice_addr,
                shared_native_nullifier: shared_nf,
                amount: AMOUNT,
                final_balance_state_h1: final_balance_state.h1(),
                final_settled_tx_accumulator_root: Bytes32::default(),
                token_index,
            };
            let binding_witness = PostCloseClaimFullWitness {
                public_inputs: binding_pis,
                source_pk_g,
                sender_delta_digest: sender_delta_ct.digest(),
                receiver_delta_digest: delta_ct.digest(),
                tx_tree_root: tx_tree_root_bytes,
                source_channel_id: CHANNEL_SENDER,
                incoming_tx_inclusion: dummy_acc_proof.clone(),
                incoming_tx_index: 0,
                slot_tree_root: slot_tree.get_root(),
                slot_inclusion: slot_inclusion.clone(),
                slot_enc_balance_digests: BalanceState::token_ct_digests(&final_balance_state.enc_balances[0]),
                slot_pending_adds: final_balance_state.pending_adds[0],
                token_count: final_balance_state.token_count,
                token_registry: final_balance_state.token_registry,
                settled_tx_chain: final_balance_state.settled_tx_chain,
                state_version: final_balance_state.state_version,
                member_count: final_balance_state.member_count,
                delegate_count: final_balance_state.delegate_count,
                receiver_member_index: 0,
                regev_a: alice_regev_pk.a.clone(),
                regev_b: alice_regev_pk.b.clone(),
                delta_c1: delta_ct.c1.clone(),
                delta_c2: delta_ct.c2.clone(),
                regev_s: alice_regev_sk.s.clone(),
            };
            let p = binding_circuit.prove(&binding_witness)?;
            binding_circuit.data.verify(p.clone())?;
            Ok::<_, anyhow::Error>(p)
        };
        let p_other = prove_binding(OTHER_TOKEN, &delta_ct_other, tx_leaf_other)?;
        let p_reg = prove_binding(TOKEN, &delta_ct_reg, tx_leaf_reg)?;
        (binding_circuit.data.verifier_data(), p_other, p_reg)
    };

    // Stage 5: LateIncomingCircuit -> prove both -> DROP -> single WrapperCircuit for both!
    eprintln!("[late-inc] Stage 5: LateIncomingCircuit (2 proofs) + single wrap/MLE");
    let (other_pis, reg_pis, late_vd, late_proof_other, late_proof_reg) = {
        let late_incoming_circuit = LateIncomingCircuit::<F, C, D>::new(&balance_vd, &spend_vd, &binding_vd);
        let p_other = late_incoming_circuit.prove(&recv_witness_other, &binding_proof_other, &final_ext_state)?;
        late_incoming_circuit.data.verify(p_other.clone())?;
        let pis_other = LateIncomingPublicInputs::from_u64_slice(&p_other.public_inputs.to_u64_vec())?;
        assert_eq!(pis_other.token_index, OTHER_TOKEN);
        assert_eq!(pis_other.amount, AMOUNT);
        assert_eq!(pis_other.previous_balance_commitment, initial_bal_commitment);

        let p_reg = late_incoming_circuit.prove(&recv_witness_reg, &binding_proof_reg, &final_ext_state)?;
        late_incoming_circuit.data.verify(p_reg.clone())?;
        let pis_reg = LateIncomingPublicInputs::from_u64_slice(&p_reg.public_inputs.to_u64_vec())?;
        assert_eq!(pis_reg.token_index, TOKEN);
        assert_eq!(pis_reg.amount, AMOUNT);
        assert_eq!(pis_reg.previous_balance_commitment, initial_bal_commitment);

        (pis_other, pis_reg, late_incoming_circuit.data.verifier_data(), p_other, p_reg)
    };
    {
        let (late_cfg, mles) = wrap_and_export_from_vd(&late_vd, &[&late_proof_other, &late_proof_reg])?;
        fs::write(out_dir.join("late_incoming_mle_config.json"), &late_cfg)?;
        fs::write(out_dir.join("late_incoming_other_mle.json"), &mles[0])?;
        fs::write(out_dir.join("late_incoming_reg_mle.json"), &mles[1])?;
    }

    // Stage 6: ValidityCircuit (5 blocks) + wrap/MLE + KZG sidecar (one circuit in RAM at a time).
    eprintln!("[late-inc] Stage 6: ValidityCircuit (5 blocks) + wrap/MLE + KZG sidecar");
    let vpis = {
        let (block_chain_vd, final_block_chain_proof) = {
            let block_hash_chain_processor = BlockHashChainProcessor::<F, C, D>::new(&supported_user_counts);
            let vd = block_hash_chain_processor.block_chain_vd();
            let mut prev_block_proof = None;
            let mut last_block_proof = None;
            {
                let guard = bwg.borrow();
                for block_idx in 1..=guard.block_number.as_u64() {
                    let bn = BlockNumber::new(block_idx).unwrap();
                    let w = guard.block_chain_witness.get(&bn).cloned().unwrap();
                    let init_s = if prev_block_proof.is_none() {
                        Some(initial_ext_state.clone())
                    } else {
                        None
                    };
                    let p = block_hash_chain_processor.prove_block(init_s, prev_block_proof.clone(), &w)?;
                    prev_block_proof = Some(p.clone());
                    last_block_proof = Some(p);
                }
            }
            (vd, last_block_proof.unwrap())
        };

        let (agg_list_vd, list_proof) = {
            let agg_circuit = FalconAggCircuit::<F, C, D>::new();
            let agg_list_circuit = AggListCircuit::<F, C, D>::new(&agg_circuit.verifier_data());
            let p = bwg.borrow().build_agg_sig_list_proof(&agg_circuit, &agg_list_circuit)?;
            (agg_list_circuit.verifier_data(), p)
        };

        let validity_prover = Address::default();
        let (validity_vd, validity_proof) = {
            let validity_circuit = ValidityCircuit::<F, C, D>::new(&block_chain_vd, &agg_list_vd);
            let p = validity_circuit.prove(&final_block_chain_proof, list_proof.as_ref(), validity_prover)?;
            validity_circuit.verify(&p)?;
            (validity_circuit.data.verifier_data(), p)
        };

        let block_chain_inputs = BlockChainPublicInputs::<F, C, D>::from_u64_slice(
            &final_block_chain_proof.public_inputs.to_u64_vec(),
            &block_chain_vd.common.config,
        )?;
        let vpis = ValidityPublicInputs::from_states(
            &block_chain_inputs.initial_ext_public_state,
            &block_chain_inputs.ext_public_state,
            validity_prover,
        );

        let (cfg, mles) = wrap_and_export_from_vd(&validity_vd, &[&validity_proof])?;
        fs::write(out_dir.join("validity_mle_config.json"), &cfg)?;
        fs::write(out_dir.join("validity_mle.json"), &mles[0])?;
        write_kzg_sidecar(&mles[0], out_dir)?;
        vpis
    };

    // Export blocks & descriptor.
    let blocks: Vec<BlockFixture> = {
        let guard = bwg.borrow();
        (1..=guard.block_number.as_u64())
            .map(|bn| {
                let b = &guard.blocks[bn as usize];
                BlockFixture {
                    channel_id: b.channel_id,
                    timestamp: b.timestamp,
                    tx_tree_root: Bytes32::from(b.tx_tree_root).to_string(),
                    key_ids: b.key_ids.clone(),
                    block_number: bn,
                }
            })
            .collect()
    };

    let desc = Descriptor {
        channel_id: CHANNEL_RECEIVER,
        token_index: TOKEN,
        other_token_index: OTHER_TOKEN,
        amount: AMOUNT,
        alice: alice_addr.to_string(),
        genesis_state_root: genesis_root.to_string(),
        final_state_root: final_state_root.to_string(),
        registration1: reg1_fx,
        registration2: reg2_fx,
        deposit_reg: DepositFixture {
            depositor: deposit_reg.depositor.to_string(),
            recipient: deposit_reg.recipient.to_string(),
            token_index: TOKEN,
            amount: AMOUNT.to_string(),
            aux_data: Bytes32::default().to_string(),
        },
        deposit_other: DepositFixture {
            depositor: deposit_other.depositor.to_string(),
            recipient: deposit_other.recipient.to_string(),
            token_index: OTHER_TOKEN,
            amount: AMOUNT.to_string(),
            aux_data: Bytes32::default().to_string(),
        },
        blocks,
        vpis: VpiFixture {
            initial_block_number: vpis.initial_block_number.as_u64(),
            initial_block_chain: vpis.initial_block_chain.to_string(),
            initial_ext_commitment: vpis.initial_ext_commitment.to_string(),
            final_block_number: vpis.final_block_number.as_u64(),
            final_block_chain: vpis.final_block_chain.to_string(),
            final_ext_commitment: vpis.final_ext_commitment.to_string(),
            prover: vpis.prover.to_string(),
        },
        close_nonce: close_intent.close_nonce,
        final_epoch: close_intent.final_epoch,
        final_small_block_number: close_intent.final_small_block_number,
        close_freeze_nonce: close_intent.close_freeze_nonce,
        final_channel_state_digest: close_intent.final_channel_state_digest.to_string(),
        final_balance_state_h1: close_intent.final_balance_state_h1.to_string(),
        channel_fund_amounts: amounts.iter().map(|a| a.to_string()).collect(),
        token_registry: token_registry.to_vec(),
        token_count,
        channel_fund_intmax_state_root: genesis_root.to_string(),
        burn_tx_hash: close_intent.burn_tx_hash.to_string(),
        close_withdrawal_digest: close_intent.close_withdrawal_digest.to_string(),
        snapshot_medium_block_number: close_intent.snapshot_medium_block_number,
        final_state_version: close_intent.final_state_version,
        final_settled_tx_chain: close_intent.final_settled_tx_chain.to_string(),
        final_settled_tx_accumulator_root: Bytes32::default().to_string(),
        initial_balance_commitment: initial_bal_commitment.to_string(),
        other_nullifier: other_pis.receive_nullifier.to_string(),
        reg_nullifier: reg_pis.receive_nullifier.to_string(),
        reg_next_commitment: reg_pis.next_balance_commitment.to_string(),
    };
    fs::write(out_dir.join("descriptor.json"), serde_json::to_string_pretty(&desc)?)?;

    println!(
        "Wrote zero-mock fixtures to {} (OTHER_TOKEN={} nf={}, TOKEN={} nf={})",
        out_dir.display(),
        OTHER_TOKEN,
        other_pis.receive_nullifier,
        TOKEN,
        reg_pis.receive_nullifier,
    );
    Ok(())
}
