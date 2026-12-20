//! Generates real, zero-mock fixtures for `empty-genesis-head-unclosable-bind-floor`:
//!   1. Real initial `Balance` proof for channel 2 (`block_r = 0`, `settled_tx_chain = 0`,
//!      `PublicState::genesis()`, empty `AssetTree`).
//!   2. Real `ChannelCloseCircuit` MLE/WHIR proof + config + descriptor for channel 2's empty
//!      genesis head (`channel_fund_intmax_state_root = ExtendedPublicState::genesis().commitment()`).
//!   3. Real `CloseAssetBackingCircuit` MLE/WHIR proof + config over the same initial Balance proof
//!      (`anchor_block_number = 0`, `processed_send_block_number = 0`).
//!   4. Real EIP-4844 `SimpleCoder` KZG sidecar for `contracts/test/data/close_lifecycle_validity_mle.json`
//!      so channel 1 advances the real `IntmaxRollup` from block 0 to finalized block 3.
//!
//! Run:
//!   cargo run --release --features "close-fixture-bin authenticated-tail-receive" \
//!     --example empty-genesis-head-unclosable-bind-floor

use std::{fs, path::Path};

use c_kzg::{BYTES_PER_BLOB, Blob};
use intmax3_zkp::{
    circuits::{
        balance::balance_pis::BalanceFullPublicInputs,
        channel::{
            close_asset_backing_circuit::{
                CLOSE_ASSET_BACKING_PUBLIC_INPUTS_LEN, CloseAssetBackingCircuit,
                CloseAssetBackingPublicInputs, CloseAssetBackingWitness,
            },
            close_circuit::test_fixture,
            close_pis::{CHANNEL_CLOSE_PUBLIC_INPUTS_LEN, ChannelClosePublicInputs},
        },
        validity::block_hash_chain::ext_public_state::ExtendedPublicState,
    },
    common::{
        balance_state::BalanceState,
        channel::ChannelFund,
        channel_id::ChannelId,
        private_state::FullPrivateState,
        salt::Salt,
    },
    ethereum_types::{bytes32::Bytes32, u32limb_trait::U32LimbTrait as _, u256::U256},
    public_close_prover::{wrap_and_export_backing_mle, wrap_and_export_circuit_mle},
    utils::conversion::ToU64,
};
use plonky2::{
    field::goldilocks_field::GoldilocksField, plonk::config::PoseidonGoldilocksConfig,
};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

type F = GoldilocksField;
type C = PoseidonGoldilocksConfig;
const D: usize = 2;

const CHANNEL_ID: u32 = 2;
const FIELD_ELEMENTS_PER_BLOB: usize = 4096;
const PAYLOAD_BYTES_PER_FE: usize = 31;

#[derive(Serialize)]
struct CloseIntentDescriptor {
    channel_id: u32,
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

fn write_close_lifecycle_kzg_sidecar(out_dir: &Path) -> anyhow::Result<()> {
    let fixture_path = Path::new("contracts/test/data/close_lifecycle_validity_mle.json");
    let raw_json = fs::read_to_string(fixture_path)?;
    let v: Value = serde_json::from_str(&raw_json)?;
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
        assert!(
            settings
                .verify_blob_kzg_proof(blob, &comm_bytes, &proof_bytes_48)
                .unwrap_or_else(|e| panic!("blob {i} KZG verify errored: {e:?}")),
            "blob {i} KZG proof failed verification"
        );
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
    fs::write(
        out_dir.join("kzg_sidecar.json"),
        serde_json::to_string_pretty(&out_json)?,
    )?;
    eprintln!(
        "[bind-floor] wrote kzg_sidecar.json ({} proof bytes, {} blob(s))",
        proof_bytes.len(),
        blobs.len()
    );
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let out_dir = Path::new("contracts/test/data/empty-genesis-head-unclosable-bind-floor");
    fs::create_dir_all(out_dir)?;

    eprintln!("[bind-floor] Step 1: write KZG sidecar for close_lifecycle_validity_mle.json");
    write_close_lifecycle_kzg_sidecar(out_dir)?;

    eprintln!("[bind-floor] Step 2: build Balance + ChannelClose + CloseAssetBacking circuits");
    let fx = test_fixture::fixture();
    let balance_vd = fx.balance_processor.balance_vd();
    let backing_circuit = CloseAssetBackingCircuit::<F, C, D>::new(&balance_vd);

    // Real empty-genesis Balance proof for channel 2 at genesis ExtendedPublicState.
    let ext = ExtendedPublicState::default();
    let genesis_root = ext.commitment();
    let lc_json: Value = serde_json::from_str(&fs::read_to_string(
        "contracts/test/data/close_lifecycle.json",
    )?)?;
    assert_eq!(
        genesis_root.to_string(),
        lc_json["genesis_state_root"].as_str().unwrap(),
        "ExtendedPublicState::default() must match close_lifecycle.json genesis_state_root"
    );

    let salt = Salt::default();
    let full_private_state = FullPrivateState::new(salt);
    let init_balance_proof = fx
        .balance_processor
        .prove_initial(ChannelId::new(CHANNEL_ID as u64).unwrap(), salt)?;
    let balance_pis = BalanceFullPublicInputs::<F, C, D>::from_u64_slice(
        &init_balance_proof.public_inputs.to_u64_vec(),
        &balance_vd.common.config,
    )?
    .pis;
    assert_eq!(balance_pis.block_r.as_u64(), 0, "initial balance block_r == 0");
    assert_eq!(
        balance_pis.settled_tx_chain,
        Bytes32::default(),
        "initial settled_tx_chain == 0"
    );
    assert_eq!(balance_pis.public_state, ext.inner, "initial public_state == genesis");

    // Step 3: Prove real ChannelCloseCircuit over the empty genesis head of channel 2.
    eprintln!("[bind-floor] Step 3: prove empty-genesis ChannelCloseCircuit (channel {CHANNEL_ID})");
    let member_count = test_fixture::TEST_ACTIVE_MEMBERS;
    let member_keys = test_fixture::deterministic_falcon_keys(CHANNEL_ID, member_count);
    let token_registry = BalanceState::single_token_registry(0);
    let token_count: u8 = 1;
    let amounts = ChannelFund::single_token_amounts(U256::zero());

    let close_witness = test_fixture::build_close_full_witness_over_balance_proof(
        CHANNEL_ID,
        &member_keys,
        genesis_root,
        balance_pis.settled_tx_chain,
        token_registry,
        token_count,
        amounts,
        init_balance_proof.clone(),
    );
    let close_proof = fx.close_circuit.prove(&close_witness)?;
    fx.close_circuit.data.verify(close_proof.clone())?;
    let close_limbs: Vec<u64> =
        close_proof.public_inputs[..CHANNEL_CLOSE_PUBLIC_INPUTS_LEN].to_u64_vec();
    let close_pis = ChannelClosePublicInputs::from_u64_slice(&close_limbs)?;
    assert_eq!(close_pis.channel_id.channel_id(), CHANNEL_ID);
    assert_eq!(close_pis.channel_fund_intmax_state_root, genesis_root);
    assert_eq!(close_pis.final_settled_tx_chain, Bytes32::default());
    assert_eq!(close_pis.close_freeze_nonce, 1);

    eprintln!("[bind-floor] Step 4: wrap + MLE export (ChannelClose)");
    let close_mle = wrap_and_export_circuit_mle(&fx.close_circuit.data, &close_proof)?;
    fs::write(out_dir.join("close_intent_mle.json"), &close_mle.mle_json)?;
    fs::write(
        out_dir.join("close_intent_mle_config.json"),
        &close_mle.mle_config_json,
    )?;

    let final_state = &close_witness.close.final_channel_state;
    let descriptor = CloseIntentDescriptor {
        channel_id: close_pis.channel_id.channel_id(),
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
        out_dir.join("close_intent.json"),
        serde_json::to_string_pretty(&descriptor)?,
    )?;

    // Step 5: Prove real CloseAssetBackingCircuit over the same empty-genesis Balance proof.
    eprintln!("[bind-floor] Step 5: prove empty-genesis CloseAssetBackingCircuit");
    let backing_witness =
        CloseAssetBackingWitness::<F, C, D>::from_full_private_state_and_channel_state(
            &full_private_state,
            final_state,
            init_balance_proof,
            ext,
            &balance_vd,
        )?;
    let backing_proof = backing_circuit.prove(&backing_witness)?;
    backing_circuit.data.verify(backing_proof.clone())?;
    let backing_limbs: Vec<u64> =
        backing_proof.public_inputs[..CLOSE_ASSET_BACKING_PUBLIC_INPUTS_LEN].to_u64_vec();
    let backing_pis = CloseAssetBackingPublicInputs::from_u64_slice(&backing_limbs)?;
    assert_eq!(backing_pis.channel_id.channel_id(), CHANNEL_ID);
    assert_eq!(backing_pis.anchor_block_number.as_u64(), 0);
    assert_eq!(backing_limbs[26], 0, "processed_send_block_number == 0");
    assert_eq!(backing_pis.token_funds_digest, close_pis.token_funds_digest);
    assert_eq!(backing_pis.settled_tx_chain, close_pis.final_settled_tx_chain);

    eprintln!("[bind-floor] Step 6: wrap + MLE export (CloseAssetBacking)");
    let backing_mle = wrap_and_export_backing_mle(&backing_circuit, &backing_proof)?;
    fs::write(out_dir.join("backing_mle.json"), &backing_mle.mle_json)?;
    fs::write(
        out_dir.join("backing_mle_config.json"),
        &backing_mle.mle_config_json,
    )?;

    println!(
        "Wrote zero-mock fixtures to {} (close={} bytes, backing={} bytes, block_r=0, anchor=0)",
        out_dir.display(),
        close_mle.compact_proof.len(),
        backing_mle.compact_proof.len()
    );
    Ok(())
}
