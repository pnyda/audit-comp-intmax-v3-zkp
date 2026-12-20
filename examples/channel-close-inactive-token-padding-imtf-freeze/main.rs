use std::fs;
use std::path::Path;

use c_kzg::{Blob, BYTES_PER_BLOB};
use intmax3_zkp::{
    close_funding::{CloseFundingError, build_close_funding_proposal},
    common::channel::{ChannelState, MemberSignature, token_funds_digest},
    ethereum_types::{
        address::Address, bytes32::Bytes32, u256::U256, u32limb_trait::U32LimbTrait as _,
    },
    regev::encrypt_amount,
    wallet_core::{
        MemberInfo, MemberKeys, add_signature, assemble_genesis_state, build_record, sign_state,
        verify_all_signatures,
    },
    wasm_wallet::{wallet_genesis_contribution, wallet_keygen_seeded, wallet_sign_state},
};
use rand010::{SeedableRng as _, rngs::StdRng};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const FIELD_ELEMENTS_PER_BLOB: usize = 4096;
const PAYLOAD_BYTES_PER_FE: usize = 31;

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

fn write_close_lifecycle_kzg_sidecar() {
    let fixture_path = Path::new("contracts/test/data/close_lifecycle_validity_mle.json");
    let raw_json = fs::read_to_string(fixture_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", fixture_path.display()));
    let v: Value = serde_json::from_str(&raw_json).expect("valid close_lifecycle_validity_mle.json");
    let compact_hex = v["compactProof"]["bytes"]
        .as_str()
        .expect("missing compactProof.bytes");
    let proof_bytes = hex::decode(compact_hex.strip_prefix("0x").unwrap_or(compact_hex))
        .expect("valid hex in compactProof.bytes");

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

    let out_dir = Path::new("contracts/test/data/channel-close-inactive-token-padding-imtf-freeze");
    fs::create_dir_all(out_dir).expect("create fixture output dir");
    let out_path = out_dir.join("kzg_sidecar.json");
    let out_json = json!({
        "proof_length": proof_bytes.len(),
        "blob_count": blobs.len(),
        "versioned_hashes": versioned_hashes,
        "sidecars": format!("0x{}", hex::encode(&sidecars)),
    });
    fs::write(
        &out_path,
        serde_json::to_string_pretty(&out_json).expect("serialize kzg_sidecar.json"),
    )
    .expect("write kzg_sidecar.json");
    println!(
        "Wrote {} ({} proof bytes, {} blob(s))",
        out_path.display(),
        proof_bytes.len(),
        blobs.len()
    );
}

fn member_info(slot: u32, keys: &MemberKeys) -> MemberInfo {
    MemberInfo {
        slot,
        pk_g: keys.pk_g(),
        pk_b: keys.pk_b(),
        regev_pk: keys.regev_pk.clone(),
    }
}

fn main() {
    let seed0 = [0x11u8; 32];
    let seed1 = [0x22u8; 32];
    let member0 = MemberKeys::generate(&mut StdRng::from_seed(seed0));
    let member1 = MemberKeys::generate(&mut StdRng::from_seed(seed1));
    let recipient0 = Address::from_u32_slice(&[0x7e57_0001u32; 5]).unwrap();
    let recipient1 = Address::from_u32_slice(&[0x7e57_0002u32; 5]).unwrap();
    let members = vec![member_info(0, &member0), member_info(1, &member1)];
    let record = build_record(1, &members, 0, 0).expect("2-member record");

    // Real browser-wasm session for slot 0, derived from the same seed as `member0`.
    let _identity_json = wallet_keygen_seeded(hex::encode(seed0))
        .unwrap_or_else(|_| panic!("wallet_keygen_seeded failed"));
    let _contribution_json = wallet_genesis_contribution(1, recipient0.to_hex())
        .unwrap_or_else(|_| panic!("wallet_genesis_contribution failed"));

    let mut rng = StdRng::from_seed([0x33u8; 32]);
    let ct0 = encrypt_amount(&mut rng, &member0.regev_pk, 1).unwrap().0;
    let ct1 = encrypt_amount(&mut rng, &member1.regev_pk, 2).unwrap().0;
    let digests = vec![
        Bytes32::from(member0.regev_pk.poseidon_digest()),
        Bytes32::from(member1.regev_pk.poseidon_digest()),
    ];
    let recipients = vec![recipient0, recipient1];
    let mut state: ChannelState =
        assemble_genesis_state(&record, &[ct0, ct1], &digests, &recipients, 3)
            .expect("genesis");
    assert_eq!(state.balance_state.token_count, 1);
    assert_eq!(state.channel_fund.amounts[0], U256::from(3u64));
    assert_eq!(state.channel_fund.amounts[1], U256::zero());

    // Set inactive slot 1 to a non-zero value; `wallet_sign_state` never checks the inactive tail.
    state.channel_fund.amounts[1] = U256::from(1u64);
    state = state.with_computed_digest();
    let state_json = serde_json::to_string(&state).expect("serialize malformed genesis");
    let sig0_json = wallet_sign_state(0, state_json)
        .unwrap_or_else(|_| panic!("wallet_sign_state unexpectedly rejected"));
    let sig0: MemberSignature = serde_json::from_str(&sig0_json).expect("MemberSignature");
    add_signature(&mut state, sig0);
    let sig1 = sign_state(&member1, 1, &state).expect("member1 signs");
    add_signature(&mut state, sig1);
    verify_all_signatures(&record, &members, &state)
        .expect("N-of-N signatures verify over malformed genesis");
    println!(
        "RUST wallet_sign_state(0) signed malformed genesis (token_count={}, amounts[0]={}, amounts[1]={}); verify_all_signatures OK",
        state.balance_state.token_count,
        state.channel_fund.amounts[0],
        state.channel_fund.amounts[1]
    );

    let registry = state.balance_state.token_registry;
    let token_count = state.balance_state.token_count;
    let signed_amounts = &state.channel_fund.amounts;
    let mut zero_pad_amounts = *signed_amounts;
    zero_pad_amounts[1] = U256::zero();
    let close_imtf = token_funds_digest(&registry, token_count, signed_amounts);
    let zero_pad_imtf = token_funds_digest(&registry, token_count, &zero_pad_amounts);
    assert_ne!(close_imtf, zero_pad_imtf);
    assert_eq!(
        zero_pad_imtf.to_hex(),
        "0x7f3c379760b9c7ed64191d64d8f02d38c98ebceca5495ce04168ae3cba7a0443",
        "zero-padded IMTF must match close_asset_backing_mle.json / close_intent.json"
    );
    println!("RUST close-side full-vector IMTF = {}", close_imtf.to_hex());
    println!("RUST zero-padded IMTF = {}", zero_pad_imtf.to_hex());

    let rollup = Address::from_u32_slice(&[0x1234_5678u32; 5]).unwrap();
    let manager = Address::from_u32_slice(&[0x9abc_def0u32; 5]).unwrap();
    match build_close_funding_proposal(&state, 1, rollup, manager, 0) {
        Err(CloseFundingError::Invalid(msg)) => {
            assert!(
                msg.contains("inactive fund-vector positions must be zero"),
                "unexpected message: {msg}"
            );
            println!("RUST build_close_funding_proposal rejected malformed head: {msg}");
        }
        other => panic!("unexpected result: {other:?}"),
    }

    write_close_lifecycle_kzg_sidecar();
}
