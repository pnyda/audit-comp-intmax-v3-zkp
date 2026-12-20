//! Generates the real EIP-4844 `SimpleCoder` KZG sidecar (`versioned_hashes` + `sidecars`)
//! for `contracts/test/data/lifecycle_validity_mle.json` using Ethereum's KZG trusted setup
//! (`c_kzg::ethereum_kzg_settings(0)`).
//!
//! Output: `contracts/test/data/fraud-proof-evasion-replayed-valid-proof/kzg_sidecar.json`.

use std::fs;
use std::path::Path;

use c_kzg::{Blob, BYTES_PER_BLOB};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const FIELD_ELEMENTS_PER_BLOB: usize = 4096;
const PAYLOAD_BYTES_PER_FE: usize = 31;

/// Encodes `payload` into 1 or 2 EIP-4844 blobs matching Alloy's `SimpleCoder` and
/// `BlobKZGVerifierExt._fillSimpleCoderBlob`.
fn encode_simple_coder(payload: &[u8]) -> Vec<Blob> {
    assert!(!payload.is_empty(), "payload must be non-empty");
    let payload_fes = payload.len().div_ceil(PAYLOAD_BYTES_PER_FE);
    let total_fes = 1 + payload_fes;
    let blob_count = total_fes.div_ceil(FIELD_ELEMENTS_PER_BLOB);
    assert!(
        blob_count <= 2,
        "payload length {} needs {blob_count} blobs (max 2)",
        payload.len()
    );

    let mut blobs = Vec::with_capacity(blob_count);
    for blob_idx in 0..blob_count {
        let mut raw = [0u8; BYTES_PER_BLOB];
        if blob_idx == 0 {
            // FE 0: 0x00 || u64_be(payload.len()) || 23 zero bytes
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

fn main() {
    let fixture_path = Path::new("contracts/test/data/lifecycle_validity_mle.json");
    let raw_json = fs::read_to_string(fixture_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", fixture_path.display()));
    let v: Value = serde_json::from_str(&raw_json).expect("valid lifecycle_validity_mle.json");
    let compact_hex = v["compactProof"]["bytes"]
        .as_str()
        .expect("missing compactProof.bytes in lifecycle_validity_mle.json");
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

        let ok = settings
            .verify_blob_kzg_proof(blob, &comm_bytes, &proof_bytes_48)
            .unwrap_or_else(|e| panic!("blob {i} KZG verify errored: {e:?}"));
        assert!(ok, "blob {i} KZG proof failed verification");

        let vh = versioned_hash(comm_bytes.as_ref());
        versioned_hashes.push(format!("0x{}", hex::encode(vh)));
        sidecars.extend_from_slice(comm_bytes.as_slice());
        sidecars.extend_from_slice(proof_bytes_48.as_slice());
    }

    let out_dir = Path::new("contracts/test/data/fraud-proof-evasion-replayed-valid-proof");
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
        "Wrote {} ({} proof bytes, {} blob(s), {} sidecar bytes)",
        out_path.display(),
        proof_bytes.len(),
        blobs.len(),
        sidecars.len()
    );
}
