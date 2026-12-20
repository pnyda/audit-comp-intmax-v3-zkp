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
    let record = build_record(7, &members, 0, 0).expect("2-member record");

    // Real browser-wasm session for slot 0, derived from the same seed as `member0`.
    let _identity_json = wallet_keygen_seeded(hex::encode(seed0))
        .unwrap_or_else(|_| panic!("wallet_keygen_seeded failed"));
    let _contribution_json = wallet_genesis_contribution(40, recipient0.to_hex())
        .unwrap_or_else(|_| panic!("wallet_genesis_contribution failed"));

    let mut rng = StdRng::from_seed([0x33u8; 32]);
    let ct0 = encrypt_amount(&mut rng, &member0.regev_pk, 40).unwrap().0;
    let ct1 = encrypt_amount(&mut rng, &member1.regev_pk, 30).unwrap().0;
    let digests = vec![
        Bytes32::from(member0.regev_pk.poseidon_digest()),
        Bytes32::from(member1.regev_pk.poseidon_digest()),
    ];
    let recipients = vec![recipient0, recipient1];
    let mut state: ChannelState =
        assemble_genesis_state(&record, &[ct0, ct1], &digests, &recipients, 75)
            .expect("genesis");
    assert_eq!(state.balance_state.token_count, 1);
    assert_eq!(state.channel_fund.amounts[0], U256::from(75u64));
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
        close_imtf.to_hex(),
        "0x6dfcf3385e306c47ba73bd9aa945dbffb13ac335da167e6f90955e4d6862a558"
    );
    assert_eq!(
        zero_pad_imtf.to_hex(),
        "0x0b333031f9dddb79a26f0b786daca62ffb1f839a6b2aef9df9c6134f5770c491"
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
}
