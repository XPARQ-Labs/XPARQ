use super::*;

#[test]
fn emission_vectors_cover_epoch_edges_peak_halvings_and_tail() {
    for (height, amount) in [
        (0, 156_250_000),
        (1, 156_250_000),
        (100_000, 156_250_000),
        (100_001, 312_500_000),
        (500_001, 5_000_000_000),
        (600_000, 5_000_000_000),
        (600_001, 2_500_000_000),
        (1_000_001, 156_250_000),
        (1_100_001, 78_125_000),
        (u64::MAX, 78_125_000),
    ] {
        assert_eq!(block_emission_for_height(Height(height)).as_zeno(), amount);
    }
    assert!(!is_emission_epoch_boundary(1));
    assert!(!is_emission_epoch_boundary(100_000));
    assert!(is_emission_epoch_boundary(100_001));
}

#[cfg(feature = "shielded")]
#[test]
fn shielded_outer_miner_fee_offsets_fote_once() {
    let fee = Zeno::from_zeno(12_345);
    // The nested proof fixture models a pool debit covering miner fee plus
    // protocol burn. This test validates shape, not proof cryptography; FOTE
    // must read only `CoinCharges::miner_fee` from the outer payment.
    let operation = shielded_fote_operation(fee, fee.as_zeno() + 10_000);
    operation.validate_structure().unwrap();

    let activation = Height(FOTE_ACTIVATION_HEIGHT);
    let scheduled = block_emission_for_height(activation);
    let net_tail = scheduled.checked_sub(MINER_PROTOCOL_BURN).unwrap();
    let expected =
        expected_emission_for_operations(activation, std::slice::from_ref(&operation)).unwrap();
    assert_eq!(
        expected,
        MINER_PROTOCOL_BURN
            .checked_add(net_tail.checked_sub(fee).unwrap())
            .unwrap()
    );
    assert_eq!(
        expected
            .checked_sub(MINER_PROTOCOL_BURN)
            .unwrap()
            .checked_add(fee),
        Some(net_tail)
    );

    // A different nested pool debit does not change the miner fee or the
    // emission offset; normal consensus validation separately checks the proof.
    let different_pool_debit = shielded_fote_operation(fee, fee.as_zeno() + 20_000);
    assert_eq!(
        expected_emission_for_operations(activation, &[different_pool_debit]).unwrap(),
        expected
    );

    // Historical blocks remain height-only, even when the operation carries a fee.
    let before_activation = Height(FOTE_ACTIVATION_HEIGHT - 1);
    assert_eq!(
        expected_emission_for_operations(before_activation, &[operation]).unwrap(),
        block_emission_for_height(before_activation)
    );
}

#[cfg(feature = "shielded")]
#[test]
fn shielded_fees_at_tail_target_floor_gross_subsidy_at_protocol_burn() {
    let activation = Height(FOTE_ACTIVATION_HEIGHT);
    let net_tail = block_emission_for_height(activation)
        .checked_sub(MINER_PROTOCOL_BURN)
        .unwrap();
    let operation = shielded_fote_operation(net_tail, net_tail.as_zeno() + 10_000);
    operation.validate_structure().unwrap();

    assert_eq!(
        expected_emission_for_operations(activation, &[operation]).unwrap(),
        MINER_PROTOCOL_BURN
    );
}

#[cfg(feature = "shielded")]
fn shielded_fote_operation(
    miner_fee: Zeno,
    nested_pool_debit: u64,
) -> crate::operation::BlockOperation {
    use crate::{
        monetary::asset::AssetContract,
        operation::BlockOperation,
        program::{
            AccountAuthorization, AuthorizedProgramInvocation, CoinCharges, CoinTransition,
            system::monetary::shielded_call,
        },
        shielded::{
            NoteCommitment, SHIELDED_NOTE_CIPHERTEXT_SIZE, SHIELDED_TRANSACTION_VERSION,
            ShieldedActionCommitments, ShieldedEncryptedNote, ShieldedTransaction,
            XPQ_SHIELDED_ASSET,
        },
    };
    use crypto::{AccountSignature, AccountSignatureScheme, Hash, ProgramId, PublicKey};
    use ff::{Field, PrimeField};
    use group::{Group, GroupEncoding};
    use pasta_curves::pallas;

    fn transaction(
        asset: AssetContract,
        actor: ProgramId,
        marker: u8,
        transparent_delta: i128,
    ) -> ShieldedTransaction {
        let point = pallas::Point::generator().to_bytes();
        let identity = pallas::Point::identity().to_bytes();
        let mut ciphertext = vec![0; SHIELDED_NOTE_CIPHERTEXT_SIZE];
        ciphertext[..32].copy_from_slice(&pallas::Base::ZERO.to_repr());
        ShieldedTransaction {
            format_version: SHIELDED_TRANSACTION_VERSION,
            asset,
            transparent_inputs: Vec::new(),
            transparent_output: None,
            actor,
            anchor: Hash(pallas::Base::from(2).to_repr()),
            nullifiers: vec![crate::shielded::Nullifier::from_hash(Hash(
                pallas::Base::from(u64::from(marker) + 3).to_repr(),
            ))],
            outputs: vec![NoteCommitment::from_hash(Hash(
                pallas::Base::from(u64::from(marker) + 19).to_repr(),
            ))],
            encrypted_outputs: vec![ShieldedEncryptedNote {
                ephemeral_key: point,
                ciphertext,
            }],
            action_commitments: vec![ShieldedActionCommitments {
                rk: identity,
                cv_net: identity,
            }],
            cv_net_total: identity,
            transparent_delta,
            xpq_fee_payment: None,
            proof: vec![1], // Shape fixture only; this test does not verify proofs.
        }
    }

    let signer = ProgramId([0x51; 32]);
    let fee_payment = transaction(
        XPQ_SHIELDED_ASSET,
        signer,
        2,
        -i128::from(nested_pool_debit),
    );
    let mut shielded = transaction(AssetContract::from_bytes([0x55; 32]), signer, 1, 0);
    shielded.xpq_fee_payment = Some(Box::new(fee_payment));
    let call = shielded_call(&shielded).unwrap();
    let payment =
        CoinTransition::shielded_payment(signer, Vec::new(), CoinCharges::new(miner_fee)).unwrap();
    let scheme = AccountSignatureScheme::MlDsa44;
    let invocation = AuthorizedProgramInvocation {
        signer,
        call,
        payment,
        authorization: AccountAuthorization {
            salt: [0; 16],
            public_key: PublicKey {
                account: scheme,
                bytes: vec![0; scheme.public_key_size()],
            },
            signature: AccountSignature {
                account: scheme,
                bytes: vec![0; scheme.signature_size()],
            },
        },
    };
    BlockOperation::ProgramCall(Box::new(invocation))
}
