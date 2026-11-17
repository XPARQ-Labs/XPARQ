use super::*;
use super::{explorer::*, mempool::*, mining::*, rpc::*, state::*};
use kernel::{
    common::Owner,
    crypto::Hash,
    monetary::asset::{AssetContract, Unit},
    program::{CoinCharges, CoinTransition},
    shielded::{
        NoteCommitment, Nullifier, SHIELDED_NOTE_CIPHERTEXT_SIZE, SHIELDED_TRANSACTION_VERSION,
        ShieldedActionCommitments, ShieldedEncryptedNote, ShieldedPoolState, ShieldedTransaction,
        XPQ_SHIELDED_ASSET,
    },
};

fn account() -> wallet::AccountWallet {
    let phrase = wallet::encode_bip39_mnemonic(&[0x69; 16]).unwrap();
    wallet::account_wallet_from_bip39_mnemonic(&phrase, kernel::crypto::Signature::MlDsa44).unwrap()
}

// Explorer fixtures carry public bytes only. They are never admitted as proofs.
fn public_transaction(asset: AssetContract, delta: i128) -> ShieldedTransaction {
    ShieldedTransaction {
        format_version: SHIELDED_TRANSACTION_VERSION,
        asset,
        actor: ProgramId([1; 32]),
        transparent_inputs: Vec::new(),
        transparent_output: None,
        anchor: Hash([2; 32]),
        nullifiers: vec![Nullifier::from_hash(Hash([3; 32]))],
        outputs: vec![NoteCommitment::from_hash(Hash([4; 32]))],
        encrypted_outputs: vec![ShieldedEncryptedNote {
            ephemeral_key: [5; 32],
            ciphertext: vec![6; SHIELDED_NOTE_CIPHERTEXT_SIZE],
        }],
        action_commitments: vec![ShieldedActionCommitments {
            rk: [7; 32],
            cv_net: [8; 32],
        }],
        cv_net_total: [9; 32],
        transparent_delta: delta,
        xpq_fee_payment: None,
        proof: vec![10; 32],
    }
}

#[test]
fn shielded_explorer_preserves_large_deltas_and_indexes_unshield_recipient() {
    let wallet = account();
    let recipient = Owner::Program(ProgramId([0x31; 32]));
    let mut transaction =
        public_transaction(AssetContract::from_bytes([0x24; 32]), -i128::from(u64::MAX));
    transaction.transparent_output = Some((Unit::from_units(u64::MAX), recipient));
    transaction.xpq_fee_payment = Some(Box::new(public_transaction(XPQ_SHIELDED_ASSET, -42)));
    let call = kernel::program::system::monetary::shielded_call(&transaction).unwrap();
    let payment = CoinTransition::coin_with_charges(
        wallet.program_id,
        vec![kernel::monetary::coin::CoinShare::from_bytes([0x32; 32])],
        Vec::new(),
        CoinCharges::new(Zeno::ONE),
    )
    .unwrap();
    let invocation = wallet.sign_program_call(call, payment).unwrap();
    assert_eq!(program_recipients(&invocation), vec![recipient]);
    let envelope = AuthorizedProgramEnvelope::Program(Box::new(invocation));
    let response = transaction_response(&envelope, None);
    let summary = &response["asset_instruction"]["shielded"];
    assert_eq!(summary["transparent_delta"], "-18446744073709551615");
    assert_eq!(summary["xpq_fee_payment"]["transparent_delta"], "-42");
    assert_eq!(
        summary["transparent_output"]["amount"],
        u64::MAX.to_string()
    );
    assert_eq!(
        summary["transparent_output"]["recipient"]["value"],
        hex::encode([0x31; 32])
    );
    assert_eq!(summary["ciphertext_bytes"], SHIELDED_NOTE_CIPHERTEXT_SIZE);
    assert_eq!(summary["nullifiers"][0], hex::encode([3; 32]));
    assert!(summary.get("memo").is_none());
    assert!(summary.get("spending_key").is_none());
    let encoded = serde_json::to_vec(&response).unwrap();
    let decoded: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(decoded, response);

    let ledger = kernel::genesis::genesis_ledger().unwrap();
    let block = Block::from_protocol_operations(
        Height(1),
        ledger.tip_hash().unwrap(),
        expected_next_difficulty(&ledger.chain).unwrap(),
        Nonce(0),
        None,
        vec![BlockOperation::ProgramCall(match envelope {
            AuthorizedProgramEnvelope::Program(transaction) => transaction,
        })],
    )
    .unwrap();
    assert!(
        super::index::stored_program_activities(&block)
            .unwrap()
            .iter()
            .any(|activity| activity.program_id == recipient.program().0)
    );
}

#[test]
fn shielded_quote_rejects_malformed_and_oversized_envelopes_before_storage_access() {
    let database = Path::new("unused-invalid-shielded-quote");
    assert!(
        shielded_quote_response(database, &[0xff])
            .unwrap_err()
            .contains("invalid shielded quote transaction")
    );
    assert!(
        shielded_quote_response(
            database,
            &vec![0; kernel::program::MAX_PROGRAM_INVOCATION_SIZE + 1]
        )
        .unwrap_err()
        .contains("size limit")
    );
    assert!(!database.exists());
}

#[test]
fn shielded_quote_mempool_mining_and_restart_preserve_the_pool() {
    let database = std::env::temp_dir().join(format!(
        "xparq-shielded-restart-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let wallet = account();
    let mut memory = new_pow_memory();
    assert!(matches!(
        mine_block_database(&database, wallet.program_id, 0, 1000, &mut memory).unwrap(),
        MiningAttempt::Mined
    ));
    let ledger = load_existing(&database).unwrap();
    let (input, coin) = ledger
        .state()
        .utxos()
        .coins_by_owner(Owner::Program(wallet.program_id))
        .next()
        .unwrap();
    let input_amount = coin.amount.as_zeno();
    let amount = 1_000_000;
    let pool = ShieldedPoolState::default();
    let proving_key = kernel::shielded::circuit::ProvingKey::build().unwrap();
    let payment = |fee: u64, burn: u64| {
        CoinTransition::coin_with_charges(
            wallet.program_id,
            vec![input],
            vec![CoinOutput::new(
                wallet.program_id,
                Zeno::from_zeno(input_amount - amount - fee - burn),
            )],
            CoinCharges::new(Zeno::from_zeno(fee)),
        )
        .unwrap()
    };
    let draft = wallet
        .build_shielded_invocation(
            XPQ_SHIELDED_ASSET,
            pool.anchor().unwrap(),
            i128::from(amount),
            &[],
            &[],
            &[(
                wallet.shielded_address().unwrap(),
                amount,
                b"restart memo".to_vec(),
            )],
            &pool,
            &proving_key,
            payment(1, 1),
        )
        .unwrap();
    let mut fee = 1;
    let mut burn = 1;
    let mut final_transaction = None;
    for _ in 0..4 {
        let transaction = wallet
            .sign_program_call(draft.call.clone(), payment(fee, burn))
            .unwrap();
        let envelope = AuthorizedProgramEnvelope::Program(Box::new(transaction.clone()));
        let quote =
            shielded_quote_response(&database, &canonical_bytes(&envelope).unwrap()).unwrap();
        assert_eq!(quote["height"], 2);
        let next_fee = quote["minimum_fee"].as_u64().unwrap();
        let next_burn = quote["protocol_burn"].as_u64().unwrap();
        assert_eq!(quote["fee_and_burn"].as_u64().unwrap(), fee + next_burn);
        if fee == next_fee && burn == next_burn {
            final_transaction = Some(transaction);
            break;
        }
        fee = next_fee;
        burn = next_burn;
    }
    let transaction = final_transaction.expect("shielded fee quote converges");
    let mut altered: ShieldedTransaction = borsh::from_slice(&transaction.call.payload).unwrap();
    let public = altered.public_inputs().unwrap();
    let proof = kernel::shielded::circuit::ShieldedTransferProof::from_bytes(altered.proof.clone())
        .unwrap()
        .proof()
        .unwrap();
    let verifying_key = proving_key.verifying_key();
    kernel::shielded::circuit::ProofBatch::new()
        .verify(&verifying_key)
        .unwrap();
    let mut batch = kernel::shielded::circuit::ProofBatch::new();
    batch.add(&proof, &public).unwrap();
    batch.add(&proof, &public).unwrap();
    batch.verify(&verifying_key).unwrap();
    let mut padded_bytes = proof.as_bytes().to_vec();
    padded_bytes.push(0);
    let padded = kernel::shielded::circuit::Proof::from_bytes(padded_bytes);
    assert!(padded.verify(&verifying_key, &public).is_err());
    let mut batch = kernel::shielded::circuit::ProofBatch::new();
    batch.add(&padded, &public).unwrap();
    assert!(batch.verify(&verifying_key).is_err());
    altered.proof.push(0);
    let altered = wallet
        .sign_program_call(
            kernel::program::system::monetary::shielded_call(&altered).unwrap(),
            transaction.payment.clone(),
        )
        .unwrap();
    let altered_envelope = AuthorizedProgramEnvelope::Program(Box::new(altered.clone()));
    assert!(
        shielded_quote_response(&database, &canonical_bytes(&altered_envelope).unwrap()).is_err()
    );
    assert!(
        insert_pending_operation(
            &database,
            BlockOperation::ProgramCall(Box::new(altered)),
            false,
        )
        .is_err()
    );
    assert!(read_pending_operations(&database).unwrap().is_empty());
    let operation = BlockOperation::ProgramCall(Box::new(transaction));
    let id = operation.id().unwrap();
    insert_pending_operation(&database, operation, false).unwrap();
    assert_eq!(read_pending_operations(&database).unwrap().len(), 1);
    assert!(matches!(
        mine_block_database(&database, wallet.program_id, 0, 1000, &mut memory).unwrap(),
        MiningAttempt::Mined
    ));
    assert!(read_pending_operations(&database).unwrap().is_empty());

    let committed = load_or_initialize(&database).unwrap();
    let expected_root = committed.state_root().unwrap();
    let expected_pool = committed.state().shielded().clone();
    assert_eq!(expected_pool.pool_balance().as_zeno(), amount);
    assert_eq!(expected_pool.note_count(), 1);
    assert!(
        committed
            .chain
            .block(&Height(2))
            .unwrap()
            .operations()
            .iter()
            .any(|operation| operation.id().unwrap() == id)
    );
    let response = block_response(&committed, committed.chain.block(&Height(2)).unwrap()).unwrap();
    assert_eq!(
        response["transaction_details"][0]["transaction"]["asset_instruction"]["shielded"]["transparent_delta"],
        amount.to_string()
    );

    // The only stored snapshot predates Shield, so restart must replay the proof.
    let replayed = load_existing(&database).unwrap();
    assert_eq!(replayed.state_root().unwrap(), expected_root);
    assert_eq!(replayed.state().shielded(), &expected_pool);
    crate::snapshot::write(&database, &replayed).unwrap();
    let restored = load_existing(&database).unwrap();
    assert_eq!(restored.state_root().unwrap(), expected_root);
    assert_eq!(restored.state().shielded(), &expected_pool);
    crate::storage::release_cached_database(&database);
    fs::remove_dir_all(database).unwrap();
}
