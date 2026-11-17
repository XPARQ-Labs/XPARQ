//! Real Halo2 proofs crossing transparent/native/asset pool boundaries.

use std::time::Instant;

use borsh::BorshDeserialize;
use crypto::{AccountSignatureScheme, ProgramId, SigningSeed, program_id_from_public_key};
use rand_core_halo2::OsRng;

use crate::{
    blockchain::{Block, Emission},
    common::{ChainContext, Height, Nonce, Owner},
    consensus::{
        ProtocolBurn, StateTransitionWeight, expected_emission_for_height,
        expected_next_difficulty, quote_shielded_xpq_funding, validate_candidate_for_apply,
    },
    ledger::{Ledger, LedgerSnapshot, LedgerState},
    monetary::{
        asset::{AssetContract, Metadata, Share, Unit},
        coin::{CoinOutput, CoinShare, Zeno},
    },
    operation::BlockOperation,
    program::{
        AccountAuthorization, AuthorizedProgramInvocation, CoinCharges, CoinTransition,
        application::Applications,
        program_created_state_weight_with_ledger, program_invocation_commitment,
        system::{
            asset_program::{
                opcode::AssetOpcode,
                type_::{Mint, Register},
            },
            monetary::{asset_call, shielded_call},
            script::call::ProgramCall,
        },
    },
    shielded::{
        ShieldedPoolState, ShieldedTransaction, XPQ_SHIELDED_ASSET,
        circuit::ProvingKey,
        wallet::{ShieldedAccount, ShieldedNoteStore, WalletNote},
    },
};

const FEE: u64 = 100;

struct Account {
    signing: SigningSeed,
    id: ProgramId,
    private: ShieldedAccount,
}

impl Account {
    fn new(tag: u8) -> Self {
        let signing = SigningSeed::new(AccountSignatureScheme::MlDsa44, Box::new([tag; 32]));
        let id = program_id_from_public_key(&signing.public_key()).unwrap();
        Self {
            signing,
            id,
            private: ShieldedAccount::from_seed(&[tag; 32]),
        }
    }

    fn sign(
        &self,
        call: ProgramCall,
        payment: CoinTransition,
        chain: ChainContext,
    ) -> AuthorizedProgramInvocation {
        let commitment = program_invocation_commitment(self.id, &call, &payment, chain).unwrap();
        AuthorizedProgramInvocation {
            signer: self.id,
            call,
            payment,
            authorization: AccountAuthorization {
                salt: [0; 16],
                public_key: self.signing.public_key(),
                signature: self.signing.sign(commitment.as_bytes()),
            },
        }
    }

    fn invocation(
        &self,
        proof: &ShieldedTransaction,
        payment: CoinTransition,
        chain: ChainContext,
    ) -> AuthorizedProgramInvocation {
        self.sign(shielded_call(proof).unwrap(), payment, chain)
    }
}

fn payment(account: &Account, outputs: Vec<CoinOutput>) -> CoinTransition {
    CoinTransition::shielded_payment(account.id, outputs, CoinCharges::new(Zeno::from_zeno(FEE)))
        .unwrap()
}

fn ordinary_payment(account: &Account, input: CoinShare, amount: u64) -> CoinTransition {
    CoinTransition::coin_with_charges(
        account.id,
        vec![input],
        vec![CoinOutput::new(account.id, Zeno::from_zeno(amount))],
        CoinCharges::new(Zeno::from_zeno(FEE)),
    )
    .unwrap()
}

fn burn(
    state: &LedgerState,
    transaction: &AuthorizedProgramInvocation,
    chain: ChainContext,
) -> u64 {
    let weight = program_created_state_weight_with_ledger(
        transaction,
        chain,
        state,
        Applications::default().executor(),
    )
    .unwrap();
    let size =
        crypto::canonical_length(&BlockOperation::ProgramCall(Box::new(transaction.clone())))
            .unwrap();
    ProtocolBurn::for_program_call(
        StateTransitionWeight {
            created_coin_utxos: transaction.payment.outputs.len() as u64 + 1,
            consumed_coin_utxos: transaction.payment.inputs.len() as u64,
            created_state_weight: weight,
        },
        size,
    )
    .unwrap()
    .total()
    .unwrap()
    .as_zeno()
}

fn commit(
    ledger: &mut Ledger,
    transaction: Option<AuthorizedProgramInvocation>,
    miner: ProgramId,
) -> Block {
    let height = Height(ledger.tip_height().unwrap().0 + 1);
    let mut block = Block::from_protocol_operations(
        height,
        ledger.tip_hash().unwrap(),
        expected_next_difficulty(&ledger.chain).unwrap(),
        Nonce(0),
        Some(Emission::new(miner, expected_emission_for_height(height))),
        transaction
            .into_iter()
            .map(|tx| BlockOperation::ProgramCall(Box::new(tx)))
            .collect(),
    )
    .unwrap();
    let (root, weight) = ledger.preview_block_commitments(&block).unwrap();
    block.set_state_root(root);
    block.set_block_weight(weight);
    ledger
        .apply_validated_block(validate_candidate_for_apply(&block, &ledger.chain).unwrap())
        .unwrap();
    ledger.state().audit_supply_invariants().unwrap();
    block
}

fn transparent_coin(ledger: &Ledger, account: &Account) -> (CoinShare, u64) {
    let (id, coin) = ledger
        .state()
        .utxos()
        .coins_by_owner(Owner::Program(account.id))
        .max_by_key(|(_, coin)| coin.amount)
        .unwrap();
    (id, coin.amount.as_zeno())
}

fn assert_rejected_unchanged(
    ledger: &Ledger,
    tx: AuthorizedProgramInvocation,
    chain: ChainContext,
) {
    let mut state = ledger.state().clone();
    let before = borsh::to_vec(&state).unwrap();
    let root = state.state_root().unwrap();
    assert!(
        state
            .apply_program_call(
                tx,
                ProgramId([0x77; 32]),
                chain,
                ledger.tip_height().unwrap().0 + 1
            )
            .is_err()
    );
    assert_eq!(borsh::to_vec(&state).unwrap(), before);
    assert_eq!(state.state_root().unwrap(), root);
}

fn check_commit_rollback_restart(
    ledger: &mut Ledger,
    tx: AuthorizedProgramInvocation,
    chain: ChainContext,
    miner: ProgramId,
) {
    eprintln!(
        "checking block {}: opcode {}",
        ledger.tip_height().unwrap().0 + 1,
        tx.call.opcode
    );
    let before = borsh::to_vec(ledger).unwrap();
    let root_before = ledger.state_root().unwrap();
    if matches!(
        crate::program::system::script::execute::decode_program(&tx.call).unwrap(),
        crate::program::system::script::execute::DecodedProgramCall::Shielded(_)
    ) {
        let mut failing = ledger.state().clone();
        assert!(
            failing
                .apply_program_call_with_applications(
                    tx.clone(),
                    miner,
                    chain,
                    ledger.tip_height().unwrap().0 + 1,
                    &crate::program::application::NoApplications
                )
                .is_err()
        );
        assert_eq!(
            failing,
            *ledger.state(),
            "coin settlement failure must discard both staged pools"
        );
    }
    let block = commit(ledger, Some(tx.clone()), miner);
    let after = borsh::to_vec(ledger).unwrap();
    let root_after = ledger.state_root().unwrap();
    assert_ne!(root_after, root_before);
    let bytes = borsh::to_vec(&ledger.snapshot()).unwrap();
    let snapshot = LedgerSnapshot::try_from_slice(&bytes).unwrap();
    let history: Vec<_> = (0..=ledger.tip_height().unwrap().0)
        .map(|height| ledger.chain.block(&Height(height)).unwrap().clone())
        .collect();
    let restored = Ledger::from_snapshot(snapshot, &history).unwrap();
    assert_eq!(restored.state_root().unwrap(), root_after);
    assert_eq!(restored.state(), ledger.state());
    assert_eq!(ledger.rollback_tip().unwrap(), block);
    assert_eq!(ledger.state_root().unwrap(), root_before);
    assert_eq!(borsh::to_vec(ledger).unwrap(), before);
    let replayed = commit(ledger, Some(tx.clone()), miner);
    assert_eq!(replayed, block);
    assert_eq!(borsh::to_vec(ledger).unwrap(), after);
    assert_rejected_unchanged(ledger, tx, chain);
}

fn prove(
    account: &Account,
    asset: AssetContract,
    pool: &ShieldedPoolState,
    delta: i128,
    notes: &[WalletNote],
    outputs: &[(crypto::ShieldedAddress, u64, Vec<u8>)],
    key: &ProvingKey,
) -> ShieldedTransaction {
    let started = Instant::now();
    eprintln!(
        "proving asset={asset} delta={delta} notes={} outputs={}",
        notes.len(),
        outputs.len()
    );
    let proof = account
        .private
        .build_payment(
            asset,
            pool.anchor().unwrap(),
            delta,
            notes,
            &[],
            outputs,
            pool,
            key,
            &mut OsRng,
        )
        .unwrap()
        .with_transparent_asset(account.id, Vec::new(), None);
    eprintln!(
        "proof complete in {:?}: {} bytes / {} actions",
        started.elapsed(),
        proof.proof.len(),
        proof.outputs.len()
    );
    proof
}

fn pool_fee(
    account: &Account,
    state: &LedgerState,
    store: &ShieldedNoteStore,
    funding: u64,
    key: &ProvingKey,
) -> ShieldedTransaction {
    let notes = store.unspent_notes(&account.private).unwrap();
    let balance: u64 = notes.iter().map(|note| note.note.value).sum();
    prove(
        account,
        XPQ_SHIELDED_ASSET,
        state.shielded(),
        -i128::from(funding),
        &notes,
        &[(
            account.private.address(&mut OsRng).unwrap(),
            balance - funding,
            Vec::new(),
        )],
        key,
    )
}

// Estimate the final funding from an already proven envelope. Proof length and
// canonical state growth depend on action count, not note values; modifying the
// public delta here is only for a local size quote, never proof admission.
fn expected_funding(
    account: &Account,
    state: &LedgerState,
    template: &ShieldedTransaction,
    outputs: Vec<CoinOutput>,
    chain: ChainContext,
) -> u64 {
    let tx = account.invocation(template, payment(account, outputs), chain);
    FEE + burn(state, &tx, chain)
}

fn size_template(
    one_action: &ShieldedTransaction,
    account: &Account,
    asset: AssetContract,
    pool: &ShieldedPoolState,
    delta: i128,
    note: &WalletNote,
) -> ShieldedTransaction {
    use ff::PrimeField;
    let mut template = one_action.clone();
    template.asset = asset;
    template.actor = account.id;
    template.anchor = crypto::Hash(pool.anchor().unwrap().to_repr());
    template.transparent_delta = delta;
    template.nullifiers = vec![account.private.nullifier(note).unwrap()];
    template.transparent_inputs.clear();
    template.transparent_output = None;
    template.xpq_fee_payment = None;
    template
}

#[test]
fn real_proofs_conserve_native_and_asset_pools_across_replay_rollback_and_restart() {
    let started = Instant::now();
    let a = Account::new(0x51);
    let b = Account::new(0x52);
    let miner = ProgramId([0x77; 32]);
    let chain = crate::genesis::chain_context().unwrap();
    let mut ledger = crate::genesis::genesis_ledger().unwrap();
    commit(&mut ledger, None, a.id);
    eprintln!("building shared shielded proving key");
    let key = ProvingKey::build().unwrap();
    eprintln!("key ready after {:?}", started.elapsed());

    let amount = 10_000_000;
    let deposit = prove(
        &a,
        XPQ_SHIELDED_ASSET,
        ledger.state().shielded(),
        i128::from(amount),
        &[],
        &[(
            a.private.address(&mut OsRng).unwrap(),
            amount,
            b"native deposit".to_vec(),
        )],
        &key,
    );
    let verifier = key.verifying_key();
    let public = deposit.public_inputs().unwrap();
    let proof = crate::shielded::circuit::ShieldedTransferProof::from_bytes(deposit.proof.clone())
        .unwrap()
        .proof()
        .unwrap();
    let mut batch = crate::shielded::circuit::ProofBatch::new();
    batch.add(&proof, &public).unwrap();
    batch.add(&proof, &public).unwrap();
    batch.verify(&verifier).unwrap();
    crate::shielded::circuit::ProofBatch::new()
        .verify(&verifier)
        .unwrap();
    let mut extra = deposit.proof.clone();
    extra.push(0);
    let invalid_proof = crate::shielded::circuit::ShieldedTransferProof::from_bytes(extra)
        .unwrap()
        .proof()
        .unwrap();
    let mut batch = crate::shielded::circuit::ProofBatch::new();
    batch.add(&invalid_proof, &public).unwrap();
    assert!(batch.verify(&verifier).is_err());
    let (input, total) = transparent_coin(&ledger, &a);
    let draft = a.invocation(&deposit, ordinary_payment(&a, input, 1), chain);
    let deposit_burn = burn(ledger.state(), &draft, chain);
    let transaction = a.invocation(
        &deposit,
        ordinary_payment(&a, input, total - amount - FEE - deposit_burn),
        chain,
    );
    assert_eq!(
        quote_shielded_xpq_funding(
            transaction.clone(),
            chain,
            2,
            ledger.state(),
            Applications::default().executor()
        )
        .unwrap()
        .as_zeno(),
        FEE + deposit_burn
    );
    let mut damaged = deposit.clone();
    *damaged.proof.last_mut().unwrap() ^= 1;
    assert_rejected_unchanged(
        &ledger,
        a.invocation(&damaged, transaction.payment.clone(), chain),
        chain,
    );
    let mut appended = deposit.clone();
    appended.proof.push(0);
    let appended_payment = ordinary_payment(&a, input, total - amount - FEE - deposit_burn - 1);
    assert_rejected_unchanged(
        &ledger,
        a.invocation(&appended, appended_payment, chain),
        chain,
    );
    let mut wrong_asset = deposit.clone();
    wrong_asset.asset = AssetContract::from_bytes([0xa5; 32]);
    assert_rejected_unchanged(
        &ledger,
        a.invocation(&wrong_asset, transaction.payment.clone(), chain),
        chain,
    );
    let mut duplicated = deposit.clone();
    duplicated.nullifiers.push(duplicated.nullifiers[0]);
    duplicated.outputs.push(duplicated.outputs[0]);
    duplicated
        .encrypted_outputs
        .push(duplicated.encrypted_outputs[0].clone());
    duplicated
        .action_commitments
        .push(duplicated.action_commitments[0]);
    assert!(
        shielded_call(&duplicated).is_err(),
        "duplicate nullifiers must fail before proving"
    );
    check_commit_rollback_restart(&mut ledger, transaction, chain, miner);
    assert_eq!(ledger.state().shielded().pool_balance().as_zeno(), amount);
    let mut a_native = ShieldedNoteStore::default();
    let mut b_native = ShieldedNoteStore::default();
    a_native.apply_transaction(&a.private, &deposit).unwrap();
    b_native.apply_transaction(&b.private, &deposit).unwrap();
    assert_eq!(a_native.balance(&a.private), Some(amount));
    assert_eq!(b_native.balance(&b.private), Some(0));

    // Two actions: one recipient note and one private change note.
    let transfer_amount = 2_000_000;
    let preliminary = prove(
        &a,
        XPQ_SHIELDED_ASSET,
        ledger.state().shielded(),
        -1,
        &a_native.unspent_notes(&a.private).unwrap(),
        &[(
            b.private.address(&mut OsRng).unwrap(),
            transfer_amount,
            b"private payment".to_vec(),
        )],
        &key,
    );
    let funding = expected_funding(&a, ledger.state(), &preliminary, Vec::new(), chain);
    let transfer = prove(
        &a,
        XPQ_SHIELDED_ASSET,
        ledger.state().shielded(),
        -i128::from(funding),
        &a_native.unspent_notes(&a.private).unwrap(),
        &[(
            b.private.address(&mut OsRng).unwrap(),
            transfer_amount,
            b"private payment".to_vec(),
        )],
        &key,
    );
    let transaction = a.invocation(&transfer, payment(&a, Vec::new()), chain);
    assert_eq!(
        quote_shielded_xpq_funding(
            transaction.clone(),
            chain,
            3,
            ledger.state(),
            Applications::default().executor()
        )
        .unwrap()
        .as_zeno(),
        funding
    );
    check_commit_rollback_restart(&mut ledger, transaction, chain, miner);
    a_native.apply_transaction(&a.private, &transfer).unwrap();
    b_native.apply_transaction(&b.private, &transfer).unwrap();
    assert_eq!(b_native.balance(&b.private), Some(transfer_amount));
    assert_eq!(
        a_native.balance(&a.private),
        Some(amount - transfer_amount - funding)
    );

    let withdrawal = 100_000;
    let output = CoinOutput::new(b.id, Zeno::from_zeno(withdrawal));
    let preliminary = size_template(
        &deposit,
        &b,
        XPQ_SHIELDED_ASSET,
        ledger.state().shielded(),
        -i128::from(withdrawal + 1),
        &b_native.unspent_notes(&b.private).unwrap()[0],
    );
    let funding = expected_funding(
        &b,
        ledger.state(),
        &preliminary,
        vec![output.clone()],
        chain,
    );
    let unshield = prove(
        &b,
        XPQ_SHIELDED_ASSET,
        ledger.state().shielded(),
        -i128::from(withdrawal + funding),
        &b_native.unspent_notes(&b.private).unwrap(),
        &[(
            b.private.address(&mut OsRng).unwrap(),
            transfer_amount - withdrawal - funding,
            Vec::new(),
        )],
        &key,
    );
    let transaction = b.invocation(&unshield, payment(&b, vec![output]), chain);
    check_commit_rollback_restart(&mut ledger, transaction, chain, miner);
    a_native.apply_transaction(&a.private, &unshield).unwrap();
    b_native.apply_transaction(&b.private, &unshield).unwrap();
    assert_eq!(
        b_native.balance(&b.private),
        Some(transfer_amount - withdrawal - funding)
    );
    assert!(
        ledger
            .state()
            .utxos()
            .coins_by_owner(Owner::Program(b.id))
            .any(|(_, coin)| coin.amount.as_zeno() == withdrawal)
    );

    // Registration and a separate Mint create transparent shares before Shield.
    let metadata = Metadata::new(
        "SHIELDED LIFECYCLE".into(),
        Unit::from_units(10_000),
        Owner::Program(a.id),
        Owner::Program(a.id),
    )
    .unwrap();
    let asset = AssetContract::derive(&metadata, 1).unwrap();
    let register = asset_call(
        AssetOpcode::Register,
        &Register {
            name: metadata.name.clone(),
            max_supply: metadata.max_supply,
            initial_mint: Unit::from_units(200),
            mint_authority: Owner::Program(a.id),
            nonce: 1,
        },
    )
    .unwrap();
    let mint = asset_call(
        AssetOpcode::Mint,
        &Mint {
            asset,
            nonce: 1,
            recipient: Owner::Program(a.id),
            amount: Unit::from_units(800),
        },
    )
    .unwrap();
    for call in [register, mint] {
        let (input, total) = transparent_coin(&ledger, &a);
        let draft = a.sign(call.clone(), ordinary_payment(&a, input, 1), chain);
        let charged = burn(ledger.state(), &draft, chain);
        let tx = a.sign(
            call,
            ordinary_payment(&a, input, total - FEE - charged),
            chain,
        );
        check_commit_rollback_restart(&mut ledger, tx, chain, miner);
    }
    assert_eq!(
        ledger
            .state()
            .extensions()
            .assets
            .records()
            .get(&asset)
            .unwrap()
            .supply
            .as_units(),
        1_000
    );
    let shares: Vec<Share> = ledger
        .state()
        .extensions()
        .assets
        .shares_by_owner_asset(Owner::Program(a.id), asset)
        .map(|(id, _)| id)
        .collect();
    let pool = ShieldedPoolState::default();
    let main = prove(
        &a,
        asset,
        &pool,
        1_000,
        &[],
        &[(
            a.private.address(&mut OsRng).unwrap(),
            1_000,
            b"asset deposit".to_vec(),
        )],
        &key,
    )
    .with_transparent_asset(a.id, shares, None);
    let fee_template = size_template(
        &deposit,
        &a,
        XPQ_SHIELDED_ASSET,
        ledger.state().shielded(),
        -1,
        &a_native.unspent_notes(&a.private).unwrap()[0],
    );
    let template = main.clone().with_xpq_fee_payment(fee_template).unwrap();
    let funding = expected_funding(&a, ledger.state(), &template, Vec::new(), chain);
    let fee = pool_fee(&a, ledger.state(), &a_native, funding, &key);
    let shield_asset = main.with_xpq_fee_payment(fee.clone()).unwrap();
    let transaction = a.invocation(&shield_asset, payment(&a, Vec::new()), chain);
    assert_eq!(
        quote_shielded_xpq_funding(
            transaction.clone(),
            chain,
            ledger.tip_height().unwrap().0 + 1,
            ledger.state(),
            Applications::default().executor()
        )
        .unwrap()
        .as_zeno(),
        funding
    );
    let mut missing_fee = shield_asset.clone();
    missing_fee.xpq_fee_payment = None;
    assert_rejected_unchanged(
        &ledger,
        a.invocation(&missing_fee, payment(&a, Vec::new()), chain),
        chain,
    );
    let mismatched_fee = CoinTransition::shielded_payment(
        a.id,
        Vec::new(),
        CoinCharges::new(Zeno::from_zeno(FEE + 1)),
    )
    .unwrap();
    assert_rejected_unchanged(
        &ledger,
        a.invocation(&shield_asset, mismatched_fee, chain),
        chain,
    );
    check_commit_rollback_restart(&mut ledger, transaction, chain, miner);
    a_native.apply_transaction(&a.private, &fee).unwrap();
    b_native.apply_transaction(&b.private, &fee).unwrap();
    let mut a_assets = ShieldedNoteStore::default();
    let mut b_assets = ShieldedNoteStore::default();
    a_assets
        .apply_transaction(&a.private, &shield_asset)
        .unwrap();
    b_assets
        .apply_transaction(&b.private, &shield_asset)
        .unwrap();
    assert_eq!(a_assets.balance(&a.private), Some(1_000));
    assert_eq!(
        ledger
            .state()
            .shielded_asset(asset)
            .unwrap()
            .pool_balance()
            .as_zeno(),
        1_000
    );
    assert_eq!(
        ledger
            .state()
            .extensions()
            .assets
            .balance_by_owner_asset(Owner::Program(a.id), asset)
            .as_units(),
        0
    );

    let main = prove(
        &a,
        asset,
        ledger.state().shielded_asset(asset).unwrap(),
        0,
        &a_assets.unspent_notes(&a.private).unwrap(),
        &[(
            b.private.address(&mut OsRng).unwrap(),
            400,
            b"private asset".to_vec(),
        )],
        &key,
    );
    let fee_template = size_template(
        &deposit,
        &a,
        XPQ_SHIELDED_ASSET,
        ledger.state().shielded(),
        -1,
        &a_native.unspent_notes(&a.private).unwrap()[0],
    );
    let template = main.clone().with_xpq_fee_payment(fee_template).unwrap();
    let funding = expected_funding(&a, ledger.state(), &template, Vec::new(), chain);
    let fee = pool_fee(&a, ledger.state(), &a_native, funding, &key);
    let asset_transfer = main.with_xpq_fee_payment(fee.clone()).unwrap();
    let tx = a.invocation(&asset_transfer, payment(&a, Vec::new()), chain);
    let mut bad_fee = asset_transfer.clone();
    *bad_fee
        .xpq_fee_payment
        .as_mut()
        .unwrap()
        .proof
        .last_mut()
        .unwrap() ^= 1;
    assert_rejected_unchanged(
        &ledger,
        a.invocation(&bad_fee, payment(&a, Vec::new()), chain),
        chain,
    );
    check_commit_rollback_restart(&mut ledger, tx, chain, miner);
    a_native.apply_transaction(&a.private, &fee).unwrap();
    b_native.apply_transaction(&b.private, &fee).unwrap();
    a_assets
        .apply_transaction(&a.private, &asset_transfer)
        .unwrap();
    b_assets
        .apply_transaction(&b.private, &asset_transfer)
        .unwrap();
    assert_eq!(a_assets.balance(&a.private), Some(600));
    assert_eq!(b_assets.balance(&b.private), Some(400));
    assert_eq!(
        ledger
            .state()
            .shielded_asset(asset)
            .unwrap()
            .pool_balance()
            .as_zeno(),
        1_000
    );

    let main = prove(
        &a,
        asset,
        ledger.state().shielded_asset(asset).unwrap(),
        -600,
        &a_assets.unspent_notes(&a.private).unwrap(),
        &[(a.private.address(&mut OsRng).unwrap(), 0, Vec::new())],
        &key,
    )
    .with_transparent_asset(
        a.id,
        Vec::new(),
        Some((Unit::from_units(600), Owner::Program(a.id))),
    );
    let fee_template = size_template(
        &deposit,
        &a,
        XPQ_SHIELDED_ASSET,
        ledger.state().shielded(),
        -1,
        &a_native.unspent_notes(&a.private).unwrap()[0],
    );
    let template = main.clone().with_xpq_fee_payment(fee_template).unwrap();
    let funding = expected_funding(&a, ledger.state(), &template, Vec::new(), chain);
    let fee = pool_fee(&a, ledger.state(), &a_native, funding, &key);
    let asset_unshield = main.with_xpq_fee_payment(fee.clone()).unwrap();
    check_commit_rollback_restart(
        &mut ledger,
        a.invocation(&asset_unshield, payment(&a, Vec::new()), chain),
        chain,
        miner,
    );
    a_assets
        .apply_transaction(&a.private, &asset_unshield)
        .unwrap();
    a_native.apply_transaction(&a.private, &fee).unwrap();
    b_native.apply_transaction(&b.private, &fee).unwrap();
    assert_eq!(a_assets.balance(&a.private), Some(0));
    assert_eq!(
        ledger
            .state()
            .shielded_asset(asset)
            .unwrap()
            .pool_balance()
            .as_zeno(),
        400
    );
    assert_eq!(
        ledger
            .state()
            .extensions()
            .assets
            .balance_by_owner_asset(Owner::Program(a.id), asset)
            .as_units(),
        600
    );
    assert_eq!(
        ledger
            .state()
            .extensions()
            .assets
            .records()
            .get(&asset)
            .unwrap()
            .supply
            .as_units(),
        1_000
    );
    ledger.state().audit_supply_invariants().unwrap();
    let mut replay = crate::genesis::genesis_ledger().unwrap();
    for height in 1..=ledger.tip_height().unwrap().0 {
        let block = ledger.chain.block(&Height(height)).unwrap();
        replay
            .apply_validated_block(validate_candidate_for_apply(block, &replay.chain).unwrap())
            .unwrap();
    }
    assert_eq!(replay.state_root().unwrap(), ledger.state_root().unwrap());
    assert_eq!(replay.state(), ledger.state());
    let total_notes = a_native.balance(&a.private).unwrap() + b_native.balance(&b.private).unwrap();
    assert_eq!(
        total_notes,
        ledger.state().shielded().pool_balance().as_zeno()
    );
    eprintln!(
        "complete native + asset shielded lifecycle in {:?}",
        started.elapsed()
    );
}
