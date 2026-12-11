//! Native XPQ live-supply cap accounting tests.

use crate::{
    blockchain::{Block, Emission},
    common::Height,
    consensus::{
        EmissionError, FOTE_ACTIVATION_HEIGHT, MAX_LIVE_COIN_SUPPLY, MINER_PROTOCOL_BURN,
        TAIL_BLOCK_EMISSION, expected_capped_emission, expected_emission_for_operations,
        expected_next_difficulty, validate_candidate_for_apply,
    },
    ledger::{CoinUtxo, Ledger},
    monetary::coin::Zeno,
};

fn capped(height: u64, before: u64, operation_burn: u64) -> Zeno {
    expected_capped_emission(
        Height(height),
        &[],
        Zeno::from_zeno(before),
        Zeno::from_zeno(operation_burn),
    )
    .expect("valid cap calculation")
}

#[test]
fn scheduled_subsidy_is_unchanged_with_room_under_the_cap() {
    let height = 1_100_001;
    let before = MAX_LIVE_COIN_SUPPLY.as_zeno() - 1_000_000_000;
    let subsidy = capped(height, before, 0);
    assert_eq!(subsidy.as_zeno(), 78_125_000);
    assert_eq!(
        before + subsidy.as_zeno() - MINER_PROTOCOL_BURN.as_zeno(),
        before + 78_125_000 - MINER_PROTOCOL_BURN.as_zeno()
    );
}

#[test]
fn exact_cap_issues_only_the_protocol_burn_and_no_miner_coin() {
    let cap = MAX_LIVE_COIN_SUPPLY.as_zeno();
    let subsidy = capped(1_200_001, cap, 0);
    assert_eq!(subsidy, MINER_PROTOCOL_BURN);
    assert_eq!(subsidy.checked_sub(MINER_PROTOCOL_BURN), Some(Zeno::ZERO));
    assert_eq!(cap + subsidy.as_zeno() - MINER_PROTOCOL_BURN.as_zeno(), cap);
}

#[test]
fn final_scheduled_subsidy_is_clamped_to_exactly_fill_remaining_headroom() {
    let height = 1_100_001;
    let normal = expected_emission_for_operations(Height(height), &[]).unwrap();
    let net_issuance = normal.as_zeno() - MINER_PROTOCOL_BURN.as_zeno();
    let before = MAX_LIVE_COIN_SUPPLY.as_zeno() - (net_issuance - 1);
    let subsidy = capped(height, before, 0);

    assert_eq!(subsidy.as_zeno(), normal.as_zeno() - 1);
    assert_eq!(
        before + subsidy.as_zeno() - MINER_PROTOCOL_BURN.as_zeno(),
        MAX_LIVE_COIN_SUPPLY.as_zeno()
    );
}

#[test]
fn operation_burn_reopens_headroom_but_never_issues_over_the_cap() {
    let cap = MAX_LIVE_COIN_SUPPLY.as_zeno();
    let op_burn = 5_000;
    let subsidy = capped(1_100_001, cap, op_burn);
    assert_eq!(subsidy.as_zeno(), MINER_PROTOCOL_BURN.as_zeno() + op_burn);
    assert_eq!(
        cap + subsidy.as_zeno() - MINER_PROTOCOL_BURN.as_zeno() - op_burn,
        cap
    );
}

#[test]
fn fote_fee_offset_is_applied_before_the_live_supply_clamp() {
    let height = FOTE_ACTIVATION_HEIGHT;
    let fee = TAIL_BLOCK_EMISSION - MINER_PROTOCOL_BURN.as_zeno() - 100;
    let operation = fee_operation(fee);
    let normal =
        expected_emission_for_operations(Height(height), std::slice::from_ref(&operation)).unwrap();
    assert_eq!(normal.as_zeno(), MINER_PROTOCOL_BURN.as_zeno() + 100);

    let cap = MAX_LIVE_COIN_SUPPLY.as_zeno();
    let subsidy = expected_capped_emission(
        Height(height),
        &[operation],
        Zeno::from_zeno(cap - 50),
        Zeno::ZERO,
    )
    .unwrap();
    assert_eq!(subsidy.as_zeno(), MINER_PROTOCOL_BURN.as_zeno() + 50);
    assert_eq!(
        cap - 50 + subsidy.as_zeno() - MINER_PROTOCOL_BURN.as_zeno(),
        cap
    );
}

#[test]
fn invalid_supply_and_checked_burn_arithmetic_are_rejected() {
    let over_cap = MAX_LIVE_COIN_SUPPLY.as_zeno() + 1;
    assert_eq!(
        expected_capped_emission(Height(1), &[], Zeno::from_zeno(over_cap), Zeno::ZERO),
        Err(EmissionError::SupplyAboveCap)
    );

    assert_eq!(
        expected_capped_emission(Height(1), &[], Zeno::ZERO, Zeno::from_zeno(u64::MAX)),
        Err(EmissionError::ArithmeticOverflow)
    );

    assert_eq!(
        expected_capped_emission(Height(1), &[], Zeno::ZERO, Zeno::from_zeno(10_000_000_000)),
        Err(EmissionError::ArithmeticOverflow)
    );
}

#[test]
fn cap_block_accounts_protocol_burn_rolls_back_and_restores_from_snapshot() {
    let miner = crypto::ProgramId([0x21; crypto::PROGRAM_ID_SIZE]);
    let mut ledger = synthetic_cap_ledger(miner);
    let before = ledger.snapshot();
    let block = commit_next(&mut ledger, miner, vec![]);

    let coin = ledger.state().coin();
    assert_eq!(
        coin.total_mined.as_zeno(),
        MAX_LIVE_COIN_SUPPLY.as_zeno() + MINER_PROTOCOL_BURN.as_zeno()
    );
    assert_eq!(coin.total_burned, MINER_PROTOCOL_BURN);
    assert_eq!(coin.supply(), Some(MAX_LIVE_COIN_SUPPLY));

    let history = ledger.chain.blocks().cloned().collect::<Vec<_>>();
    let restored = Ledger::from_snapshot(ledger.snapshot(), &history).unwrap();
    assert_eq!(restored, ledger);
    assert_eq!(restored.state().coin(), ledger.state().coin());

    let mut replay = synthetic_cap_ledger(miner);
    replay
        .apply_validated_block(validate_candidate_for_apply(&block, &replay.chain).unwrap())
        .unwrap();
    assert_eq!(replay, ledger);

    let mut forged = ledger.snapshot();
    forged.state.coin.total_mined = forged
        .state
        .coin
        .total_mined
        .checked_add(Zeno::ONE)
        .unwrap();
    assert!(matches!(
        Ledger::from_snapshot(forged, &history),
        Err(crate::ledger::LedgerError::LiveSupplyCapExceeded)
    ));

    assert_eq!(ledger.rollback_tip().unwrap(), block);
    assert_eq!(ledger.state().coin(), before.state.coin());
    assert_eq!(ledger.state().coin().supply(), Some(MAX_LIVE_COIN_SUPPLY));
    ledger.rollback_tip().unwrap();
    assert_eq!(ledger.state_root().unwrap(), crypto::StateRoot::ZERO);
    assert_eq!(ledger.state().utxos().next_coin_id(), 1);
}

#[test]
fn operation_burn_at_cap_is_refilled_without_counting_miner_fee_as_burn() {
    use crate::{
        monetary::coin::CoinOutput,
        operation::BlockOperation,
        program::{
            AccountAuthorization, AuthorizedProgramInvocation, CoinCharges, CoinTransition,
            program_invocation_commitment,
        },
    };
    use crypto::{AccountSignatureScheme, SigningSeed};

    let seed = SigningSeed::new(AccountSignatureScheme::MlDsa44, Box::new([0x39; 32]));
    let signer = crypto::program_id_from_public_key(&seed.public_key()).unwrap();
    let mut ledger = synthetic_cap_ledger(signer);
    let (input, input_coin) = ledger.state.utxos.coins().next().unwrap();
    let fee = Zeno::from_zeno(300);
    let call = crate::program::system::coin_program::transfer_call();
    let chain = ledger.chain_context.unwrap();
    let sign = |amount| {
        let payment = CoinTransition::coin_with_charges(
            signer,
            vec![input],
            vec![CoinOutput::new(signer, amount)],
            CoinCharges::new(fee),
        )
        .unwrap()
        .with_anchor(ledger.tip_hash().unwrap());
        let commitment = program_invocation_commitment(signer, &call, &payment, chain).unwrap();
        BlockOperation::ProgramCall(Box::new(AuthorizedProgramInvocation {
            signer,
            call: call.clone(),
            payment,
            authorization: AccountAuthorization {
                public_key: seed.public_key(),
                signature: seed.sign(commitment.as_bytes()),
            },
        }))
    };
    let transaction_size = match sign(Zeno::ONE) {
        BlockOperation::ProgramCall(tx) => {
            crypto::canonical_bytes(&crate::program::AuthorizedProgramEnvelope::Program(tx))
                .unwrap()
                .len() as u64
        }
        _ => unreachable!(),
    };
    let burn = crate::consensus::ProtocolBurn::for_program_call(
        crate::consensus::StateTransitionWeight {
            created_coin_utxos: 2,
            consumed_coin_utxos: 1,
            created_state_weight: 0,
        },
        transaction_size,
    )
    .unwrap()
    .total()
    .unwrap();
    let operation = sign(
        input_coin
            .amount
            .checked_sub(burn)
            .unwrap()
            .checked_sub(fee)
            .unwrap(),
    );
    let subsidy = ledger
        .expected_next_emission(signer, std::slice::from_ref(&operation))
        .unwrap();
    assert_eq!(
        subsidy.as_zeno(),
        burn.as_zeno() + MINER_PROTOCOL_BURN.as_zeno()
    );

    commit_next(&mut ledger, signer, vec![operation]);
    let coin = ledger.state().coin();
    assert_eq!(
        coin.total_mined.as_zeno(),
        MAX_LIVE_COIN_SUPPLY.as_zeno() + burn.as_zeno() + MINER_PROTOCOL_BURN.as_zeno()
    );
    assert_eq!(
        coin.total_burned,
        burn.checked_add(MINER_PROTOCOL_BURN).unwrap()
    );
    assert_eq!(coin.supply(), Some(MAX_LIVE_COIN_SUPPLY));
}

fn synthetic_cap_ledger(owner: crypto::ProgramId) -> Ledger {
    let mut ledger = Ledger::new();
    let input = ledger
        .state
        .utxos
        .create_coin(CoinUtxo {
            amount: MAX_LIVE_COIN_SUPPLY,
            owner: crate::common::Owner::Program(owner),
        })
        .unwrap();
    ledger.state.coin.total_mined = MAX_LIVE_COIN_SUPPLY;

    let genesis = Block::genesis().unwrap();
    ledger.chain.insert_block(genesis.clone()).unwrap();
    ledger.chain_context = Some(crate::common::ChainContext::new(
        genesis.hash().unwrap().into_bytes(),
    ));
    // Seed a synthetic post-genesis checkpoint at the cap. Genesis itself keeps
    // the mandatory empty-state allocation counters; this test skips issuance history.
    let mut checkpoint = Block::from_protocol_operations(
        Height(1),
        ledger.tip_hash().unwrap(),
        expected_next_difficulty(&ledger.chain).unwrap(),
        crate::common::Nonce(0),
        Some(Emission::new(
            owner,
            crate::consensus::expected_emission_for_height(Height(1)),
        )),
        vec![],
    )
    .unwrap();
    checkpoint.set_state_root(ledger.state_root().unwrap());
    checkpoint.header.next_coin_id = ledger.state.utxos.next_coin_id();
    checkpoint.header.next_asset_share_id = ledger.state.extensions.assets.next_share_id();
    ledger.chain.insert_block(checkpoint).unwrap();
    ledger.journals.insert(
        Height(1),
        vec![crate::ledger::StateRollbackJournal {
            coin: Some(crate::ledger::CoinRollbackJournal {
                previous_next_coin_id: Some(1),
                created_coin_ids: vec![input],
                mined: MAX_LIVE_COIN_SUPPLY,
                ..Default::default()
            }),
            ..Default::default()
        }],
    );
    ledger
}

fn commit_next(
    ledger: &mut Ledger,
    miner: crypto::ProgramId,
    operations: Vec<crate::operation::BlockOperation>,
) -> Block {
    let height = Height(ledger.tip_height().unwrap().0 + 1);
    let subsidy = ledger.expected_next_emission(miner, &operations).unwrap();
    let mut block = Block::from_protocol_operations(
        height,
        ledger.tip_hash().unwrap(),
        expected_next_difficulty(&ledger.chain).unwrap(),
        crate::common::Nonce(0),
        Some(Emission::new(miner, subsidy)),
        operations,
    )
    .unwrap();
    ledger.prepare_block_commitments(&mut block).unwrap();
    ledger
        .apply_validated_block(validate_candidate_for_apply(&block, &ledger.chain).unwrap())
        .unwrap();
    block
}

fn fee_operation(fee: u64) -> crate::operation::BlockOperation {
    use crate::{
        common::ChainContext,
        monetary::coin::{CoinOutput, CoinShare},
        program::{
            AccountAuthorization, AuthorizedProgramInvocation, CoinCharges, CoinTransition,
            program_invocation_commitment,
        },
    };
    use crypto::{AccountSignatureScheme, SigningSeed, program_id_from_public_key};

    let seed = SigningSeed::new(AccountSignatureScheme::MlDsa44, Box::new([0x5a; 32]));
    let owner = program_id_from_public_key(&seed.public_key()).unwrap();
    let payment = CoinTransition::coin_with_charges(
        owner,
        vec![CoinShare::from_sequence(0x71)],
        vec![CoinOutput::new(owner, Zeno::ONE)],
        CoinCharges::new(Zeno::from_zeno(fee)),
    )
    .unwrap();
    let call = crate::program::system::coin_program::transfer_call();
    let chain = ChainContext::new([0x42; crypto::HASH_SIZE]);
    let commitment = program_invocation_commitment(owner, &call, &payment, chain).unwrap();
    crate::operation::BlockOperation::ProgramCall(Box::new(AuthorizedProgramInvocation {
        signer: owner,
        call,
        payment,
        authorization: AccountAuthorization {
            public_key: seed.public_key(),
            signature: seed.sign(commitment.as_bytes()),
        },
    }))
}
