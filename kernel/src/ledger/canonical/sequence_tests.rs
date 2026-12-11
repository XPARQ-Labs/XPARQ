use super::*;
use crate::{
    blockchain::{Block, Emission},
    common::Nonce,
    consensus::{ProtocolBurn, StateTransitionWeight, validate_candidate_for_apply},
    monetary::coin::{CoinOutput, CoinShare},
    operation::BlockOperation,
    program::{
        AccountAuthorization, AuthorizedProgramInvocation, CoinCharges, CoinTransition,
        program_invocation_commitment,
    },
};
use crypto::{
    AccountSignatureScheme, BlockHash, ProgramId, SigningSeed, program_id_from_public_key,
};

fn empty_block(ledger: &Ledger, owner: ProgramId, nonce: u64) -> Block {
    let height = Height(ledger.tip_height().unwrap().0 + 1);
    let mut block = Block::from_protocol_operations(
        height,
        ledger.tip_hash().unwrap(),
        crate::consensus::expected_next_difficulty(&ledger.chain).unwrap(),
        Nonce(nonce),
        Some(Emission::new(
            owner,
            ledger.expected_next_emission(owner, &[]).unwrap(),
        )),
        vec![],
    )
    .unwrap();
    ledger.prepare_block_commitments(&mut block).unwrap();
    block
}

fn commit(ledger: &mut Ledger, block: &Block) {
    let validated = validate_candidate_for_apply(block, &ledger.chain).unwrap();
    ledger.apply_validated_block(validated).unwrap();
}

fn spend(ledger: &Ledger, seed: &SigningSeed, anchor: BlockHash) -> BlockOperation {
    let owner = program_id_from_public_key(&seed.public_key()).unwrap();
    let (input, value) = ledger
        .state
        .utxos
        .coins_by_owner(crate::common::Owner::Program(owner))
        .next()
        .unwrap();
    let chain = crate::genesis::chain_context().unwrap();
    let call = crate::program::system::coin_program::transfer_call();
    let build = |amount| {
        let payment = CoinTransition::coin_with_charges(
            owner,
            vec![input],
            vec![CoinOutput::new(owner, amount)],
            CoinCharges::new(Zeno::ONE),
        )
        .unwrap()
        .with_anchor(anchor);
        let commitment = program_invocation_commitment(owner, &call, &payment, chain).unwrap();
        BlockOperation::ProgramCall(Box::new(AuthorizedProgramInvocation {
            signer: owner,
            call: call.clone(),
            payment,
            authorization: AccountAuthorization {
                public_key: seed.public_key(),
                signature: seed.sign(commitment.as_bytes()),
            },
        }))
    };
    let size = crypto::canonical_length(&build(Zeno::ONE)).unwrap();
    let burn = ProtocolBurn::for_program_call(
        StateTransitionWeight {
            created_coin_utxos: 2,
            consumed_coin_utxos: 1,
            created_state_weight: 0,
        },
        size,
    )
    .unwrap()
    .total()
    .unwrap();
    build(
        value
            .amount
            .checked_sub(burn)
            .unwrap()
            .checked_sub(Zeno::ONE)
            .unwrap(),
    )
}

#[test]
fn signed_anchor_prevents_a_reorg_reinterpreting_the_same_sequence_for_the_same_owner() {
    let seed = SigningSeed::new(AccountSignatureScheme::MlDsa44, Box::new([0x95; 32]));
    let owner = program_id_from_public_key(&seed.public_key()).unwrap();
    let mut ledger = crate::genesis::genesis_ledger().unwrap();
    let genesis = ledger.tip_hash().unwrap();
    let first = empty_block(&ledger, owner, 0);
    commit(&mut ledger, &first);
    assert_eq!(
        ledger.state.utxos.coins().next().unwrap().0,
        CoinShare::new(1)
    );
    let transaction = spend(&ledger, &seed, first.hash().unwrap());
    ledger.validate_operation_anchor(&transaction).unwrap();
    assert!(matches!(
        ledger.validate_operation_anchor(&spend(&ledger, &seed, genesis)),
        Err(LedgerError::InvalidInputAnchor)
    ));
    ledger.rollback_tip().unwrap();
    let alternative = empty_block(&ledger, owner, 1);
    commit(&mut ledger, &alternative);
    assert_eq!(
        ledger.state.utxos.coins().next().unwrap().0,
        CoinShare::new(1)
    );
    assert!(matches!(
        ledger.validate_operation_anchor(&transaction),
        Err(LedgerError::InvalidInputAnchor)
    ));
    let mut relabeled = transaction.clone();
    let BlockOperation::ProgramCall(tx) = &mut relabeled else {
        unreachable!()
    };
    tx.payment.anchor = alternative.hash().unwrap();
    assert!(
        !tx.verify_authorizations(crate::genesis::chain_context().unwrap(), 2)
            .unwrap()
    );
    ledger
        .validate_operation_anchor(&spend(&ledger, &seed, alternative.hash().unwrap()))
        .unwrap();
}

#[test]
fn execution_rejects_forged_header_counters_without_mutating_the_ledger() {
    let mut ledger = crate::genesis::genesis_ledger().unwrap();
    let mut block = empty_block(&ledger, ProgramId::ZERO, 0);
    let before = crypto::canonical_bytes(&ledger).unwrap();
    block.header.next_coin_id += 1;
    let validated = validate_candidate_for_apply(&block, &ledger.chain).unwrap();
    assert!(matches!(
        ledger.apply_validated_block(validated),
        Err(LedgerError::InvalidUtxoCounters)
    ));
    assert_eq!(crypto::canonical_bytes(&ledger).unwrap(), before);
    block.header.next_coin_id -= 1;
    block.header.next_asset_share_id += 1;
    let validated = validate_candidate_for_apply(&block, &ledger.chain).unwrap();
    assert!(matches!(
        ledger.apply_validated_block(validated),
        Err(LedgerError::InvalidUtxoCounters)
    ));
    assert_eq!(crypto::canonical_bytes(&ledger).unwrap(), before);
}

#[test]
fn restored_chain_rebuilds_anchor_lookup_and_counter_boundaries() {
    use borsh::BorshDeserialize;
    let mut ledger = crate::genesis::genesis_ledger().unwrap();
    let block = empty_block(&ledger, ProgramId::ZERO, 0);
    commit(&mut ledger, &block);
    let chain = Chain::try_from_slice(&crypto::canonical_bytes(&ledger.chain).unwrap()).unwrap();
    assert_eq!(chain, ledger.chain);
    assert_eq!(
        chain
            .header_by_hash(&block.hash().unwrap())
            .unwrap()
            .next_coin_id,
        2
    );
    let history = ledger.chain.blocks().cloned().collect::<Vec<_>>();
    let restored = Ledger::from_snapshot(ledger.snapshot(), &history).unwrap();
    assert_eq!(restored.state.utxos.next_coin_id(), 2);
    assert_eq!(
        restored.chain.header_by_hash(&block.hash().unwrap()),
        Some(&block.header)
    );
}

#[test]
fn creation_receipts_reject_corrupt_counter_intervals_before_allocating() {
    let mut ledger = crate::genesis::genesis_ledger().unwrap();
    let mut block = empty_block(&ledger, ProgramId::ZERO, 0);
    commit(&mut ledger, &block);
    assert_eq!(
        ledger.coin_creations_for_block(&block).unwrap(),
        vec![(None, vec![CoinShare::new(1)])]
    );
    ledger.chain.remove_tip(block.hash().unwrap()).unwrap();
    block.header.next_coin_id = u64::MAX;
    ledger.chain.insert_block(block.clone()).unwrap();
    assert!(ledger.coin_creations_for_block(&block).is_none());
}
