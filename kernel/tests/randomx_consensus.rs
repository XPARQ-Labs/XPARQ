//! Historical RandomX keys must be checked before the expensive proof of work.

use kernel::{
    block::{Block, Emission},
    blockchain::Chain,
    common::{Height, Nonce},
    consensus::{
        Consensus, ConsensusError, ForkChoiceError, HeaderAtHeight, HeaderChainError,
        HeaderValidationState, Work, expected_emission_for_height, expected_next_difficulty,
        expected_next_pow_key, header_validation_state, validate_block_for_apply,
        validate_candidate_for_apply, verify_header_chain, verify_header_chain_extension,
    },
    crypto::{BlockHash, Hash, ProgramId},
    genesis::{genesis_block, genesis_ledger},
};

fn candidate(chain: &Chain) -> Block {
    let height = Height(chain.tip_height().unwrap().0 + 1);
    Block::from_protocol_operations(
        height,
        chain.tip_hash().unwrap(),
        expected_next_difficulty(chain).unwrap(),
        Nonce(0),
        Some(Emission::new(
            ProgramId([3; 32]),
            expected_emission_for_height(height),
        )),
        vec![],
    )
    .unwrap()
}

fn assert_bad_key<T: std::fmt::Debug>(result: Result<T, HeaderChainError>) {
    assert!(matches!(
        result,
        Err(HeaderChainError::InvalidHeaderChain(
            ForkChoiceError::InvalidProofOfWork(ConsensusError::UnexpectedPoWKey)
        ))
    ));
}

#[test]
fn full_admission_rejects_a_miner_selected_key_before_work() {
    let ledger = genesis_ledger().unwrap();
    let mut block = candidate(&ledger.chain);
    block.header.pow_key = Hash([9; 32]);
    assert!(matches!(
        validate_block_for_apply(&block, &ledger.chain),
        Err(ConsensusError::UnexpectedPoWKey)
    ));
    assert!(matches!(
        validate_candidate_for_apply(&block, &ledger.chain),
        Err(ConsensusError::UnexpectedPoWKey)
    ));
}

#[test]
fn convenience_admission_requires_valid_bootstrap_key_and_later_history() {
    let ledger = genesis_ledger().unwrap();
    let consensus = Consensus::with_default_config();
    let mut block = candidate(&ledger.chain);
    block.header.pow_key = Hash([5; 32]);
    assert!(matches!(
        consensus.validate_next_block(
            &block,
            Height(0),
            ledger.tip_hash().unwrap(),
            block.target_bits()
        ),
        Err(ConsensusError::UnexpectedPoWKey)
    ));
    assert!(matches!(
        consensus.validate_next_block_with_tip(
            &block,
            &genesis_block().unwrap(),
            block.target_bits()
        ),
        Err(ConsensusError::UnexpectedPoWKey)
    ));
    let parent = BlockHash([19; 32]);
    let later = Block::from_protocol_operations(
        Height(2_113),
        parent,
        kernel::consensus::TARGET_BITS_START,
        Nonce(0),
        Some(Emission::new(
            ProgramId([3; 32]),
            expected_emission_for_height(Height(2_113)),
        )),
        vec![],
    )
    .unwrap();
    assert!(matches!(
        consensus.validate_next_block(&later, Height(2_112), parent, later.target_bits()),
        Err(ConsensusError::PoWHistoryRequired)
    ));
    assert!(matches!(
        consensus.validate_candidate_block(
            &later,
            Some((Height(2_112), parent)),
            Some(later.target_bits())
        ),
        Err(ConsensusError::PoWHistoryRequired)
    ));
    assert!(matches!(
        consensus.validate_next_block_on_chain(&later, &Chain::new()),
        Err(ConsensusError::GenesisRequired)
    ));
}

#[test]
fn full_header_chain_and_extensions_reject_a_miner_selected_key() {
    let ledger = genesis_ledger().unwrap();
    let genesis = genesis_block().unwrap();
    let genesis_hash = genesis.hash().unwrap();
    let first = HeaderAtHeight::new(Height(0), genesis.header);
    let state = header_validation_state(std::slice::from_ref(&first), genesis_hash).unwrap();
    let mut block = candidate(&ledger.chain);
    block.header.pow_key = Hash([11; 32]);
    let next = HeaderAtHeight::new(block.height(), block.header);
    assert_bad_key(verify_header_chain(&[first, next.clone()], genesis_hash));
    assert_bad_key(verify_header_chain_extension(&state, &[next]));
}

#[test]
fn lagged_key_switch_uses_exact_ancestor_in_full_and_header_admission() {
    // Link-only fixtures exercise historical-key selection without mining 2,112
    // blocks. They do not claim valid PoW, execution commitments or cumulative work.
    let mut chain = Chain::new();
    chain.insert_block(genesis_block().unwrap()).unwrap();
    for _ in 1..=2_112 {
        assert_eq!(expected_next_pow_key(&chain).unwrap(), Hash::ZERO);
        let block = candidate(&chain);
        chain.insert_block(block).unwrap();
    }
    let anchor = chain
        .header(&Height(2_048))
        .unwrap()
        .hash()
        .unwrap()
        .as_hash();
    assert_eq!(expected_next_pow_key(&chain).unwrap(), anchor);
    let mut next = candidate(&chain);
    assert_eq!(next.height(), Height(2_113));
    assert!(matches!(
        validate_candidate_for_apply(&next, &chain),
        Err(ConsensusError::UnexpectedPoWKey)
    ));
    next.header.pow_key = anchor;
    validate_candidate_for_apply(&next, &chain).unwrap();

    let recent: Vec<_> = chain
        .headers()
        .map(|(height, header)| HeaderAtHeight::new(*height, header.clone()))
        .collect();
    let tip = recent.last().unwrap();
    let state = HeaderValidationState {
        height: tip.height,
        header: tip.header.clone(),
        cumulative_work: Work::ZERO,
        cumulative_weight: 0,
        difficulty_anchor: recent[1].clone(),
        recent_headers: recent,
    };
    let mut wrong = HeaderAtHeight::new(next.height(), next.header.clone());
    wrong.header.pow_key = Hash::ZERO;
    assert_bad_key(verify_header_chain_extension(&state, &[wrong]));

    // Correct key reaches the next cheap validation step. Invalid target makes
    // this test independent of the deliberately unmined fixture's nonce.
    next.header.target_bits = 0x203f_ffff;
    assert!(matches!(
        verify_header_chain_extension(&state, &[HeaderAtHeight::new(next.height(), next.header)]),
        Err(HeaderChainError::InvalidHeaderChain(
            ForkChoiceError::InvalidDifficulty
        ))
    ));
}
