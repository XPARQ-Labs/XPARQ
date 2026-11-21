#[path = "../../benches/support/mod.rs"]
mod support;

use crypto::{
    AccountSignatureScheme, ChainContext, ProgramId, SigningSeed, canonical_length,
    program_id_from_public_key,
};
use kernel::{
    blockchain::{MAX_BLOCK_OPERATIONS, MAX_BLOCK_SIZE},
    common::Height,
    consensus::{
        EMPTY_BLOCK_ARCHIVAL_BYTES, FOTE_ACTIVATION_HEIGHT, ProtocolBurn, StateTransitionWeight,
        expected_emission_for_operations,
    },
    monetary::coin::Zeno,
    operation::{BlockOperation, BlockOperationRef},
    program::{
        AccountAuthorization, AuthorizedProgramInvocation, CoinCharges, CoinTransition,
        program_invocation_commitment, system::monetary::shielded_call,
    },
    shielded::{
        ShieldedPoolState, XPQ_SHIELDED_ASSET,
        circuit::ProvingKey,
        wallet::{ShieldedAccount, ShieldedNoteStore},
    },
};
use rand_core_halo2::OsRng;
use std::{collections::BTreeSet, hint::black_box};
use support::{Config, report, timed};

const RELAY_FEE_ZENO_PER_BYTE: u64 = 8;
const SEED_NOTE_VALUE: u64 = 100_000_000;

struct Fixture {
    operation: BlockOperation,
    exact_bytes: u64,
    fee: Zeno,
    burn: Zeno,
    proof_bytes: usize,
}

fn signed(
    signing: &SigningSeed,
    signer: ProgramId,
    call: kernel::program::system::script::call::ProgramCall,
    payment: CoinTransition,
    chain: ChainContext,
) -> AuthorizedProgramInvocation {
    let commitment = program_invocation_commitment(signer, &call, &payment, chain).unwrap();
    AuthorizedProgramInvocation {
        signer,
        call,
        payment,
        authorization: AccountAuthorization {
            salt: [0; 16],
            public_key: signing.public_key(),
            signature: signing.sign(commitment.as_bytes()),
        },
    }
}

fn seed_pool(
    signer: ProgramId,
    account: &ShieldedAccount,
    pool: &mut ShieldedPoolState,
    store: &mut ShieldedNoteStore,
    proving_key: &ProvingKey,
    rng: &mut OsRng,
) {
    let address = account.address(rng).unwrap();
    let seed = account
        .build_payment(
            XPQ_SHIELDED_ASSET,
            pool.anchor().unwrap(),
            i128::from(SEED_NOTE_VALUE),
            &[],
            &[],
            &[(address, SEED_NOTE_VALUE, Vec::new())],
            pool,
            proving_key,
            rng,
        )
        .unwrap()
        .with_transparent_asset(signer, Vec::new(), None);
    pool.replay_unverified_public_transaction(&seed).unwrap();
    store.apply_transaction(account, &seed).unwrap();
}

struct ProofBuilder<'a> {
    signer: ProgramId,
    signing: &'a SigningSeed,
    account: &'a ShieldedAccount,
    pool: &'a ShieldedPoolState,
    store: &'a ShieldedNoteStore,
    proving_key: &'a ProvingKey,
    chain: ChainContext,
}

impl ProofBuilder<'_> {
    fn build(
        &self,
        fee: Zeno,
        burn: Zeno,
        rng: &mut OsRng,
    ) -> (
        kernel::shielded::ShieldedTransaction,
        AuthorizedProgramInvocation,
    ) {
        let funding = fee.checked_add(burn).expect("shielded funding overflow");
        let available = self.store.unspent_notes(self.account).unwrap();
        let balance = available.iter().map(|note| note.note.value).sum::<u64>();
        let change = balance
            .checked_sub(funding.as_zeno())
            .expect("fixture note covers fee and burn");
        let receiver = self.account.address(rng).unwrap();
        let mut transaction = self
            .account
            .build_payment(
                XPQ_SHIELDED_ASSET,
                self.pool.anchor().unwrap(),
                -i128::from(funding.as_zeno()),
                &available,
                &self.store.spent_nullifiers(),
                &[(receiver, change, Vec::new())],
                self.pool,
                self.proving_key,
                rng,
            )
            .unwrap()
            .with_transparent_asset(self.signer, Vec::new(), None);
        transaction.actor = self.signer;
        let call = shielded_call(&transaction).unwrap();
        let payment =
            CoinTransition::shielded_payment(self.signer, Vec::new(), CoinCharges::new(fee))
                .unwrap();
        let invocation = signed(self.signing, self.signer, call, payment, self.chain);
        (transaction, invocation)
    }
}

fn actual_shielded_operation() -> Fixture {
    let seed = [0x5a; 32];
    let signing = SigningSeed::new(AccountSignatureScheme::MlDsa44, Box::new(seed));
    let signer = program_id_from_public_key(&signing.public_key()).unwrap();
    let account = ShieldedAccount::from_seed(&seed);
    let chain = ChainContext::new([0x71; 32]);
    let proving_key = ProvingKey::build().expect("build shielded proving key");
    let mut rng = OsRng;
    let mut pool = ShieldedPoolState::default();
    let mut store = ShieldedNoteStore::default();
    seed_pool(
        signer,
        &account,
        &mut pool,
        &mut store,
        &proving_key,
        &mut rng,
    );

    // Make a real one-action proof to discover its exact wire length. For a
    // fixed action count, fee/delta values have fixed-width Borsh encodings and
    // the Halo2 transcript shape has fixed length.
    let builder = ProofBuilder {
        signer,
        signing: &signing,
        account: &account,
        pool: &pool,
        store: &store,
        proving_key: &proving_key,
        chain,
    };
    let (draft_proof, draft) = builder.build(Zeno::ONE, Zeno::ONE, &mut rng);
    let exact_bytes = canonical_length(&BlockOperationRef::ProgramCall(&draft)).unwrap();
    let fee = Zeno::from_zeno(
        exact_bytes
            .checked_mul(RELAY_FEE_ZENO_PER_BYTE)
            .expect("relay fee overflow"),
    );
    let draft_growth = pool.canonical_state_growth_weight(&draft_proof).unwrap();
    let transition = StateTransitionWeight {
        created_coin_utxos: u64::from(!fee.is_zero()),
        consumed_coin_utxos: 0,
        created_state_weight: draft_growth,
    };
    let burn = ProtocolBurn::for_program_call(transition, exact_bytes)
        .and_then(ProtocolBurn::total)
        .unwrap();

    let (proof, invocation) = builder.build(fee, burn, &mut rng);
    let operation = BlockOperation::ProgramCall(Box::new(invocation.clone()));
    let measured = canonical_length(&BlockOperationRef::ProgramCall(&invocation)).unwrap();
    assert_eq!(
        measured, exact_bytes,
        "proof wire size changed with its witness"
    );
    assert_eq!(
        crypto::canonical_bytes(&operation).unwrap().len(),
        exact_bytes as usize,
        "borrowed length must match the complete block operation encoding"
    );
    assert!(invocation.validate_structure().is_ok());
    assert!(invocation.verify_authorizations(chain, 0).unwrap());
    assert_eq!(
        proof.transparent_delta,
        -i128::from(fee.as_zeno() + burn.as_zeno())
    );
    assert_eq!(
        pool.canonical_state_growth_weight(&proof).unwrap(),
        draft_growth
    );
    let final_burn = ProtocolBurn::for_program_call(
        StateTransitionWeight {
            created_coin_utxos: u64::from(!fee.is_zero()),
            consumed_coin_utxos: 0,
            created_state_weight: pool.canonical_state_growth_weight(&proof).unwrap(),
        },
        measured,
    )
    .and_then(ProtocolBurn::total)
    .unwrap();
    assert_eq!(
        final_burn, burn,
        "final proof changed canonical state growth"
    );

    Fixture {
        operation,
        exact_bytes,
        fee,
        burn,
        proof_bytes: proof.proof.len(),
    }
}

fn main() {
    let config = Config::from_args();
    let fixture = actual_shielded_operation();
    let height = Height(FOTE_ACTIVATION_HEIGHT);
    println!(
        "# exact_operation_bytes={}, relay_fee={}, protocol_burn={}, proof_bytes={}",
        fixture.exact_bytes,
        fixture.fee.as_zeno(),
        fixture.burn.as_zeno(),
        fixture.proof_bytes
    );

    let operation_budget = (MAX_BLOCK_SIZE as u64)
        .checked_sub(EMPTY_BLOCK_ARCHIVAL_BYTES)
        .unwrap();
    let max_count = ((operation_budget / fixture.exact_bytes) as usize).min(MAX_BLOCK_OPERATIONS);
    let counts = [1, 8, 32, 128, max_count]
        .into_iter()
        .map(|count| count.min(max_count).max(1))
        .collect::<BTreeSet<_>>();
    for count in counts {
        // Reuse one exact-size, signed proof fixture to isolate FOTE aggregation.
        // Repeated nullifiers mean this is a scan microbenchmark, not a valid block.
        let operations = std::iter::repeat_with(|| fixture.operation.clone())
            .take(count)
            .collect::<Vec<_>>();
        let mut values = Vec::with_capacity(config.samples);
        let mut expected = None;
        for sample in 0..=config.samples {
            let (emission, elapsed_ms) = timed(|| {
                expected_emission_for_operations(black_box(height), black_box(&operations)).unwrap()
            });
            if let Some(expected) = expected {
                assert_eq!(emission, expected);
            } else {
                expected = Some(emission);
            }
            if sample != 0 {
                values.push(elapsed_ms);
            }
            println!(
                "# exact_operation_bytes={}, operations={count}, sample {sample}/{} complete",
                fixture.exact_bytes, config.samples
            );
        }
        report(
            &format!("shielded_operations_{count}"),
            "fote_fee_aggregation",
            &values,
        );
    }
}
