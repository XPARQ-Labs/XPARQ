use super::{
    ProgramConsensusError, ProgramStateView,
    payment::{
        count_coin_outputs, validate_coin_inputs_for_quote,
        validate_coin_inputs_with_shielded_delta,
    },
};
use crate::{
    common::ChainContext,
    consensus::{ProtocolBurn, StateTransitionWeight, validate_exact_burn},
    monetary::coin::Zeno,
    operation::BlockOperationRef,
    program::{
        AuthorizedProgramInvocation, IntentError, MAX_PROGRAM_INVOCATION_SIZE,
        PreparedProgramInvocation,
    },
};
use crypto::canonical_length;
/// Validate one authorized program call against the current ledger state.
pub fn validate_program_call(
    transaction: AuthorizedProgramInvocation,
    chain: ChainContext,
    current_height: u64,
    state: &impl ProgramStateView,
) -> Result<PreparedProgramInvocation, ProgramConsensusError> {
    validate_program_call_with_applications(
        transaction,
        chain,
        current_height,
        state,
        crate::program::application::Applications::default().executor(),
    )
}

pub fn validate_program_call_with_applications(
    transaction: AuthorizedProgramInvocation,
    chain: ChainContext,
    current_height: u64,
    state: &impl ProgramStateView,
    applications: &dyn crate::program::application::ApplicationExecutor,
) -> Result<PreparedProgramInvocation, ProgramConsensusError> {
    prepare_program_call(
        transaction,
        chain,
        current_height,
        state,
        applications,
        true,
    )
}

/// Quote the exact XPQ amount a shielded invocation must prove it spends from
/// the native shielded pool. The supplied fee proof must be structurally valid
/// and prove a negative pool delta; this method returns the consensus-required
/// fee plus burn, independent of the placeholder proof's delta.
pub fn quote_shielded_xpq_funding(
    transaction: AuthorizedProgramInvocation,
    chain: ChainContext,
    current_height: u64,
    state: &impl ProgramStateView,
    applications: &dyn crate::program::application::ApplicationExecutor,
) -> Result<Zeno, ProgramConsensusError> {
    let prepared = prepare_program_call(
        transaction,
        chain,
        current_height,
        state,
        applications,
        false,
    )?;
    if !matches!(
        crate::program::system::script::execute::decode_program(&prepared.invocation.call),
        Ok(crate::program::system::script::execute::DecodedProgramCall::Shielded(_))
    ) {
        return Err(ProgramConsensusError::ValueMismatch);
    }
    prepared
        .invocation
        .payment
        .charges
        .miner_fee
        .checked_add(prepared.required_burn)
        .ok_or(ProgramConsensusError::ZenoOverflow)
}

#[warn(clippy::arithmetic_side_effects)]
fn prepare_program_call(
    transaction: AuthorizedProgramInvocation,
    chain: ChainContext,
    current_height: u64,
    state: &impl ProgramStateView,
    applications: &dyn crate::program::application::ApplicationExecutor,
    enforce_fee_proof_amount: bool,
) -> Result<PreparedProgramInvocation, ProgramConsensusError> {
    transaction
        .validate_structure()
        .map_err(ProgramConsensusError::Intent)?;
    let transaction_size = canonical_length(&BlockOperationRef::ProgramCall(&transaction))
        .map_err(|_| ProgramConsensusError::Encoding)?;
    if transaction_size > MAX_PROGRAM_INVOCATION_SIZE as u64 {
        return Err(ProgramConsensusError::InvocationTooLarge);
    }
    let valid = transaction
        .verify_authorizations(chain, current_height)
        .map_err(ProgramConsensusError::Intent)?;
    if !valid {
        return Err(ProgramConsensusError::InvalidAuthorization);
    }
    let mut vm_quote = crate::program::vm_transfer::TransferQuote::default();
    #[allow(unused_mut)]
    let mut shielded_delta = 0i128;
    let vm_fuel = match crate::program::system::script::execute::decode_program(&transaction.call)
        .map_err(|_| ProgramConsensusError::Intent(IntentError::InvalidAssetCall))?
    {
        crate::program::system::script::execute::DecodedProgramCall::Vm(id) => {
            validate_coin_inputs_for_quote(&transaction, state)?;
            if let Some(ledger) = state.ledger_state() {
                let commitment = crate::program::program_invocation_commitment(
                    transaction.signer,
                    &transaction.call,
                    &transaction.payment,
                    chain,
                )
                .map_err(ProgramConsensusError::Intent)?;
                let result = crate::program::vm_app::preview(
                    ledger,
                    &transaction,
                    current_height,
                    commitment,
                    applications,
                )
                .map_err(ProgramConsensusError::Vm)?;
                vm_quote = result.quote;
                result.fuel_used
            } else {
                let registry = state
                    .registry()
                    .ok_or(ProgramConsensusError::UnknownProgram)?;
                let result = crate::program::vm::execute_registered(
                    registry,
                    crate::program::ProgramId::from_bytes(id),
                    crate::program::vm::MAX_CALL_FUEL,
                )
                .map_err(ProgramConsensusError::Vm)?;
                if result.has_monetary_effects() {
                    return Err(ProgramConsensusError::UnknownProgram);
                }
                result.fuel_used
            }
        }
        crate::program::system::script::execute::DecodedProgramCall::Asset(call) => {
            let _ = call;
            0
        }
        crate::program::system::script::execute::DecodedProgramCall::Shielded(ref shielded) => {
            #[cfg(feature = "shielded")]
            {
                use std::sync::OnceLock;
                static VERIFYING_KEY: OnceLock<
                    Result<crate::shielded::circuit::VerifyingKey, String>,
                > = OnceLock::new();
                let ledger = state
                    .ledger_state()
                    .ok_or(ProgramConsensusError::Intent(IntentError::InvalidAssetCall))?;
                if shielded.actor != transaction.signer {
                    return Err(ProgramConsensusError::InvalidAuthorization);
                }
                let xpq_pool = shielded.asset == crate::shielded::XPQ_SHIELDED_ASSET;
                if xpq_pool
                    && (!shielded.transparent_inputs.is_empty()
                        || shielded.transparent_output.is_some()
                        || shielded.xpq_fee_payment.is_some())
                {
                    return Err(ProgramConsensusError::ValueMismatch);
                }
                let amount = u64::try_from(shielded.transparent_delta.unsigned_abs())
                    .map_err(|_| ProgramConsensusError::ValueMismatch)?;
                if shielded.transparent_delta > 0 {
                    if xpq_pool {
                        // XPQ Shield is funded by the ordinary coin inputs in
                        // the same invocation. The public delta moves that
                        // value from transparent UTXOs into the native pool.
                    } else {
                        let total =
                            shielded
                                .transparent_inputs
                                .iter()
                                .try_fold(0u64, |sum, id| {
                                    let share = ledger
                                        .extensions()
                                        .assets
                                        .shares()
                                        .get(id)
                                        .ok_or(ProgramConsensusError::UtxoNotFound)?;
                                    if share.asset != shielded.asset
                                        || share.owner
                                            != crate::common::Owner::Program(transaction.signer)
                                    {
                                        return Err(ProgramConsensusError::RecipientMismatch);
                                    }
                                    sum.checked_add(share.amount.as_units())
                                        .ok_or(ProgramConsensusError::ZenoOverflow)
                                })?;
                        if total != amount || shielded.transparent_output.is_some() {
                            return Err(ProgramConsensusError::ValueMismatch);
                        }
                    }
                } else if shielded.transparent_delta < 0 {
                    let pool = if xpq_pool {
                        ledger.shielded().clone()
                    } else {
                        ledger
                            .shielded_asset(shielded.asset)
                            .cloned()
                            .unwrap_or_default()
                    };
                    if pool.pool_balance().as_zeno() < amount
                        || !shielded.transparent_inputs.is_empty()
                        || if xpq_pool {
                            shielded.transparent_output.is_some()
                        } else {
                            shielded
                                .transparent_output
                                .map(|(value, _)| value.as_units())
                                != Some(amount)
                        }
                    {
                        return Err(ProgramConsensusError::ValueMismatch);
                    }
                } else if !shielded.transparent_inputs.is_empty()
                    || shielded.transparent_output.is_some()
                {
                    return Err(ProgramConsensusError::ValueMismatch);
                }
                let public = shielded
                    .public_inputs()
                    .map_err(|_| ProgramConsensusError::Intent(IntentError::InvalidAssetCall))?;
                let pool = if xpq_pool {
                    ledger.shielded().clone()
                } else {
                    ledger
                        .shielded_asset(shielded.asset)
                        .cloned()
                        .unwrap_or_default()
                };
                let anchor = pool
                    .anchor()
                    .map_err(|_| ProgramConsensusError::Intent(IntentError::InvalidAssetCall))?;
                if public.iter().any(|action| action.anchor != anchor) {
                    return Err(ProgramConsensusError::Intent(IntentError::InvalidAssetCall));
                }
                let key = VERIFYING_KEY
                    .get_or_init(|| {
                        crate::shielded::circuit::VerifyingKey::build()
                            .map_err(|error| error.to_string())
                    })
                    .as_ref()
                    .map_err(|_| ProgramConsensusError::Intent(IntentError::InvalidAssetCall))?;
                shielded
                    .verify_proof(key)
                    .map_err(|_| ProgramConsensusError::Intent(IntentError::InvalidAssetCall))?;
                if xpq_pool {
                    if shielded.xpq_fee_payment.is_some() {
                        return Err(ProgramConsensusError::ValueMismatch);
                    }
                } else {
                    let fee_proof = shielded
                        .xpq_fee_payment
                        .as_deref()
                        .ok_or(ProgramConsensusError::ValueMismatch)?;
                    if fee_proof.actor != transaction.signer
                        || fee_proof.asset != crate::shielded::XPQ_SHIELDED_ASSET
                        || fee_proof.xpq_fee_payment.is_some()
                        || fee_proof.transparent_delta >= 0
                        || !fee_proof.transparent_inputs.is_empty()
                        || fee_proof.transparent_output.is_some()
                    {
                        return Err(ProgramConsensusError::ValueMismatch);
                    }
                    let fee_pool = ledger.shielded().clone();
                    let fee_public = fee_proof
                        .public_inputs()
                        .map_err(|_| ProgramConsensusError::ValueMismatch)?;
                    let fee_anchor = fee_pool
                        .anchor()
                        .map_err(|_| ProgramConsensusError::ValueMismatch)?;
                    if fee_public.iter().any(|action| action.anchor != fee_anchor) {
                        return Err(ProgramConsensusError::ValueMismatch);
                    }
                    fee_proof
                        .verify_proof(key)
                        .map_err(|_| ProgramConsensusError::ValueMismatch)?;
                }
                vm_quote.created_state_weight =
                    crate::program::program_created_state_weight_with_ledger(
                        &transaction,
                        chain,
                        ledger,
                        applications,
                    )?;
                0
            }
            #[cfg(not(feature = "shielded"))]
            {
                let _ = shielded;
                return Err(ProgramConsensusError::Intent(IntentError::InvalidAssetCall));
            }
        }
        _ => 0,
    };
    let created_state_weight = if matches!(
        crate::program::system::script::execute::decode_program(&transaction.call),
        Ok(
            crate::program::system::script::execute::DecodedProgramCall::XpqTransfer
                | crate::program::system::script::execute::DecodedProgramCall::Vm(_)
        )
    ) {
        vm_quote.created_state_weight
    } else if matches!(
        crate::program::system::script::execute::decode_program(&transaction.call),
        Ok(crate::program::system::script::execute::DecodedProgramCall::Shielded(_))
    ) {
        vm_quote.created_state_weight
    } else {
        let extensions = state
            .extension_state()
            .ok_or(ProgramConsensusError::Intent(IntentError::InvalidAssetCall))?;
        crate::program::program_created_state_weight_with_applications(
            &transaction,
            chain,
            extensions,
            applications,
        )?
    };
    let (inputs, outputs) = transaction
        .payment
        .coin_parts()
        .ok_or(ProgramConsensusError::Intent(IntentError::InvalidAssetCall))?;
    let fee = transaction.payment.charges.miner_fee;
    let transition = StateTransitionWeight {
        created_coin_utxos: count_coin_outputs(outputs, fee)?
            .checked_add(vm_quote.created_coin_utxos)
            .ok_or_else(weight_overflow)?,
        consumed_coin_utxos: u64::try_from(inputs.len())
            .map_err(|_| weight_overflow())?
            .checked_add(vm_quote.consumed_coin_utxos)
            .ok_or_else(weight_overflow)?,
        created_state_weight,
    };
    let required_burn = ProtocolBurn::for_program_call(transition, transaction_size)?
        .total()?
        .checked_add(Zeno::from_zeno(vm_fuel))
        .ok_or(ProgramConsensusError::ZenoOverflow)?;
    if let Ok(crate::program::system::script::execute::DecodedProgramCall::Shielded(ref shielded)) =
        crate::program::system::script::execute::decode_program(&transaction.call)
    {
        let funding = fee
            .checked_add(required_burn)
            .ok_or(ProgramConsensusError::ZenoOverflow)?
            .as_zeno();
        let ledger = state
            .ledger_state()
            .ok_or(ProgramConsensusError::Intent(IntentError::InvalidAssetCall))?;
        if shielded.asset == crate::shielded::XPQ_SHIELDED_ASSET {
            match (shielded.transparent_delta.cmp(&0), outputs.is_empty()) {
                (std::cmp::Ordering::Greater, _) => {
                    // Deposits pay fee and burn from their transparent XPQ inputs.
                    if outputs.iter().any(|output| {
                        output.output != crate::common::Owner::Program(transaction.signer)
                    }) {
                        return Err(ProgramConsensusError::RecipientMismatch);
                    }
                    shielded_delta = shielded.transparent_delta;
                }
                (std::cmp::Ordering::Less, false) => {
                    // An XPQ Unshield includes withdrawal value plus fee/burn
                    // in one pool delta and emits the withdrawal as coin output.
                    if !inputs.is_empty() {
                        return Err(ProgramConsensusError::ValueMismatch);
                    }
                    let withdrawal = outputs.iter().try_fold(0u64, |sum, output| {
                        sum.checked_add(output.amount.as_zeno())
                            .ok_or(ProgramConsensusError::ZenoOverflow)
                    })?;
                    let expected_delta = negative_zeno_delta(withdrawal)?
                        .checked_add(negative_zeno_delta(funding)?)
                        .ok_or(ProgramConsensusError::ZenoOverflow)?;
                    if outputs.len() != 1
                        || (enforce_fee_proof_amount
                            && shielded.transparent_delta != expected_delta)
                    {
                        return Err(ProgramConsensusError::ValueMismatch);
                    }
                    shielded_delta = shielded.transparent_delta;
                }
                (std::cmp::Ordering::Less, true) => {
                    // Private XPQ transfers fund their fee from the same pool.
                    if (enforce_fee_proof_amount
                        && shielded.transparent_delta != negative_zeno_delta(funding)?)
                        || (enforce_fee_proof_amount
                            && ledger.shielded().pool_balance().as_zeno() < funding)
                    {
                        return Err(ProgramConsensusError::ValueMismatch);
                    }
                    shielded_delta = negative_zeno_delta(funding)?;
                }
                (std::cmp::Ordering::Equal, _) => {
                    if enforce_fee_proof_amount {
                        return Err(ProgramConsensusError::ValueMismatch);
                    }
                }
            }
        } else {
            if !inputs.is_empty() || !outputs.is_empty() {
                return Err(ProgramConsensusError::ValueMismatch);
            }
            if enforce_fee_proof_amount && ledger.shielded().pool_balance().as_zeno() < funding {
                return Err(ProgramConsensusError::ValueMismatch);
            }
            shielded_delta = negative_zeno_delta(funding)?;
            let fee_proof = shielded
                .xpq_fee_payment
                .as_deref()
                .ok_or(ProgramConsensusError::ValueMismatch)?;
            if enforce_fee_proof_amount
                && fee_proof.transparent_delta != negative_zeno_delta(funding)?
            {
                return Err(ProgramConsensusError::ValueMismatch);
            }
        }
    }
    if !enforce_fee_proof_amount {
        return Ok(PreparedProgramInvocation {
            invocation: transaction,
            required_burn,
            shielded_delta,
            created_state_weight,
            height: current_height,
        });
    }
    let actual = validate_coin_inputs_with_shielded_delta(
        inputs,
        outputs,
        fee,
        transaction.signer,
        state,
        shielded_delta,
    )?;
    validate_exact_burn(actual, required_burn)?;
    Ok(PreparedProgramInvocation {
        invocation: transaction,
        required_burn,
        shielded_delta,
        created_state_weight,
        height: current_height,
    })
}

fn weight_overflow() -> ProgramConsensusError {
    ProgramConsensusError::Burn(crate::consensus::BurnError::WeightOverflow)
}

fn negative_zeno_delta(value: u64) -> Result<i128, ProgramConsensusError> {
    i128::from(value)
        .checked_neg()
        .ok_or(ProgramConsensusError::ZenoOverflow)
}
