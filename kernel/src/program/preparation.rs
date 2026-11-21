//! Program invocation preparation and read-only state growth quotes.

use crate::ledger::utxo::ExecutionContext;
use crate::{
    common::{ChainContext, Owner},
    program::system::script::{
        execute::{DecodedProgramCall, decode_program},
        state::ExtensionState,
    },
};
use crypto::{HashDomain, canonical_bytes, domain};

/// Validated Program payment and execution context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedProgramInvocation {
    pub invocation: crate::program::AuthorizedProgramInvocation,
    pub required_burn: crate::monetary::coin::Zeno,
    pub(crate) shielded_delta: i128,
    pub created_state_weight: u64,
    pub(crate) height: u64,
}

/// Read-only state growth quote using the same execution preview as consensus.
pub fn program_created_state_weight(
    transaction: &crate::program::AuthorizedProgramInvocation,
    chain: ChainContext,
    extensions: &ExtensionState,
) -> Result<u64, crate::consensus::ProgramConsensusError> {
    program_created_state_weight_with_applications(
        transaction,
        chain,
        extensions,
        crate::program::application::Applications::default().executor(),
    )
}

pub fn program_created_state_weight_with_applications(
    transaction: &crate::program::AuthorizedProgramInvocation,
    chain: ChainContext,
    extensions: &ExtensionState,
    applications: &dyn crate::program::application::ApplicationExecutor,
) -> Result<u64, crate::consensus::ProgramConsensusError> {
    use crate::consensus::{BurnError, ProgramConsensusError as Error};
    transaction.validate_structure().map_err(Error::Intent)?;
    let call = match decode_program(&transaction.call)
        .map_err(|_| Error::Intent(crate::program::IntentError::InvalidAssetCall))?
    {
        DecodedProgramCall::XpqTransfer => return Ok(0),
        DecodedProgramCall::Vm(_) => return Ok(0),
        DecodedProgramCall::Shielded(_) => {
            return Err(Error::Intent(crate::program::IntentError::InvalidAssetCall));
        }
        DecodedProgramCall::Asset(call) => call,
    };
    let commitment = canonical_bytes(&(
        chain.genesis_hash,
        transaction.signer,
        &transaction.call,
        &transaction.payment,
    ))
    .map_err(|_| Error::Encoding)?;
    let context = ExecutionContext {
        actor: Owner::Program(transaction.signer),
        commitment: domain(HashDomain::AssetIntent, &commitment).into_bytes(),
    };
    let mut preview = extensions
        .assets
        .operation_view(&call, context)
        .map_err(|_| Error::Intent(crate::program::IntentError::InvalidAssetCall))?;
    let journal =
        crate::program::asset_host::execute_asset(applications, &mut preview, &call, context)
            .map_err(|_| Error::Intent(crate::program::IntentError::InvalidAssetCall))?;
    let delta = journal
        .canonical_delta(&preview)
        .map_err(|_| Error::Encoding)?;
    let created_state_weight =
        u64::try_from(delta.max(0)).map_err(|_| Error::Burn(BurnError::WeightOverflow))?;
    Ok(created_state_weight)
}

/// Read-only state growth quote using the canonical ledger view.
///
/// Unlike [`program_created_state_weight_with_applications`], this variant
/// has access to the shielded pool state and can quote shielded calls. For
/// ordinary transfers, VM calls, and asset calls it delegates to the existing
/// quote path so those semantics remain identical.
pub fn program_created_state_weight_with_ledger(
    transaction: &crate::program::AuthorizedProgramInvocation,
    chain: ChainContext,
    state: &crate::ledger::LedgerState,
    applications: &dyn crate::program::application::ApplicationExecutor,
) -> Result<u64, crate::consensus::ProgramConsensusError> {
    use crate::consensus::ProgramConsensusError as Error;

    transaction.validate_structure().map_err(Error::Intent)?;
    match decode_program(&transaction.call)
        .map_err(|_| Error::Intent(crate::program::IntentError::InvalidAssetCall))?
    {
        DecodedProgramCall::Shielded(ref shielded) => {
            #[cfg(feature = "shielded")]
            {
                use crate::shielded::{ShieldedPoolState, ShieldedTransaction, XPQ_SHIELDED_ASSET};

                fn apply_pool(
                    pool: &mut ShieldedPoolState,
                    transaction: &ShieldedTransaction,
                ) -> Result<(), Error> {
                    let public = transaction.public_inputs().map_err(|_| {
                        Error::Intent(crate::program::IntentError::InvalidAssetCall)
                    })?;
                    let anchor = pool.anchor().map_err(|_| {
                        Error::Intent(crate::program::IntentError::InvalidAssetCall)
                    })?;
                    if public.iter().any(|action| action.anchor != anchor) {
                        return Err(Error::Intent(crate::program::IntentError::InvalidAssetCall));
                    }
                    pool.apply_verified(transaction)
                        .map(|_| ())
                        .map_err(|_| Error::Intent(crate::program::IntentError::InvalidAssetCall))
                }

                let before = state.canonical_encoded_len().map_err(|_| Error::Encoding)?;
                let mut preview = state.clone();
                if shielded.asset == XPQ_SHIELDED_ASSET {
                    if shielded.xpq_fee_payment.is_some() {
                        return Err(Error::Intent(crate::program::IntentError::InvalidAssetCall));
                    }
                    apply_pool(&mut preview.shielded, shielded)?;
                } else {
                    let pool = preview.shielded_assets.entry(shielded.asset).or_default();
                    apply_pool(pool, shielded)?;
                    let commitment = crate::program::program_invocation_commitment(
                        transaction.signer,
                        &transaction.call,
                        &transaction.payment,
                        chain,
                    )
                    .map_err(Error::Intent)?;
                    preview
                        .extensions
                        .assets
                        .settle_shielded(
                            shielded.asset,
                            &shielded.transparent_inputs,
                            shielded.transparent_output,
                            Owner::Program(transaction.signer),
                            commitment.into_bytes(),
                        )
                        .map_err(|_| {
                            Error::Intent(crate::program::IntentError::InvalidAssetCall)
                        })?;
                    let fee = shielded.xpq_fee_payment.as_deref().ok_or_else(|| {
                        Error::Intent(crate::program::IntentError::InvalidAssetCall)
                    })?;
                    apply_pool(&mut preview.shielded, fee)?;
                }
                let after = preview
                    .canonical_encoded_len()
                    .map_err(|_| Error::Encoding)?;
                Ok(after.saturating_sub(before))
            }
            #[cfg(not(feature = "shielded"))]
            {
                let _ = shielded;
                Err(Error::Intent(crate::program::IntentError::InvalidAssetCall))
            }
        }
        _ => program_created_state_weight_with_applications(
            transaction,
            chain,
            &state.extensions,
            applications,
        ),
    }
}

#[cfg(test)]
mod tests;
