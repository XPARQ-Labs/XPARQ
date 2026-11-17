//! Ledger-owned asset shares, accounting records, and rollback journal types.

use crate::{
    common::Owner,
    monetary::asset::{AssetContract, AssetShare, Share, Unit},
    state_map::StateMap,
};
use borsh::{BorshDeserialize, BorshSerialize};
use crypto::HASH_SIZE;
use std::sync::{Arc, Mutex};

pub use crate::monetary::asset::AssetRecord;

mod encoding;
mod index;
mod journal;
mod operations;
mod supply;

/// Kernel-owned asset state with immutable public inspection.
///
/// Raw authorization contexts and rollback are not application capabilities.
///
/// ```compile_fail
/// use kernel::ledger::utxo::ExecutionContext;
/// ```
///
/// ```compile_fail
/// use kernel::ledger::utxo::AssetState;
/// let _rollback = AssetState::rollback;
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, BorshSerialize)]

pub struct AssetState {
    // Writes detach only affected paths; tree shape is not canonical state.
    records: StateMap<AssetContract, AssetRecord>,

    shares: StateMap<Share, AssetShare>,
    #[borsh(skip)]
    by_owner: StateMap<Owner, StateMap<AssetContract, StateMap<Share, ()>>>,
    #[borsh(skip)]
    owner_asset_balances: StateMap<(Owner, AssetContract), Unit>,
    #[borsh(skip)]
    asset_roles: StateMap<Owner, StateMap<AssetContract, ()>>,
    #[borsh(skip)]
    supply_cache: SupplyAuditCache,
}

#[derive(Clone, Default)]
struct SupplyAuditCache(Arc<Mutex<Option<ValidatedAssetRoots>>>);
#[derive(Clone)]
struct ValidatedAssetRoots {
    records: StateMap<AssetContract, AssetRecord>,
    shares: StateMap<Share, AssetShare>,
    totals: StateMap<AssetContract, Unit>,
    dirty: StateMap<AssetContract, ()>,
}
/// The kernel must authenticate the caller and bind `commitment` to this call.
///
/// `actor` is the ledger principal whose authority is exercised by the call.
/// For a signature-policy action it is `Owner::Program(signer)`; for a VM action
/// it is `Owner::Program(program_id)`. The kernel, not call payload data, must
/// bind the actor to the authenticated execution path.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ExecutionContext {
    pub actor: Owner,
    pub commitment: [u8; HASH_SIZE],
}

#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]

pub struct AssetJournal {
    records: Vec<(AssetContract, Option<AssetRecord>)>,

    shares: Vec<(Share, Option<AssetShare>)>,
}

impl AssetState {
    /// Shield shares into the pool or create transparent shares by unshielding.
    /// The surrounding ledger staging makes this atomic.
    #[cfg(feature = "shielded")]
    pub(crate) fn settle_shielded(
        &mut self,
        asset: AssetContract,
        inputs: &[Share],
        output: Option<(Unit, crate::common::Owner)>,
        actor: crate::common::Owner,
        commitment: [u8; HASH_SIZE],
    ) -> Result<AssetJournal, crate::monetary::asset::AssetError> {
        use crate::monetary::asset::AssetError;
        let mut touched: std::collections::BTreeSet<Share> = inputs.iter().copied().collect();
        if output.is_some() {
            touched.insert(Share::derive(asset, commitment, 0));
        }
        let journal = AssetJournal {
            records: Vec::new(),
            shares: touched
                .iter()
                .map(|id| (*id, self.shares.get(id).copied()))
                .collect(),
        };
        if !self.records.contains_key(&asset) {
            return Err(AssetError::UnknownAsset);
        }
        if inputs.is_empty() && output.is_none() {
            return Ok(journal);
        }
        if inputs
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != inputs.len()
        {
            return Err(AssetError::InvalidProgram);
        }
        let mut total = Unit::ZERO;
        for id in inputs {
            let share = self.shares.get(id).ok_or(AssetError::UnknownObject)?;
            if share.asset != asset {
                return Err(AssetError::AssetMismatch);
            }
            if share.owner != actor {
                return Err(AssetError::Unauthorized);
            }
            total = total
                .checked_add(share.amount)
                .ok_or(AssetError::BalanceOverflow)?;
        }
        if let Some((amount, _)) = output {
            if !inputs.is_empty() || total != Unit::ZERO || amount.is_zero() {
                return Err(AssetError::InvalidAmount);
            }
            let id = Share::derive(asset, commitment, 0);
            if self.shares.contains_key(&id) {
                return Err(AssetError::ShareAlreadyExists);
            }
        } else if inputs.is_empty() || total.is_zero() {
            return Err(AssetError::InvalidAmount);
        }
        for id in inputs {
            self.remove_share(id);
        }
        if let Some((amount, owner)) = output {
            self.put_share(
                Share::derive(asset, commitment, 0),
                AssetShare::new(asset, amount, owner),
            );
        }
        Ok(journal)
    }
}

#[cfg(test)]
mod tests;
