//! Staged block execution, commitment previews, and canonical commit.

use super::accounting::{coin_utxo_total, expected_coin_burn, validate_block_accounting};
use super::{Ledger, LedgerError};
use crate::{
    blockchain::{Block, Chain},
    common::Owner,
    consensus::{
        ApplyBlockState, MAX_LIVE_COIN_SUPPLY, ValidatedBlock, expected_capped_emission,
        validate_deploy, validate_emission,
    },
    ledger::{CoinRollbackJournal, CoinUtxo, LedgerState, StateError, StateRollbackJournal},
    monetary::coin::Zeno,
};
use crypto::StateRoot;

pub(super) struct ExecutedBlock {
    pub(super) state: LedgerState,

    pub(super) journals: Vec<StateRollbackJournal>,

    pub(super) state_root: StateRoot,

    pub(super) block_weight: u32,

    pub(super) chain_context: crate::common::ChainContext,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]

pub(super) enum BlockTransitionPoint {
    EmissionCreated,

    BeforeAccountingCheck,
}

impl Ledger {
    /// Fill all execution commitments before mining a block template.
    pub fn prepare_block_commitments(&self, block: &mut Block) -> Result<(), LedgerError> {
        let executed = self.execute_block(block)?;
        block.set_state_root(executed.state_root);
        block.set_block_weight(executed.block_weight);
        block.header.next_coin_id = executed.state.utxos.next_coin_id();
        block.header.next_asset_share_id = executed.state.extensions.assets.next_share_id();
        Ok(())
    }

    /// Bind explicit sequence references to a verified canonical ancestor.
    /// Inputs allocated after that ancestor cannot be reinterpreted after a reorg.
    pub fn validate_operation_anchor(
        &self,
        operation: &crate::operation::BlockOperation,
    ) -> Result<(), LedgerError> {
        use crate::operation::BlockOperation;
        use crate::program::system::{
            asset_program::type_::AssetCall,
            script::execute::{DecodedProgramCall, decode_program},
        };
        let payment = match operation {
            BlockOperation::ProgramCall(tx) => &tx.payment,
            BlockOperation::DeployProgram(tx) => &tx.payment,
        };
        let anchor = self
            .chain
            .header_by_hash(&payment.anchor)
            .ok_or(LedgerError::InvalidInputAnchor)?;
        if payment
            .inputs
            .iter()
            .any(|id| id.sequence() == 0 || id.sequence() >= anchor.next_coin_id)
        {
            return Err(LedgerError::InvalidInputAnchor);
        }
        if let BlockOperation::ProgramCall(tx) = operation {
            let decoded = decode_program(&tx.call).map_err(|_| LedgerError::InvalidInputAnchor)?;
            let asset_inputs = match &decoded {
                DecodedProgramCall::Asset(AssetCall::Transfer(call)) => {
                    Some(call.inputs.as_slice())
                }
                DecodedProgramCall::Asset(AssetCall::Burn(call)) => Some(call.inputs.as_slice()),
                _ => None,
            };
            if asset_inputs.is_some_and(|inputs| {
                inputs
                    .iter()
                    .any(|id| id.sequence() == 0 || id.sequence() >= anchor.next_asset_share_id)
            }) {
                return Err(LedgerError::InvalidInputAnchor);
            }
        }
        Ok(())
    }

    pub fn preview_block_state_root(&self, block: &Block) -> Result<StateRoot, LedgerError> {
        self.preview_block_commitments(block).map(|(root, _)| root)
    }

    pub fn preview_block_commitments(
        &self,

        block: &Block,
    ) -> Result<(StateRoot, u32), LedgerError> {
        let executed = self.execute_block(block)?;

        Ok((executed.state_root, executed.block_weight))
    }

    pub(super) fn execute_block(&self, block: &Block) -> Result<ExecutedBlock, LedgerError> {
        self.execute_block_with_checkpoint(block, |_, _| Ok(()))
    }

    pub(super) fn execute_block_with_checkpoint(
        &self,

        block: &Block,

        mut checkpoint: impl FnMut(BlockTransitionPoint, &mut LedgerState) -> Result<(), LedgerError>,
    ) -> Result<ExecutedBlock, LedgerError> {
        self.chain.validate_next_block(block)?;

        match self.chain.tip_height() {
            Some(height) => {
                let tip = self.chain.block(&height).ok_or(LedgerError::EmptyChain)?;

                if self.state_root()? != tip.state_root() {
                    return Err(LedgerError::InvalidPriorStateRoot);
                }
            }

            None if self.state_root()? != StateRoot::ZERO => {
                return Err(LedgerError::InvalidPriorStateRoot);
            }

            None => {}
        }

        let mut state = self.state.clone();

        let coin_supply_before = coin_utxo_total(&state)?;
        if state.coin.supply() != Some(coin_supply_before) {
            return Err(LedgerError::CoinSupplyMismatch);
        }
        if coin_supply_before > MAX_LIVE_COIN_SUPPLY {
            return Err(LedgerError::LiveSupplyCapExceeded);
        }

        let mut validated_subsidy = Zeno::ZERO;

        let mut journals = Vec::new();

        let block_weight =
            u32::try_from(block.weight()?).map_err(|_| LedgerError::InvalidBlockWeight)?;

        let height = block.height();

        let chain_context = match self.chain_context {
            Some(context) => context,

            None if block.is_genesis() => {
                crate::common::ChainContext::new(block.hash()?.into_bytes())
            }

            None => return Err(LedgerError::EmptyChain),
        };

        let (operation_burn, mut operation_journals) = self.apply_operations(
            &mut state,
            block.operations(),
            block.miner_program_id(),
            chain_context,
            height,
        )?;
        let mut expected_burns = operation_burn;
        journals.append(&mut operation_journals);

        // Operations are validated and applied first so their protocol burns
        // determine how much of the normal/FOTE subsidy fits under the cap.
        if !block.is_genesis() {
            let emission = validate_emission(block)?;
            let expected_subsidy = expected_capped_emission(
                height,
                block.operations(),
                coin_supply_before,
                operation_burn,
            )?;
            if emission.subsidy() != expected_subsidy {
                return Err(crate::consensus::EmissionError::InvalidSubsidy.into());
            }

            validated_subsidy = emission.subsidy();
            expected_burns = expected_burns
                .checked_add(emission.protocol_burn())
                .ok_or(LedgerError::SupplyOverflow)?;

            let mut created_coin_ids = Vec::new();
            let previous_next_coin_id = state.utxos.next_coin_id();
            if !emission.miner_emission().is_zero() {
                let id = state.utxos.create_coin(CoinUtxo {
                    amount: emission.miner_emission(),
                    owner: Owner::Program(emission.recipient()),
                })?;
                created_coin_ids.push(id);
            }

            checkpoint(BlockTransitionPoint::EmissionCreated, &mut state)?;

            state.coin.total_mined = state
                .coin
                .total_mined
                .checked_add(emission.subsidy())
                .ok_or(StateError::AmountOverflow)?;

            let mut coin = CoinRollbackJournal {
                previous_next_coin_id: Some(previous_next_coin_id),
                created_coin_ids,
                mined: emission.subsidy(),
                ..CoinRollbackJournal::default()
            };
            state.record_protocol_burn(emission.protocol_burn(), &mut coin)?;
            journals.push(StateRollbackJournal {
                coin: Some(coin),
                program: None,
                extension: None,
            });
        }

        checkpoint(BlockTransitionPoint::BeforeAccountingCheck, &mut state)?;

        validate_block_accounting(
            coin_supply_before,
            &state,
            validated_subsidy,
            expected_burns,
        )?;

        state.validate_supply_invariants()?;

        let state_root = state.application_state_root()?;

        Ok(ExecutedBlock {
            state,

            journals,

            state_root,

            block_weight,

            chain_context,
        })
    }

    fn apply_operations(
        &self,
        state: &mut LedgerState,
        operations: &[crate::operation::BlockOperation],
        miner: crypto::ProgramId,
        chain_context: crate::common::ChainContext,
        height: crate::common::Height,
    ) -> Result<(Zeno, Vec<StateRollbackJournal>), LedgerError> {
        let mut expected_burns = Zeno::ZERO;
        let mut journals = Vec::with_capacity(operations.len());
        for operation in operations {
            self.validate_operation_anchor(operation)?;
            match operation {
                crate::operation::BlockOperation::ProgramCall(tx) => {
                    let prepared =
                        crate::consensus::program_call::validate_program_call_with_applications(
                            (**tx).clone(),
                            chain_context,
                            height.0,
                            state,
                            self.applications.executor(),
                        )?;

                    let coin = &prepared.invocation.payment;

                    let burn = expected_coin_burn(state, coin)?;

                    expected_burns = expected_burns
                        .checked_add(burn)
                        .ok_or(LedgerError::SupplyOverflow)?;

                    journals.push(
                        state
                            .apply_prepared_program_call_in_staged_state(
                                prepared,
                                miner,
                                chain_context,
                                self.applications.executor(),
                            )
                            .map_err(|_| StateError::InvalidTransition)?,
                    );
                }

                crate::operation::BlockOperation::DeployProgram(signed) => {
                    let prepared =
                        validate_deploy((**signed).clone(), chain_context, height, state)?;
                    let burn = expected_coin_burn(state, &prepared.signed.payment)?;
                    expected_burns = expected_burns
                        .checked_add(burn)
                        .ok_or(LedgerError::SupplyOverflow)?;
                    journals.push(state.apply_prepared_deploy_in_staged_state(
                        prepared,
                        miner,
                        self.applications.executor(),
                    )?);
                }
            }
        }
        Ok((expected_burns, journals))
    }

    /// Calculate the exact subsidy for the next block after applying and
    /// validating its operations against the current state.
    pub fn expected_next_emission(
        &self,
        miner: crypto::ProgramId,
        operations: &[crate::operation::BlockOperation],
    ) -> Result<Zeno, LedgerError> {
        let height = crate::common::Height(
            self.tip_height()
                .map_or(0, |height| height.0.saturating_add(1)),
        );
        let supply = self
            .state
            .coin
            .supply()
            .ok_or(LedgerError::CoinSupplyMismatch)?;
        if supply > MAX_LIVE_COIN_SUPPLY {
            return Err(LedgerError::LiveSupplyCapExceeded);
        }
        let chain_context = self.chain_context.ok_or(LedgerError::EmptyChain)?;
        let mut staged = self.state.clone();
        let (operation_burn, _) =
            self.apply_operations(&mut staged, operations, miner, chain_context, height)?;
        expected_capped_emission(height, operations, supply, operation_burn).map_err(Into::into)
    }

    pub(super) fn apply_validated_block(
        &mut self,
        validated: ValidatedBlock,
    ) -> Result<(), LedgerError> {
        let block = validated.block();

        let height = block.height();

        let executed = self.execute_block(block)?;

        if executed.block_weight != block.block_weight() {
            return Err(LedgerError::InvalidBlockWeight);
        }

        if block.state_root() != executed.state_root {
            return Err(LedgerError::InvalidStateRoot);
        }

        if block.header.next_coin_id != executed.state.utxos.next_coin_id()
            || block.header.next_asset_share_id != executed.state.extensions.assets.next_share_id()
        {
            return Err(LedgerError::InvalidUtxoCounters);
        }

        // All fallible insertion checks precede mutation. Execution stays staged,
        // but committing one block no longer clones the entire chain history.
        self.chain.insert_block(block.clone())?;

        self.state = executed.state;

        self.chain_context = Some(executed.chain_context);

        self.journals.insert(height, executed.journals);

        Ok(())
    }
}

impl ApplyBlockState for Ledger {
    type Error = LedgerError;

    fn consensus_chain(&self) -> &Chain {
        &self.chain
    }

    fn commit_validated_block(&mut self, block: ValidatedBlock) -> Result<(), Self::Error> {
        self.apply_validated_block(block)
    }
}
