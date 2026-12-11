//! Journal validation and rollback of coin, program, and asset state.

use crate::ledger::{CoinRollbackJournal, LedgerState, StateError, StateRollbackJournal};

impl LedgerState {
    pub(crate) fn rollback_state(
        &mut self,

        journal: StateRollbackJournal,
    ) -> Result<(), StateError> {
        let mut staged = self.clone();

        if let Some(program) = journal.program {
            crate::program::rollback_program(&mut staged.programs, program)
                .map_err(|_| StateError::InvalidTransition)?;
        }

        if let Some(extension) = journal.extension {
            staged.extensions.assets.rollback(extension);
        }
        if let Some(coin) = journal.coin {
            staged.rollback_coin(coin)?;
        }

        *self = staged;

        Ok(())
    }

    pub(crate) fn rollback_coin(&mut self, journal: CoinRollbackJournal) -> Result<(), StateError> {
        let mut staged = self.clone();
        staged.rollback_coin_in_place(journal)?;
        *self = staged;
        Ok(())
    }

    fn rollback_coin_in_place(&mut self, journal: CoinRollbackJournal) -> Result<(), StateError> {
        let total_mined = self
            .coin
            .total_mined
            .checked_sub(journal.mined)
            .ok_or(StateError::AmountOverflow)?;

        let total_burned = self
            .coin
            .total_burned
            .checked_sub(journal.burned)
            .ok_or(StateError::BurnUnderflow)?;

        let mut created = std::collections::BTreeSet::new();

        for id in &journal.created_coin_ids {
            if !created.insert(*id) || self.utxos.coin(id).is_none() {
                return Err(StateError::InvalidTransition);
            }
        }

        match journal.previous_next_coin_id {
            Some(previous)
                if previous != 0
                    && previous <= self.utxos.next_coin_id()
                    && journal
                        .created_coin_ids
                        .iter()
                        .all(|id| id.sequence() >= previous)
                    && self
                        .utxos
                        .coin_ids_from(previous)
                        .all(|id| created.contains(&id))
                    && journal
                        .consumed_coins
                        .iter()
                        .all(|(id, _)| id.sequence() < previous) => {}
            None if created.is_empty() => {}
            _ => return Err(StateError::InvalidTransition),
        }

        let mut consumed = std::collections::BTreeSet::new();

        for (id, _) in &journal.consumed_coins {
            if !consumed.insert(*id) || (self.utxos.coin(id).is_some() && !created.contains(id)) {
                return Err(StateError::InvalidTransition);
            }
        }

        self.coin.total_mined = total_mined;

        self.coin.total_burned = total_burned;

        for id in journal.created_coin_ids {
            self.utxos.consume_coin(&id)?;
        }

        for (id, coin) in journal.consumed_coins {
            self.utxos.insert_coin(id, coin)?;
        }

        if let Some(previous) = journal.previous_next_coin_id {
            self.utxos.restore_next_coin_id(previous)?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod sequence_tests {
    use super::*;
    use crate::{common::Owner, ledger::CoinUtxo, monetary::coin::Zeno};

    fn coin(amount: u64) -> CoinUtxo {
        CoinUtxo {
            owner: Owner::Program(crypto::ProgramId::ZERO),
            amount: Zeno::from_zeno(amount),
        }
    }

    #[test]
    fn rollback_restores_allocator_even_when_an_intermediate_output_was_spent() {
        let mut original = LedgerState::default();
        let input = original.utxos.create_coin(coin(10)).unwrap();
        let mut staged = original.clone();
        let previous = staged.utxos.next_coin_id();
        let consumed = staged.utxos.consume_coin(&input).unwrap();
        let intermediate = staged.utxos.create_coin(coin(10)).unwrap();
        staged.utxos.consume_coin(&intermediate).unwrap();
        let output = staged.utxos.create_coin(coin(10)).unwrap();
        let journal = CoinRollbackJournal {
            previous_next_coin_id: Some(previous),
            consumed_coins: vec![(input, consumed)],
            created_coin_ids: vec![output],
            ..CoinRollbackJournal::default()
        };
        let encoded = borsh::to_vec(&journal).unwrap();
        let journal: CoinRollbackJournal = borsh::from_slice(&encoded).unwrap();
        staged.rollback_coin(journal).unwrap();
        assert_eq!(staged, original);
        assert_eq!(
            staged.utxos.create_coin(coin(1)).unwrap().sequence(),
            previous
        );
    }

    #[test]
    fn counter_rewind_cannot_leave_later_live_outputs_or_restore_new_outputs() {
        let mut state = LedgerState::default();
        let first = state.utxos.create_coin(coin(1)).unwrap();
        let second = state.utxos.create_coin(coin(1)).unwrap();
        let original = state.clone();
        let missing_output = CoinRollbackJournal {
            previous_next_coin_id: Some(1),
            created_coin_ids: vec![first],
            ..CoinRollbackJournal::default()
        };
        assert_eq!(
            state.rollback_coin(missing_output),
            Err(StateError::InvalidTransition)
        );
        assert_eq!(state, original);

        let new_output = CoinRollbackJournal {
            previous_next_coin_id: Some(2),
            created_coin_ids: vec![second],
            consumed_coins: vec![(second, coin(1))],
            ..CoinRollbackJournal::default()
        };
        assert_eq!(
            state.rollback_coin(new_output),
            Err(StateError::InvalidTransition)
        );
        assert_eq!(state, original);
    }
}
