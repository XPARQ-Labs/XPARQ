//! Protocol application set installed by the runtime.

use kernel::{
    common::Owner,
    crypto::ProgramId,
    ledger::StateError,
    monetary::coin::CoinShare,
    program::{
        application::{ApplicationExecutor, AssetHost},
        system::{
            asset_program::{asset::AssetError, type_::AssetCall},
            coin_program::{CoinHost, TransferError},
        },
    },
};

#[derive(Debug, Clone, Copy, Default)]
pub struct SystemApplications;

impl ApplicationExecutor for SystemApplications {
    fn execute_coin(
        &self,
        host: &mut dyn CoinHost<Error = StateError>,
        inputs: &[CoinShare],
        outputs: &[(Owner, u64)],
        miner: ProgramId,
        miner_fee: u64,
    ) -> Result<(), TransferError<StateError>> {
        crate::monetary::execute_transfer(host, inputs, outputs, miner, miner_fee)
    }

    fn execute_coin_with_shielded_delta(
        &self,
        host: &mut dyn CoinHost<Error = StateError>,
        inputs: &[CoinShare],
        outputs: &[(Owner, u64)],
        miner: ProgramId,
        miner_fee: u64,
        shielded_delta: i128,
    ) -> Result<(), TransferError<StateError>> {
        crate::monetary::execute_transfer_with_shielded_delta(
            host,
            inputs,
            outputs,
            miner,
            miner_fee,
            shielded_delta,
        )
    }

    fn execute_asset(&self, call: &AssetCall, host: &mut dyn AssetHost) -> Result<(), AssetError> {
        crate::monetary::execute_asset(call, host)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct MockCoinHost {
        inputs: BTreeMap<CoinShare, u64>,
        burned: Option<u64>,
    }

    impl CoinHost for MockCoinHost {
        type Error = StateError;

        fn input_amount(&self, id: &CoinShare) -> Result<u64, Self::Error> {
            self.inputs
                .get(id)
                .copied()
                .ok_or(StateError::InvalidTransition)
        }

        fn consume(&mut self, _: CoinShare) -> Result<(), Self::Error> {
            Ok(())
        }

        fn create(&mut self, _: u32, _: Owner, _: u64) -> Result<(), Self::Error> {
            Ok(())
        }

        fn burn(&mut self, amount: u64) -> Result<(), Self::Error> {
            self.burned = Some(amount);
            Ok(())
        }
    }

    #[test]
    fn runtime_executor_accepts_shielded_value_deltas() {
        let input = CoinShare::from_output(&[1; 32], 0);
        let mut host = MockCoinHost::default();
        host.inputs.insert(input, 115);

        SystemApplications
            .execute_coin_with_shielded_delta(&mut host, &[input], &[], ProgramId([2; 32]), 5, 100)
            .unwrap();

        assert_eq!(host.burned, Some(10));
    }
}
