//! Unified monetary system-program implementation on restricted kernel hosts.
pub use kernel::program::system::monetary::*;
use kernel::{
    common::Owner,
    monetary::coin::CoinShare,
    program::{
        application::AssetHost,
        system::{
            asset_program::{asset, type_},
            coin_program::{CoinHost, TransferError},
        },
    },
};
/// Execute a validated transfer, including funding for other Program calls.
/// The host must validate authorization and provide atomic commit/rollback.
pub fn execute_transfer<H: CoinHost + ?Sized>(
    host: &mut H,
    inputs: &[CoinShare],
    outputs: &[(Owner, u64)],
    miner: kernel::crypto::ProgramId,
    miner_fee: u64,
) -> Result<(), TransferError<H::Error>> {
    execute_transfer_with_shielded_delta(host, inputs, outputs, miner, miner_fee, 0)
}

/// Execute a coin transfer whose balance also crosses the shielded pool
/// boundary. Positive deltas move transparent XPQ into the pool; negative
/// deltas move XPQ from the pool into transparent accounting.
pub fn execute_transfer_with_shielded_delta<H: CoinHost + ?Sized>(
    host: &mut H,
    inputs: &[CoinShare],
    outputs: &[(Owner, u64)],
    miner: kernel::crypto::ProgramId,
    miner_fee: u64,
    shielded_delta: i128,
) -> Result<(), TransferError<H::Error>> {
    let mut input_total = 0u64;
    for id in inputs {
        input_total = input_total
            .checked_add(host.input_amount(id).map_err(TransferError::Host)?)
            .ok_or(TransferError::AmountOverflow)?;
    }
    let output_total = outputs.iter().try_fold(0u64, |sum, (_, amount)| {
        sum.checked_add(*amount)
            .ok_or(TransferError::AmountOverflow)
    })?;
    let (unshielded, shielded) = if shielded_delta < 0 {
        (
            u64::try_from(shielded_delta.unsigned_abs())
                .map_err(|_| TransferError::AmountOverflow)?,
            0,
        )
    } else {
        (
            0,
            u64::try_from(shielded_delta).map_err(|_| TransferError::AmountOverflow)?,
        )
    };
    let burn = input_total
        .checked_add(unshielded)
        .and_then(|remaining| remaining.checked_sub(output_total))
        .and_then(|remaining| remaining.checked_sub(miner_fee))
        .and_then(|remaining| remaining.checked_sub(shielded))
        .ok_or(TransferError::InvalidBalance)?;
    for id in inputs {
        host.consume(*id).map_err(TransferError::Host)?;
    }
    for (index, (owner, amount)) in outputs.iter().enumerate() {
        host.create(
            u32::try_from(index).map_err(|_| TransferError::OutputIndexOverflow)?,
            *owner,
            *amount,
        )
        .map_err(TransferError::Host)?;
    }
    if miner_fee != 0 {
        host.create(
            u32::try_from(outputs.len()).map_err(|_| TransferError::OutputIndexOverflow)?,
            Owner::Program(miner),
            miner_fee,
        )
        .map_err(TransferError::Host)?;
    }
    host.burn(burn).map_err(TransferError::Host)
}

pub fn execute_asset(
    call: &type_::AssetCall,
    host: &mut dyn AssetHost,
) -> Result<(), asset::AssetError> {
    use type_::AssetCall;
    match call {
        AssetCall::Register(call) => host.register(call),
        AssetCall::Mint(call) => host.mint(call),
        AssetCall::Transfer(call) => host.transfer(call),
        AssetCall::Burn(call) => host.burn(call),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct MockCoinHost {
        inputs: BTreeMap<CoinShare, u64>,
        consumed: Vec<CoinShare>,
        created: Vec<(u32, Owner, u64)>,
        burned: Option<u64>,
    }

    impl CoinHost for MockCoinHost {
        type Error = ();

        fn input_amount(&self, id: &CoinShare) -> Result<u64, Self::Error> {
            self.inputs.get(id).copied().ok_or(())
        }

        fn consume(&mut self, id: CoinShare) -> Result<(), Self::Error> {
            self.consumed.push(id);
            Ok(())
        }

        fn create(&mut self, index: u32, owner: Owner, amount: u64) -> Result<(), Self::Error> {
            self.created.push((index, owner, amount));
            Ok(())
        }

        fn burn(&mut self, amount: u64) -> Result<(), Self::Error> {
            self.burned = Some(amount);
            Ok(())
        }
    }

    fn input(id: u8, amount: u64) -> (CoinShare, u64) {
        (CoinShare::from_output(&[id; 32], 0), amount)
    }

    #[test]
    fn shield_deposit_deducts_pool_credit_before_calculating_burn() {
        let (coin, amount) = input(1, 1_120);
        let mut host = MockCoinHost::default();
        host.inputs.insert(coin, amount);

        execute_transfer_with_shielded_delta(
            &mut host,
            &[coin],
            &[(Owner::Program(kernel::crypto::ProgramId([2; 32])), 1_000)],
            kernel::crypto::ProgramId([3; 32]),
            10,
            100,
        )
        .unwrap();

        assert_eq!(host.consumed, vec![coin]);
        assert_eq!(host.created[0].2, 1_000);
        assert_eq!(host.created[1].2, 10);
        assert_eq!(host.burned, Some(10));
    }

    #[test]
    fn unshield_withdrawal_adds_pool_debit_to_coin_funding() {
        let mut host = MockCoinHost::default();

        execute_transfer_with_shielded_delta(
            &mut host,
            &[],
            &[(Owner::Program(kernel::crypto::ProgramId([2; 32])), 100)],
            kernel::crypto::ProgramId([3; 32]),
            5,
            -110,
        )
        .unwrap();

        assert_eq!(host.created[0].2, 100);
        assert_eq!(host.created[1].2, 5);
        assert_eq!(host.burned, Some(5));
    }

    #[test]
    fn private_pool_fee_delta_covers_fee_and_protocol_burn() {
        let mut host = MockCoinHost::default();

        execute_transfer_with_shielded_delta(
            &mut host,
            &[],
            &[],
            kernel::crypto::ProgramId([3; 32]),
            3,
            -10,
        )
        .unwrap();

        assert_eq!(host.created[0].2, 3);
        assert_eq!(host.burned, Some(7));
    }

    #[test]
    fn zero_shielded_delta_preserves_transparent_transfer_accounting() {
        let (coin, amount) = input(4, 20);
        let mut host = MockCoinHost::default();
        host.inputs.insert(coin, amount);

        execute_transfer_with_shielded_delta(
            &mut host,
            &[coin],
            &[(Owner::Program(kernel::crypto::ProgramId([2; 32])), 15)],
            kernel::crypto::ProgramId([3; 32]),
            3,
            0,
        )
        .unwrap();

        assert_eq!(host.burned, Some(2));
    }
}
