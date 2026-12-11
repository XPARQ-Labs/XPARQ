use borsh::{BorshDeserialize, BorshSerialize};
use crypto::{HASH_SIZE, Hash, HashParseError, ProgramId};
use std::{
    fmt,
    ops::{Add, Sub},
    str::FromStr,
};

pub const DECIMALS: u8 = 8;

#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    BorshSerialize,
    BorshDeserialize,
)]
pub struct Zeno(u64);

impl Zeno {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);

    pub const fn from_zeno(zeno: u64) -> Self {
        Self(zeno)
    }

    pub const fn as_zeno(self) -> u64 {
        self.0
    }

    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        match self.0.checked_add(rhs.0) {
            Some(zeno) => Some(Self(zeno)),
            None => None,
        }
    }

    pub const fn checked_sub(self, rhs: Self) -> Option<Self> {
        match self.0.checked_sub(rhs.0) {
            Some(zeno) => Some(Self(zeno)),
            None => None,
        }
    }
}

/// Signed temporary total of coin amounts used for accounting checks.
///
/// Individual coins and stored balances remain [`Zeno`] values and cannot be
/// negative. A negative `CoinSum` represents a temporary deficit, such as
/// inputs being smaller than outputs. Transaction totals are bounded by
/// [`crate::program::vm_app::MAX_ACTIONS`], so their sums fit in `i128`.
/// These helpers and operators use ordinary `i128` arithmetic; callers that
/// compose arbitrary totals must keep every intermediate result representable.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct CoinSum(i128);

impl CoinSum {
    /// Zero.
    pub const ZERO: Self = Self(0);

    /// Whether the total is exactly zero.
    pub const fn is_balanced(self) -> bool {
        self.0 == 0
    }

    /// The raw signed total.
    pub const fn raw(self) -> i128 {
        self.0
    }

    /// Sum coin amounts into a signed total.
    #[allow(clippy::arithmetic_side_effects)] // bounded transaction totals fit in i128
    pub fn sum(amounts: impl IntoIterator<Item = Zeno>) -> Self {
        amounts
            .into_iter()
            .fold(Self::ZERO, |total, amount| total + amount)
    }

    /// `self - other`.
    #[allow(clippy::arithmetic_side_effects)] // caller keeps intermediate totals in range
    #[must_use]
    pub const fn minus_sum(self, other: Self) -> Self {
        Self(self.0 - other.0)
    }

    /// `self - amount`.
    #[allow(clippy::arithmetic_side_effects)] // caller keeps intermediate totals in range
    #[must_use]
    pub fn minus(self, amount: Zeno) -> Self {
        self - amount
    }

    /// `self + amount`.
    #[allow(clippy::arithmetic_side_effects)] // caller keeps intermediate totals in range
    #[must_use]
    pub fn plus(self, amount: Zeno) -> Self {
        self + amount
    }

    /// Converts to `i64` when representable.
    pub fn to_i64(self) -> Option<i64> {
        i64::try_from(self.0).ok()
    }
}

#[allow(clippy::arithmetic_side_effects)] // see CoinSum's type-level documentation
impl Add<Zeno> for CoinSum {
    type Output = Self;

    fn add(self, rhs: Zeno) -> Self {
        Self(self.0 + i128::from(rhs.0))
    }
}

#[allow(clippy::arithmetic_side_effects)] // see CoinSum's type-level documentation
impl Sub<Zeno> for CoinSum {
    type Output = Self;

    fn sub(self, rhs: Zeno) -> Self {
        Self(self.0 - i128::from(rhs.0))
    }
}

/// Global identity of the native XPQ contract.
///
/// Unlike asset contracts, this contract is unique and protocol-defined.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, BorshSerialize, BorshDeserialize,
)]
pub struct CoinContract(Hash);

impl CoinContract {
    pub const SIZE: usize = HASH_SIZE;

    pub const fn derive() -> Self {
        Self(Hash::from_bytes([0; HASH_SIZE]))
    }

    pub const fn from_hash(hash: Hash) -> Self {
        Self(hash)
    }

    pub const fn from_bytes(bytes: [u8; HASH_SIZE]) -> Self {
        Self(Hash::from_bytes(bytes))
    }

    pub const fn as_hash(&self) -> &Hash {
        &self.0
    }

    pub const fn into_hash(self) -> Hash {
        self.0
    }

    pub const fn as_bytes(&self) -> &[u8; HASH_SIZE] {
        self.0.as_bytes()
    }

    pub const fn into_bytes(self) -> [u8; HASH_SIZE] {
        self.0.into_bytes()
    }
}

impl From<Hash> for CoinContract {
    fn from(hash: Hash) -> Self {
        Self(hash)
    }
}

impl From<CoinContract> for Hash {
    fn from(contract: CoinContract) -> Self {
        contract.0
    }
}

impl fmt::Display for CoinContract {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        crypto::hash::format("", &self.0, formatter)
    }
}

impl FromStr for CoinContract {
    type Err = HashParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        crypto::hash::parse("", value).map(Self)
    }
}

/// Sequential identifier of one XPQ UTXO in the canonical coin namespace.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, BorshSerialize, BorshDeserialize,
)]
pub struct CoinShare(u64);

impl CoinShare {
    pub const SIZE: usize = 8;
    pub const ZENO_PER_COIN: u64 = 10u64.pow(DECIMALS as u32);

    pub const fn new(sequence: u64) -> Self {
        Self(sequence)
    }

    pub const fn from_sequence(sequence: u64) -> Self {
        Self(sequence)
    }

    pub const fn sequence(self) -> u64 {
        self.0
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }

    pub const fn from_bytes(bytes: [u8; Self::SIZE]) -> Self {
        Self(u64::from_le_bytes(bytes))
    }

    pub const fn into_bytes(self) -> [u8; Self::SIZE] {
        self.0.to_le_bytes()
    }

    pub const fn to_le_bytes(self) -> [u8; Self::SIZE] {
        self.0.to_le_bytes()
    }
}

impl fmt::Display for CoinShare {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl FromStr for CoinShare {
    type Err = CoinShareParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.is_empty()
            || (value.len() > 1 && value.starts_with('0'))
            || !value.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(CoinShareParseError);
        }
        value
            .parse::<u64>()
            .map(Self)
            .map_err(|_| CoinShareParseError)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoinShareParseError;

impl fmt::Display for CoinShareParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("coin share ID must be a canonical decimal u64")
    }
}

impl std::error::Error for CoinShareParseError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coin_contract_is_32_bytes() {
        let contract = CoinContract::derive();

        assert_eq!(contract.as_bytes().len(), HASH_SIZE);
        assert_eq!(contract.into_bytes(), [0; HASH_SIZE]);
        assert_eq!(contract.to_string().len(), HASH_SIZE * 2);
        assert_eq!(contract.to_string(), "0".repeat(HASH_SIZE * 2));
    }

    #[test]
    fn coin_share_has_eight_byte_encoding_and_canonical_decimal_text() {
        for sequence in [0, 1, 255, u64::MAX] {
            let share = CoinShare::from_sequence(sequence);
            assert_eq!(share.to_string(), sequence.to_string());
            assert_eq!(share.to_string().parse::<CoinShare>(), Ok(share));
            assert_eq!(share.sequence(), sequence);
            assert_eq!(CoinShare::from_bytes(share.into_bytes()), share);
            assert_eq!(
                crypto::canonical_bytes(&share).unwrap(),
                sequence.to_le_bytes()
            );
        }
        assert_eq!(core::mem::size_of::<CoinShare>(), 8);
        for value in [
            "",
            "00",
            "01",
            "+1",
            "-1",
            " 1",
            "1 ",
            "0x1",
            "١",
            "18446744073709551616",
        ] {
            assert!(value.parse::<CoinShare>().is_err(), "accepted {value:?}");
        }
        assert!(crypto::canonical_decode::<CoinShare>(&[0xab; 32]).is_err());
    }
}

#[cfg(test)]
mod sum_tests {
    use super::*;

    fn coin(raw: u64) -> Zeno {
        Zeno::from_zeno(raw)
    }

    #[test]
    fn coin_sum_can_be_negative_and_balanced() {
        let deficit = CoinSum::ZERO - coin(7);
        assert_eq!(deficit.raw(), -7);
        assert_eq!(deficit.to_i64(), Some(-7));
        assert!(!deficit.is_balanced());

        let balanced = deficit + coin(7);
        assert!(balanced.is_balanced());
        assert_eq!(balanced, CoinSum::ZERO);
    }

    #[test]
    fn coin_sum_helpers_match_amount_operators() {
        let total = CoinSum::sum([coin(1), coin(2), coin(3)]);
        assert_eq!(total, CoinSum::ZERO + coin(1) + coin(2) + coin(3));
        assert_eq!(total.plus(coin(4)), total + coin(4));
        assert_eq!(total.minus(coin(6)), CoinSum::ZERO);
        assert_eq!(total.minus_sum(CoinSum::sum([coin(6)])), CoinSum::ZERO);
    }

    #[test]
    fn maximum_transaction_amounts_fit_in_coin_sum() {
        let total = CoinSum::sum([Zeno::from_zeno(u64::MAX); crate::program::vm_app::MAX_ACTIONS]);
        assert_eq!(
            total.raw(),
            i128::from(u64::MAX) * crate::program::vm_app::MAX_ACTIONS as i128
        );
        assert_eq!(total.minus_sum(total), CoinSum::ZERO);
        assert_eq!(total.to_i64(), None);
    }
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct CoinOutput {
    pub output: crate::common::Owner,
    pub amount: Zeno,
}

impl CoinOutput {
    pub const fn to_owner(recipient: crate::common::Owner, amount: Zeno) -> Self {
        Self {
            output: recipient,
            amount,
        }
    }
    pub const fn new(recipient: ProgramId, amount: Zeno) -> Self {
        Self {
            output: crate::common::Owner::Program(recipient),
            amount,
        }
    }
}
