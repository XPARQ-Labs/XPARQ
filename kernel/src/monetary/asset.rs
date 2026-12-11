use borsh::{BorshDeserialize, BorshSerialize};
use crypto::{HASH_SIZE, Hash, HashDomain, HashParseError, canonical_bytes, domain};

use crate::common::Owner;

use std::{
    collections::BTreeSet,
    error::Error,
    fmt,
    ops::{Add, Sub},
    str::FromStr,
};

pub const ASSET_NAME_MAX_LEN: usize = 64;
/// Default display precision for new assets. Stored amounts are always raw units.
pub const ASSET_DECIMALS: u8 = 0;
/// Largest precision whose power-of-ten scale fits in the `u64` unit type.
pub const MAX_ASSET_DECIMALS: u8 = 19;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssetError {
    InvalidAmount,
    InvalidProgram,
    AssetAlreadyExists,
    ShareAlreadyExists,
    ShareIdOverflow,
    UnknownAsset,
    UnknownObject,
    AssetMismatch,
    Unauthorized,
    InvalidMintNonce,
    SupplyOverflow,
    BalanceOverflow,
    Encoding,
}

impl fmt::Display for AssetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl Error for AssetError {}

/// Raw unit amount of one native asset.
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
/// Unsigned asset base units, capped at `u64::MAX`.
pub struct Unit(u64);

impl Unit {
    pub const ZERO: Self = Self(0);

    pub const fn from_units(units: u64) -> Self {
        Self(units)
    }

    pub const fn as_units(self) -> u64 {
        self.0
    }

    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        match self.0.checked_add(rhs.0) {
            Some(units) => Some(Self(units)),
            None => None,
        }
    }

    pub const fn checked_sub(self, rhs: Self) -> Option<Self> {
        match self.0.checked_sub(rhs.0) {
            Some(units) => Some(Self(units)),
            None => None,
        }
    }

    pub const fn saturating_add(self, rhs: Self) -> Self {
        Self(self.0.saturating_add(rhs.0))
    }

    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }
}

/// Signed temporary total of asset amounts used for accounting checks.
///
/// Individual asset shares and stored balances remain [`Unit`] values and
/// cannot be negative. A negative `AssetSum` represents a temporary deficit,
/// such as inputs being smaller than outputs. Transaction totals are bounded
/// by [`crate::program::vm_app::MAX_ACTIONS`], so their sums fit in `i128`.
/// These helpers and operators use ordinary `i128` arithmetic; callers that
/// compose arbitrary totals must keep every intermediate result representable.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct AssetSum(i128);

impl AssetSum {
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

    /// Sum asset amounts into a signed total.
    #[allow(clippy::arithmetic_side_effects)] // bounded transaction totals fit in i128
    pub fn sum(amounts: impl IntoIterator<Item = Unit>) -> Self {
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
    pub fn minus(self, amount: Unit) -> Self {
        self - amount
    }

    /// `self + amount`.
    #[allow(clippy::arithmetic_side_effects)] // caller keeps intermediate totals in range
    #[must_use]
    pub fn plus(self, amount: Unit) -> Self {
        self + amount
    }

    /// Converts to `i64` when representable.
    pub fn to_i64(self) -> Option<i64> {
        i64::try_from(self.0).ok()
    }
}

#[allow(clippy::arithmetic_side_effects)] // see AssetSum's type-level documentation
impl Add<Unit> for AssetSum {
    type Output = Self;

    fn add(self, rhs: Unit) -> Self {
        Self(self.0 + i128::from(rhs.0))
    }
}

#[allow(clippy::arithmetic_side_effects)] // see AssetSum's type-level documentation
impl Sub<Unit> for AssetSum {
    type Output = Self;

    fn sub(self, rhs: Unit) -> Self {
        Self(self.0 - i128::from(rhs.0))
    }
}

impl fmt::Display for Unit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// Immutable definition of one native asset.
///
/// The canonical Borsh encoding of this structure is committed
/// into the corresponding `Asset` identifier.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct Metadata {
    pub name: String,
    /// Permanent display precision, committed into the asset identifier.
    pub decimals: u8,
    pub max_supply: Unit,
    pub creator: Owner,
    pub mint_authority: Owner,
}

impl Metadata {
    pub fn new(
        name: String,
        max_supply: Unit,
        creator: Owner,
        mint_authority: Owner,
    ) -> Result<Self, AssetError> {
        Self::with_decimals(name, max_supply, creator, mint_authority, ASSET_DECIMALS)
    }

    pub fn with_decimals(
        name: String,
        max_supply: Unit,
        creator: Owner,
        mint_authority: Owner,
        decimals: u8,
    ) -> Result<Self, AssetError> {
        let metadata = Self {
            name,
            decimals,
            max_supply,
            creator,
            mint_authority,
        };

        metadata.validate()?;

        Ok(metadata)
    }

    pub fn validate(&self) -> Result<(), AssetError> {
        validate_asset_name(&self.name)?;
        validate_asset_decimals(self.decimals)?;

        if self.max_supply.is_zero() {
            return Err(AssetError::InvalidProgram);
        }

        Ok(())
    }

    pub const fn max_supply_amount(&self) -> Unit {
        self.max_supply
    }
}

pub fn validate_asset_decimals(decimals: u8) -> Result<(), AssetError> {
    if decimals > MAX_ASSET_DECIMALS {
        return Err(AssetError::InvalidProgram);
    }
    Ok(())
}

/// Kernel-owned accounting record for a native asset. Asset program calls
/// update this record, while the kernel checks its supply against live shares.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct AssetRecord {
    pub metadata: Metadata,
    pub supply: Unit,
    pub total_minted: Unit,
    pub mint_nonce: u64,
    pub total_burned: Unit,
}

pub fn validate_asset_name(name: &str) -> Result<(), AssetError> {
    if name.is_empty()
        || name.len() > ASSET_NAME_MAX_LEN
        || name.trim() != name
        || !name
            .bytes()
            .all(|byte| byte == b' ' || byte.is_ascii_graphic())
    {
        return Err(AssetError::InvalidProgram);
    }

    Ok(())
}

/// Cryptographic identifier of one native asset.
///
/// `Asset = H(HashDomain::Asset || Borsh((Metadata, nonce)))`
#[derive(
    BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
pub struct AssetContract(Hash);
impl AssetContract {
    pub fn derive(metadata: &Metadata, nonce: u64) -> Result<Self, AssetError> {
        let bytes = canonical_bytes(&(metadata, nonce)).map_err(|_| AssetError::Encoding)?;

        Ok(Self::from_hash(domain(HashDomain::Asset, &bytes)))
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

impl From<Hash> for AssetContract {
    fn from(hash: Hash) -> Self {
        Self(hash)
    }
}

impl From<AssetContract> for Hash {
    fn from(contract: AssetContract) -> Self {
        contract.0
    }
}

impl fmt::Display for AssetContract {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        crypto::hash::format("", &self.0, formatter)
    }
}

impl FromStr for AssetContract {
    type Err = HashParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        crypto::hash::parse("", value).map(Self)
    }
}

/// Global sequential identifier of one native asset UTXO.
///
/// All asset contracts and owners share this namespace. The ledger assigns IDs
/// in execution order; this type has an eight-byte little-endian encoding.
#[derive(
    BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
pub struct Share(u64);

impl Share {
    pub const SIZE: usize = core::mem::size_of::<u64>();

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
        self.into_bytes()
    }
}

impl fmt::Display for Share {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShareParseError;

impl fmt::Display for ShareParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("asset share ID must be a canonical decimal u64")
    }
}

impl Error for ShareParseError {}

impl FromStr for Share {
    type Err = ShareParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.is_empty()
            || (value.len() > 1 && value.starts_with('0'))
            || !value.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(ShareParseError);
        }
        value.parse::<u64>().map(Self).map_err(|_| ShareParseError)
    }
}

#[cfg(test)]
mod identifier_tests {
    use super::*;

    #[test]
    fn asset_precision_defaults_to_zero_and_is_committed_into_identity() {
        let owner = Owner::Program(crypto::ProgramId::ZERO);
        let whole =
            Metadata::new("PRECISION".into(), Unit::from_units(u64::MAX), owner, owner).unwrap();
        assert_eq!(whole.decimals, 0);
        let fractional =
            Metadata::with_decimals(whole.name.clone(), whole.max_supply, owner, owner, 8).unwrap();
        assert_ne!(
            AssetContract::derive(&whole, 1).unwrap(),
            AssetContract::derive(&fractional, 1).unwrap(),
        );
        let encoded = canonical_bytes(&fractional).unwrap();
        assert_eq!(Metadata::try_from_slice(&encoded).unwrap(), fractional);
        assert!(
            Metadata::with_decimals(
                whole.name.clone(),
                whole.max_supply,
                owner,
                owner,
                MAX_ASSET_DECIMALS,
            )
            .is_ok()
        );
        for decimals in [MAX_ASSET_DECIMALS + 1, u8::MAX] {
            assert_eq!(
                Metadata::with_decimals(
                    whole.name.clone(),
                    whole.max_supply,
                    owner,
                    owner,
                    decimals,
                ),
                Err(AssetError::InvalidProgram)
            );
        }
        // Precision changes interpretation only; consensus amounts stay u64 integers.
        assert_eq!(
            canonical_bytes(&Unit::from_units(u64::MAX)).unwrap(),
            u64::MAX.to_le_bytes()
        );
    }

    #[test]
    fn contract_remains_hash_and_share_is_canonical_decimal_u64() {
        let contract = AssetContract::from_bytes([0xcd; HASH_SIZE]);
        assert_eq!(contract.to_string(), "cd".repeat(HASH_SIZE));
        assert_eq!(contract.to_string().parse::<AssetContract>(), Ok(contract));
        let share = Share::from_sequence(513);
        assert_eq!(share.to_string(), "513");
        assert_eq!("513".parse::<Share>(), Ok(share));
        assert_eq!("0".parse::<Share>(), Ok(Share::new(0)));
        assert_eq!(core::mem::size_of::<Share>(), 8);
        assert_eq!(canonical_bytes(&share).unwrap(), 513u64.to_le_bytes());
        assert_eq!(
            crypto::canonical_decode::<Share>(&share.into_bytes()).unwrap(),
            share
        );
        assert!(crypto::canonical_decode::<Share>(&[0xab; 32]).is_err());
        assert_eq!(Share::from_bytes(513u64.to_le_bytes()), share);
        for invalid in [
            "",
            "01",
            "+1",
            "-1",
            " 1",
            "1 ",
            "0x01",
            "18446744073709551616",
        ] {
            assert!(invalid.parse::<Share>().is_err(), "{invalid}");
        }
        assert_eq!(
            u64::MAX.to_string().parse::<Share>(),
            Ok(Share::new(u64::MAX))
        );
    }
}
/// One concrete live native asset share.
///
/// `Share` is its unique UTXO identifier, while `AssetShare`
/// contains the live state associated with that identifier.
#[derive(
    BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
pub struct AssetShare {
    pub asset: AssetContract,
    pub amount: Unit,
    pub owner: Owner,
}

impl AssetShare {
    pub const fn new(asset: AssetContract, amount: Unit, owner: Owner) -> Self {
        Self {
            asset,
            amount,
            owner,
        }
    }

    pub const fn is_zero(self) -> bool {
        self.amount.is_zero()
    }
}

/// Program call output that creates a new native asset share.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct AssetOutput {
    pub recipient: Owner,
    pub amount: Unit,
}

impl AssetOutput {
    pub const fn new(recipient: Owner, amount: Unit) -> Self {
        Self { recipient, amount }
    }
}

pub fn ensure_nonzero_asset_amount(value: Unit) -> Result<(), AssetError> {
    if value.is_zero() {
        Err(AssetError::InvalidProgram)
    } else {
        Ok(())
    }
}

pub fn ensure_unique_asset_inputs(inputs: &[Share]) -> Result<(), AssetError> {
    let mut seen = BTreeSet::new();
    if inputs.iter().any(|share| !seen.insert(*share)) {
        Err(AssetError::InvalidProgram)
    } else {
        Ok(())
    }
}

pub fn checked_asset_entry_weight<T: BorshSerialize>(
    current: u64,
    key_len: usize,
    value: &T,
) -> Result<u64, AssetError> {
    let value_len = crypto::canonical_bytes(value)
        .map_err(|_| AssetError::Encoding)?
        .len();
    let entry = u64::try_from(key_len.checked_add(value_len).ok_or(AssetError::Encoding)?)
        .map_err(|_| AssetError::Encoding)?;

    current.checked_add(entry).ok_or(AssetError::Encoding)
}

#[cfg(test)]
mod sum_tests {
    use super::*;

    fn units(raw: u64) -> Unit {
        Unit::from_units(raw)
    }

    #[test]
    fn asset_sum_can_be_negative_and_balanced() {
        let deficit = AssetSum::ZERO - units(7);
        assert_eq!(deficit.raw(), -7);
        assert_eq!(deficit.to_i64(), Some(-7));
        assert!(!deficit.is_balanced());

        let balanced = deficit + units(7);
        assert!(balanced.is_balanced());
        assert_eq!(balanced, AssetSum::ZERO);
    }

    #[test]
    fn asset_sum_helpers_match_amount_operators() {
        let total = AssetSum::sum([units(1), units(2), units(3)]);
        assert_eq!(total, AssetSum::ZERO + units(1) + units(2) + units(3));
        assert_eq!(total.plus(units(4)), total + units(4));
        assert_eq!(total.minus(units(6)), AssetSum::ZERO);
        assert_eq!(total.minus_sum(AssetSum::sum([units(6)])), AssetSum::ZERO);
    }

    #[test]
    fn maximum_transaction_amounts_fit_in_asset_sum() {
        let total =
            AssetSum::sum([Unit::from_units(u64::MAX); crate::program::vm_app::MAX_ACTIONS]);
        assert_eq!(
            total.raw(),
            i128::from(u64::MAX) * crate::program::vm_app::MAX_ACTIONS as i128
        );
        assert_eq!(total.minus_sum(total), AssetSum::ZERO);
        assert_eq!(total.to_i64(), None);
    }
}
