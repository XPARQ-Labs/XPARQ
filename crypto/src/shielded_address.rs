//! Versioned receiver addresses for the shielded value pool.
//!
//! A shielded address is a wallet receiving key, not a [`ProgramId`](crate::ProgramId)
//! and must never be used as a transparent ledger owner.
//! The current Halo2/Pasta receiver keys are not post-quantum. The checksum and
//! address encoding provide no protection against quantum attacks on those keys.

use crate::{CryptoError, HASH_SIZE, HashDomain, domain};
use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};

/// Address format version currently used by XPARQ shielded receivers.
/// Version 1 encodes classical Halo2/Pasta receiver keys and is not post-quantum.
pub const SHIELDED_ADDRESS_VERSION: u8 = 1;
/// Diversifier size used by the Rhombus note protocol.
pub const SHIELDED_DIVERSIFIER_SIZE: usize = 11;
/// Canonical compressed Pallas point size for the transmission key.
pub const SHIELDED_TRANSMISSION_KEY_SIZE: usize = 32;
/// Length of a shielded address payload before its checksum.
pub const SHIELDED_ADDRESS_PAYLOAD_SIZE: usize =
    2 + SHIELDED_DIVERSIFIER_SIZE + SHIELDED_TRANSMISSION_KEY_SIZE;
/// Length of the checksum appended to the payload.
pub const SHIELDED_ADDRESS_CHECKSUM_SIZE: usize = 4;
/// Complete shielded address byte length.
pub const SHIELDED_ADDRESS_SIZE: usize =
    SHIELDED_ADDRESS_PAYLOAD_SIZE + SHIELDED_ADDRESS_CHECKSUM_SIZE;
const SHIELDED_ADDRESS_PREFIX: &str = "s";

/// Shielded receiving key material, independent of transparent `ProgramId`.
///
/// `diversifier` is the 11-byte Rhombus diversifier and `transmission_key` is
/// a compressed Pallas transmission point. The wallet and circuit must reject
/// invalid points before deriving or scanning notes.
/// These key encodings use classical elliptic-curve cryptography and are not
/// post-quantum secure.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    Deserialize,
)]
pub struct ShieldedAddress {
    version: u8,
    diversifier: [u8; SHIELDED_DIVERSIFIER_SIZE],
    transmission_key: [u8; SHIELDED_TRANSMISSION_KEY_SIZE],
}

impl ShieldedAddress {
    /// Build a version 1 address from circuit-compatible receiver material.
    pub const fn new(
        diversifier: [u8; SHIELDED_DIVERSIFIER_SIZE],
        transmission_key: [u8; SHIELDED_TRANSMISSION_KEY_SIZE],
    ) -> Self {
        Self {
            version: SHIELDED_ADDRESS_VERSION,
            diversifier,
            transmission_key,
        }
    }

    /// Address format version.
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// Diversifier bytes used to derive the recipient's diversified base.
    pub const fn diversifier(&self) -> &[u8; SHIELDED_DIVERSIFIER_SIZE] {
        &self.diversifier
    }

    /// Transmission public key bytes used to encrypt note contents.
    pub const fn transmission_key(&self) -> &[u8; SHIELDED_TRANSMISSION_KEY_SIZE] {
        &self.transmission_key
    }

    /// Canonical address bytes including version and checksum.
    pub fn to_bytes(self) -> [u8; SHIELDED_ADDRESS_SIZE] {
        let mut bytes = [0; SHIELDED_ADDRESS_SIZE];
        bytes[0] = self.version;
        bytes[1] = 0; // reserved network identifier: main/test/dev separation is future work
        bytes[2..2 + SHIELDED_DIVERSIFIER_SIZE].copy_from_slice(&self.diversifier);
        bytes[2 + SHIELDED_DIVERSIFIER_SIZE..SHIELDED_ADDRESS_PAYLOAD_SIZE]
            .copy_from_slice(&self.transmission_key);
        let checksum = address_checksum(&bytes[..SHIELDED_ADDRESS_PAYLOAD_SIZE]);
        bytes[SHIELDED_ADDRESS_PAYLOAD_SIZE..].copy_from_slice(&checksum);
        bytes
    }

    /// Parse canonical bytes, rejecting unsupported versions or bad checksums.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != SHIELDED_ADDRESS_SIZE
            || bytes[0] != SHIELDED_ADDRESS_VERSION
            || bytes[1] != 0
            || bytes[SHIELDED_ADDRESS_PAYLOAD_SIZE..]
                != address_checksum(&bytes[..SHIELDED_ADDRESS_PAYLOAD_SIZE])
        {
            return Err(CryptoError::InvalidShieldedAddressEncoding);
        }
        let mut diversifier = [0; SHIELDED_DIVERSIFIER_SIZE];
        diversifier.copy_from_slice(&bytes[2..2 + SHIELDED_DIVERSIFIER_SIZE]);
        let mut transmission_key = [0; SHIELDED_TRANSMISSION_KEY_SIZE];
        transmission_key
            .copy_from_slice(&bytes[2 + SHIELDED_DIVERSIFIER_SIZE..SHIELDED_ADDRESS_PAYLOAD_SIZE]);
        Ok(Self {
            version: bytes[0],
            diversifier,
            transmission_key,
        })
    }
}

fn address_checksum(payload: &[u8]) -> [u8; SHIELDED_ADDRESS_CHECKSUM_SIZE] {
    let digest = domain(HashDomain::Raw, payload).into_bytes();
    let mut checksum = [0; SHIELDED_ADDRESS_CHECKSUM_SIZE];
    checksum.copy_from_slice(&digest[..SHIELDED_ADDRESS_CHECKSUM_SIZE]);
    checksum
}

impl fmt::Display for ShieldedAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{SHIELDED_ADDRESS_PREFIX}{}",
            hex::encode(self.to_bytes())
        )
    }
}

impl FromStr for ShieldedAddress {
    type Err = CryptoError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let Some(encoded) = value.strip_prefix(SHIELDED_ADDRESS_PREFIX) else {
            return Err(CryptoError::InvalidShieldedAddressEncoding);
        };
        if encoded.len() != SHIELDED_ADDRESS_SIZE * 2 {
            return Err(CryptoError::InvalidShieldedAddressEncoding);
        }
        let mut bytes = [0; SHIELDED_ADDRESS_SIZE];
        hex::decode_to_slice(encoded, &mut bytes)
            .map_err(|_| CryptoError::InvalidShieldedAddressEncoding)?;
        Self::from_bytes(&bytes)
    }
}

/// Derive a 32-byte outgoing-viewing-key fingerprint for wallet account lookup.
/// This is not secret key material and cannot spend or decrypt notes.
pub fn shielded_address_fingerprint(address: &ShieldedAddress) -> [u8; HASH_SIZE] {
    let mut preimage = Vec::with_capacity(16 + SHIELDED_ADDRESS_PAYLOAD_SIZE);
    preimage.extend_from_slice(b"xparq:shielded:v1");
    preimage.extend_from_slice(&address.to_bytes()[..SHIELDED_ADDRESS_PAYLOAD_SIZE]);
    domain(HashDomain::Raw, &preimage).into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_roundtrips_and_is_distinct_from_transparent_ids() {
        let address = ShieldedAddress::new([3; SHIELDED_DIVERSIFIER_SIZE], [4; 32]);
        let text = address.to_string();
        assert!(text.starts_with(SHIELDED_ADDRESS_PREFIX));
        assert_eq!(text.parse::<ShieldedAddress>(), Ok(address));
        assert_eq!(
            ShieldedAddress::from_bytes(&address.to_bytes()),
            Ok(address)
        );
        assert!(text.parse::<crate::ProgramId>().is_err());
        assert_ne!(shielded_address_fingerprint(&address), [0; HASH_SIZE]);
    }

    #[test]
    fn address_rejects_wrong_prefix_version_checksum_and_length() {
        let address = ShieldedAddress::new([3; SHIELDED_DIVERSIFIER_SIZE], [4; 32]);
        assert!(
            address
                .to_string()
                .replacen(SHIELDED_ADDRESS_PREFIX, "x", 1)
                .parse::<ShieldedAddress>()
                .is_err()
        );
        let mut bytes = address.to_bytes();
        bytes[0] = SHIELDED_ADDRESS_VERSION + 1;
        assert_eq!(
            ShieldedAddress::from_bytes(&bytes),
            Err(CryptoError::InvalidShieldedAddressEncoding)
        );
        let mut bytes = address.to_bytes();
        bytes[SHIELDED_ADDRESS_PAYLOAD_SIZE] ^= 1;
        assert_eq!(
            ShieldedAddress::from_bytes(&bytes),
            Err(CryptoError::InvalidShieldedAddressEncoding)
        );
        assert!(
            format!("{SHIELDED_ADDRESS_PREFIX}00")
                .parse::<ShieldedAddress>()
                .is_err()
        );
    }
}
