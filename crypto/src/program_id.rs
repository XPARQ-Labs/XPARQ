//! Universal program-instance identity. Public keys are authorization witnesses,
//! never a separate ledger-owner type.
use crate::{
    AccountSignatureScheme, CodecError, CryptoError, HASH_SIZE, HashDomain, PublicKey,
    canonical_bytes, domain,
};
use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};

pub const ACCOUNT_SALT_SIZE: usize = 16;
pub type AccountSalt = [u8; ACCOUNT_SALT_SIZE];
pub const DEFAULT_ACCOUNT_SALT: AccountSalt = [0; ACCOUNT_SALT_SIZE];

pub const PROGRAM_ID_SIZE: usize = HASH_SIZE;
pub const PROGRAM_ID_STRING_LEN: usize = 2 * PROGRAM_ID_SIZE;

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    Deserialize,
)]
pub struct ProgramId(pub [u8; PROGRAM_ID_SIZE]);

impl ProgramId {
    pub const ZERO: Self = Self([0; PROGRAM_ID_SIZE]);
    pub const fn from_bytes(bytes: [u8; PROGRAM_ID_SIZE]) -> Self {
        Self(bytes)
    }
    pub const fn as_bytes(&self) -> &[u8; PROGRAM_ID_SIZE] {
        &self.0
    }
    pub const fn into_bytes(self) -> [u8; PROGRAM_ID_SIZE] {
        self.0
    }

    pub fn signature_account(
        scheme: AccountSignatureScheme,
        public_key: &[u8],
    ) -> Result<Self, CryptoError> {
        Self::signature_account_with_salt(scheme, public_key, &DEFAULT_ACCOUNT_SALT)
    }

    pub fn signature_account_with_salt(
        scheme: AccountSignatureScheme,
        public_key: &[u8],
        salt: &AccountSalt,
    ) -> Result<Self, CryptoError> {
        Self::signature_account_with_salt_bytes(scheme, public_key, salt)
    }

    fn signature_account_with_salt_bytes(
        scheme: AccountSignatureScheme,
        public_key: &[u8],
        salt: &[u8],
    ) -> Result<Self, CryptoError> {
        if public_key.len() != scheme.public_key_size() {
            return Err(CryptoError::InvalidPublicKeyLength);
        }
        if salt.len() != ACCOUNT_SALT_SIZE {
            return Err(CryptoError::InvalidAccountSaltLength);
        }
        let mut material = Vec::with_capacity(26 + public_key.len() + ACCOUNT_SALT_SIZE);
        material.extend_from_slice(b"xparq:signature-policy:v3");
        material.push(scheme.id());
        material.extend_from_slice(public_key);
        material.extend_from_slice(salt);
        Ok(Self(
            domain(HashDomain::ProgramAccount, &material).into_bytes(),
        ))
    }

    /// Immutable deployed instance: deploying principal, nonce and code hash.
    pub fn derive(
        code_owner: Self,
        nonce: u64,
        code_hash: impl AsRef<[u8; HASH_SIZE]>,
    ) -> Result<Self, CodecError> {
        let bytes = canonical_bytes(&(
            b"xparq:program-id:v2",
            code_owner,
            nonce,
            code_hash.as_ref(),
        ))?;
        Ok(Self(domain(HashDomain::XPARQArtifact, &bytes).into_bytes()))
    }
}

impl fmt::Display for ProgramId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl FromStr for ProgramId {
    type Err = CryptoError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.len() != PROGRAM_ID_STRING_LEN {
            return Err(CryptoError::InvalidProgramIdEncoding);
        }
        let mut bytes = [0; PROGRAM_ID_SIZE];
        hex::decode_to_slice(value, &mut bytes)
            .map_err(|_| CryptoError::InvalidProgramIdEncoding)?;
        Ok(Self(bytes))
    }
}

pub fn program_id_from_public_key(public_key: &PublicKey) -> Result<ProgramId, CryptoError> {
    ProgramId::signature_account(public_key.scheme(), &public_key.bytes)
}
pub fn program_id_from_public_key_with_salt(
    public_key: &PublicKey,
    salt: &AccountSalt,
) -> Result<ProgramId, CryptoError> {
    ProgramId::signature_account_with_salt(public_key.scheme(), &public_key.bytes, salt)
}
pub fn program_id_from_string(value: &str) -> Result<ProgramId, CryptoError> {
    value.parse()
}
pub fn program_id_to_string(id: &ProgramId) -> String {
    id.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn salts_separate_instances_without_changing_the_key() {
        for scheme in AccountSignatureScheme::ALL {
            let key = PublicKey {
                account: scheme,
                bytes: vec![0xa5; scheme.public_key_size()],
            };
            let zero = program_id_from_public_key(&key).unwrap();
            let a = program_id_from_public_key_with_salt(&key, &[1; 16]).unwrap();
            let b = program_id_from_public_key_with_salt(&key, &[2; 16]).unwrap();
            // Independent Python hashlib fixture for a nonzero account salt.
            let expected = match scheme.id() {
                1 => "19fc05598653ad2c41c0dd96f0ad3ee85cb960ec6eb0e41c561021fc688f56ee",
                2 => "531118d75ac767f31cc2570869ba3b117b1dbc5dbc1673925d2c17a2d54fb3f2",
                3 => "2dce5fe73a594c6f9fbf785b0c1de7d1f5c2fa0409395a869d32c5a836ee1f4e",
                5 => "149449b035fa76077d796b096fd3711e8a05ff9b6684701fccfbfca649471512",
                6 => "b91459f59fd27270354525508c4c9b5c2a2893c1a78c2de3629b84c7469dcce3",
                7 => "3235c330f78390326415ce954f3328fa1ae3fadabdcde9920332996ab1d594a3",
                _ => unreachable!(),
            };
            assert_eq!(a.to_string(), expected);
            assert_ne!(zero, a);
            assert_ne!(a, b);
            assert_ne!(zero, b);
            assert_eq!(
                a,
                ProgramId::signature_account_with_salt(scheme, &key.bytes, &[1; 16]).unwrap()
            );
        }
    }

    #[test]
    fn program_ids_have_one_bounded_hex_encoding() {
        let id = ProgramId([0xab; PROGRAM_ID_SIZE]);
        assert_eq!(id.to_string(), "ab".repeat(32));
        assert_eq!(id.to_string().parse(), Ok(id));
        assert_eq!("AB".repeat(32).parse(), Ok(id));
        for invalid in [
            "a".repeat(63),
            "a".repeat(65),
            "z".repeat(64),
            "0".repeat(45),
        ] {
            assert!(invalid.parse::<ProgramId>().is_err());
        }
    }
    #[test]
    fn signature_policy_identity_binds_scheme_full_key_and_policy_domain() {
        let mut ids = Vec::new();
        for scheme in AccountSignatureScheme::ALL {
            let bytes = vec![0xa5; scheme.public_key_size()];
            let id = ProgramId::signature_account(scheme, &bytes).unwrap();
            // Independent Python hashlib SHA3-256 fixtures for the framed preimage.
            let expected = match scheme.id() {
                1 => "6c7b35c8e65d94a9971d30adb281e64da3cf32bcdba649ef189bd5799ce94b3f",
                2 => "449140b5157f06158a2950f3c74959f015da3569af72a06438c5f7bc29b9f9ca",
                3 => "01f2d6d63867c811afc715029124020a061fee4d9c7a8ebf6ae4ba86e6b25ae5",
                5 => "c78f6b7218350b7369f89947f92406c76abe561bd58bba09a82342f6455d5228",
                6 => "58291a444180b6ffd429618f2c6e4e07075e3c4a7fa9db73dceb5fbf92e51156",
                7 => "c9fa61f2cce12fe7a7a68938df03b0c9f4a707287aafb01724292ae2c536a17f",
                _ => unreachable!(),
            };
            assert_eq!(id.to_string(), expected);
            assert_eq!(
                program_id_from_public_key(&PublicKey {
                    account: scheme,
                    bytes: bytes.clone()
                }),
                Ok(id)
            );
            let mut changed = bytes.clone();
            *changed.last_mut().unwrap() ^= 1;
            assert_ne!(id, ProgramId::signature_account(scheme, &changed).unwrap());
            assert!(ProgramId::signature_account(scheme, &bytes[..bytes.len() - 1]).is_err());
            ids.push(id);
        }
        assert_eq!(
            ids.iter().collect::<std::collections::BTreeSet<_>>().len(),
            ids.len()
        );
    }
}
