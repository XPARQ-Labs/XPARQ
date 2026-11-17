//! Bound every attacker-controlled allocation and reject recursive fee proofs
//! while decoding, before post-decode consensus validation.
use super::*;
use crate::program::{MAX_PROGRAM_INVOCATION_SIZE, MAX_PROGRAM_ITEMS, deserialize_bounded_vec};
use std::io::{Error, ErrorKind, Read, Result};

fn invalid(message: &'static str) -> Error {
    Error::new(ErrorKind::InvalidData, message)
}

impl BorshDeserialize for ShieldedTransaction {
    fn deserialize_reader<R: Read>(reader: &mut R) -> Result<Self> {
        decode_transaction(reader, true)
    }
}

fn decode_transaction<R: Read>(reader: &mut R, allow_fee: bool) -> Result<ShieldedTransaction> {
    let format_version = u8::deserialize_reader(reader)?;
    if format_version != SHIELDED_TRANSACTION_VERSION {
        return Err(invalid("unsupported shielded transaction version"));
    }
    let asset = BorshDeserialize::deserialize_reader(reader)?;
    let transparent_inputs = deserialize_bounded_vec(reader, MAX_PROGRAM_ITEMS)?;
    let transparent_output = BorshDeserialize::deserialize_reader(reader)?;
    let actor = BorshDeserialize::deserialize_reader(reader)?;
    let anchor = BorshDeserialize::deserialize_reader(reader)?;
    let nullifiers = deserialize_bounded_vec(reader, MAX_PROGRAM_ITEMS)?;
    let outputs = deserialize_bounded_vec(reader, MAX_PROGRAM_ITEMS)?;
    let encrypted_outputs = deserialize_bounded_vec(reader, MAX_PROGRAM_ITEMS)?;
    let action_commitments = deserialize_bounded_vec(reader, MAX_PROGRAM_ITEMS)?;
    let cv_net_total = BorshDeserialize::deserialize_reader(reader)?;
    let transparent_delta = i128::deserialize_reader(reader)?;
    let xpq_fee_payment = match u8::deserialize_reader(reader)? {
        0 => None,
        1 if allow_fee => Some(Box::new(decode_transaction(reader, false)?)),
        _ => return Err(invalid("shielded fee proof nesting exceeds limit")),
    };
    let proof = deserialize_bounded_vec(reader, MAX_PROGRAM_INVOCATION_SIZE)?;
    Ok(ShieldedTransaction {
        format_version,
        asset,
        transparent_inputs,
        transparent_output,
        actor,
        anchor,
        nullifiers,
        outputs,
        encrypted_outputs,
        action_commitments,
        cv_net_total,
        transparent_delta,
        xpq_fee_payment,
        proof,
    })
}

impl BorshDeserialize for ShieldedEncryptedNote {
    fn deserialize_reader<R: Read>(reader: &mut R) -> Result<Self> {
        let ephemeral_key = BorshDeserialize::deserialize_reader(reader)?;
        let length = u32::deserialize_reader(reader)? as usize;
        if length != SHIELDED_NOTE_CIPHERTEXT_SIZE {
            return Err(invalid("invalid shielded ciphertext length"));
        }
        let mut ciphertext = vec![0; length];
        reader.read_exact(&mut ciphertext)?;
        Ok(Self {
            ephemeral_key,
            ciphertext,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shielded_decoding_bounds_lengths_and_rejects_stale_versions() {
        assert!(ShieldedTransaction::try_from_slice(&[3]).is_err());
        // Prefix through asset ID and the transparent-input count, with no
        // claimed input bytes: an oversize count fails before trying to read.
        let mut prefix = vec![SHIELDED_TRANSACTION_VERSION];
        prefix.extend_from_slice(&[0; 32]);
        prefix.extend_from_slice(&u32::MAX.to_le_bytes());
        let error = ShieldedTransaction::try_from_slice(&prefix).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        let mut note = vec![0; 32];
        note.extend_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            ShieldedEncryptedNote::try_from_slice(&note)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
    }

    #[test]
    fn shielded_decoding_rejects_nested_fee_before_reading_third_transaction() {
        // Minimal empty field encodings ending just before the fee option.
        fn prefix() -> Vec<u8> {
            let mut bytes = vec![SHIELDED_TRANSACTION_VERSION];
            bytes.extend_from_slice(&[0; 32]); // asset
            bytes.extend_from_slice(&0u32.to_le_bytes()); // shares
            bytes.push(0); // transparent output
            bytes.extend_from_slice(&[0; 64]); // actor and anchor
            for _ in 0..4 {
                bytes.extend_from_slice(&0u32.to_le_bytes());
            }
            bytes.extend_from_slice(&[0; 48]); // total commitment and delta
            bytes
        }
        let mut bytes = prefix();
        bytes.push(1);
        bytes.extend(prefix());
        bytes.push(1); // a third proof is forbidden, even with no body present
        assert_eq!(
            ShieldedTransaction::try_from_slice(&bytes)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
    }
}
