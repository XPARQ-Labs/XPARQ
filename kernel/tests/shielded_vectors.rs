//! Frozen public encodings. The fixture proof bytes are deliberately not proofs.
#![cfg(feature = "shielded")]

use borsh::BorshDeserialize;
use ff::PrimeField;
use group::{Group, GroupEncoding};
use kernel::{
    common::Owner,
    monetary::asset::{AssetContract, Unit},
    program::system::monetary::{MonetaryCall, decode, shielded_call},
    shielded::{
        NoteCommitment, Nullifier, SHIELDED_NOTE_CIPHERTEXT_SIZE, SHIELDED_TRANSACTION_VERSION,
        ShieldedActionCommitments, ShieldedEncryptedNote, ShieldedTransaction, XPQ_SHIELDED_ASSET,
    },
};
use pasta_curves::pallas;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn bytes32(value: &str) -> [u8; 32] {
    assert_eq!(value.len(), 64);
    std::array::from_fn(|index| u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).unwrap())
}

fn fixture(asset: AssetContract, delta: i128) -> ShieldedTransaction {
    let point = pallas::Point::generator().to_bytes();
    ShieldedTransaction {
        format_version: SHIELDED_TRANSACTION_VERSION,
        asset,
        transparent_inputs: Vec::new(),
        transparent_output: None,
        actor: crypto::ProgramId([0x11; 32]),
        anchor: crypto::Hash(pallas::Base::from(2).to_repr()),
        nullifiers: vec![Nullifier::from_hash(crypto::Hash(
            pallas::Base::from(3).to_repr(),
        ))],
        outputs: vec![NoteCommitment::from_hash(crypto::Hash(
            pallas::Base::from(4).to_repr(),
        ))],
        encrypted_outputs: vec![ShieldedEncryptedNote {
            ephemeral_key: point,
            ciphertext: vec![0; SHIELDED_NOTE_CIPHERTEXT_SIZE],
        }],
        action_commitments: vec![ShieldedActionCommitments {
            rk: point,
            cv_net: point,
        }],
        cv_net_total: point,
        transparent_delta: delta,
        xpq_fee_payment: None,
        proof: b"XPZ1fixture".to_vec(),
    }
}

fn describe() -> String {
    let mut asset_bytes = [0; 32];
    for (index, byte) in asset_bytes.iter_mut().enumerate() {
        *byte = index as u8;
    }
    let asset = AssetContract::from_bytes(asset_bytes);
    let native = fixture(XPQ_SHIELDED_ASSET, i128::from(u64::MAX));
    let mut asset_tx = fixture(asset, -i128::from(u64::MAX));
    asset_tx.transparent_output = Some((
        Unit::from_units(u64::MAX),
        Owner::Program(crypto::ProgramId([0x22; 32])),
    ));
    asset_tx.xpq_fee_payment = Some(Box::new(fixture(XPQ_SHIELDED_ASSET, -42)));
    let mut lines = Vec::new();
    lines.push(format!("protocol_version {}", SHIELDED_TRANSACTION_VERSION));
    lines.push(format!(
        "ciphertext_bytes {}",
        SHIELDED_NOTE_CIPHERTEXT_SIZE
    ));
    for (name, tx) in [("native_deposit", native), ("asset_withdrawal", asset_tx)] {
        let encoded = borsh::to_vec(&tx).unwrap();
        let decoded = ShieldedTransaction::try_from_slice(&encoded).unwrap();
        assert_eq!(decoded, tx);
        let public = tx.public_inputs().unwrap();
        let call = shielded_call(&tx).unwrap();
        assert_eq!(
            decode(call.opcode, &call.payload).unwrap(),
            MonetaryCall::Shielded(tx.clone())
        );
        assert!(
            kernel::shielded::circuit::ShieldedTransferProof::from_bytes(vec![1, 2, 3]).is_err()
        );
        lines.push(format!("{name}_length {}", encoded.len()));
        lines.push(format!(
            "{name}_hash {}",
            hex(crypto::hash_bytes(&encoded).as_bytes())
        ));
        lines.push(format!(
            "{name}_asset_lo {}",
            hex(&public[0].asset[0].to_repr())
        ));
        lines.push(format!(
            "{name}_asset_hi {}",
            hex(&public[0].asset[1].to_repr())
        ));
        lines.push(format!("{name}_delta {}", tx.transparent_delta));
        lines.push(format!(
            "{name}_ciphertext_digest {}",
            hex(&public[0].encrypted_note_digest.to_repr())
        ));
        let mut stale = tx.clone();
        stale.format_version = 3;
        assert!(stale.public_inputs().is_err());
    }
    lines.join("\n") + "\n"
}

#[test]
fn fixed_shielded_wire_and_asset_identity_vectors() {
    let expected = include_str!("vectors/shielded_wire_v1.txt");
    let generated = describe();
    assert_eq!(generated, expected);
}

#[test]
fn fixed_asset_identifier_limbs_preserve_all_256_bits() {
    let vectors: std::collections::BTreeMap<_, _> =
        include_str!("vectors/shielded_asset_id_v1.txt")
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| line.split_once(' ').unwrap())
            .collect();
    for (id, lo, hi) in [
        ("asset_id", "asset_lo", "asset_hi"),
        ("asset_id_max", "asset_max_lo", "asset_max_hi"),
    ] {
        let encoded = bytes32(vectors[id]);
        let transaction = fixture(AssetContract::from_bytes(encoded), 0);
        let public = transaction.public_inputs().unwrap();
        assert_eq!(public[0].asset[0].to_repr(), bytes32(vectors[lo]));
        assert_eq!(public[0].asset[1].to_repr(), bytes32(vectors[hi]));
        let mut reconstructed = [0; 32];
        reconstructed[..16].copy_from_slice(&public[0].asset[0].to_repr()[..16]);
        reconstructed[16..].copy_from_slice(&public[0].asset[1].to_repr()[..16]);
        assert_eq!(reconstructed, encoded);
    }
}

#[test]
#[ignore = "explicit fixture regeneration; inspect output before replacing the fixture"]
fn print_shielded_wire_vectors() {
    print!("{}", describe());
}
