//! Halo2 shielded transfer circuit based on the Rhombus action model.
//!
//! Each action proves ownership and membership of one input note, creates one
//! output note, derives the nullifier and randomized spend key, and commits to
//! the signed input/output value difference. A bundled proof repeats the
//! transaction aggregate commitment across actions; [`proof::Proof::verify`]
//! checks that the action commitments sum to that aggregate.

mod action;
mod constants;
pub(crate) mod crypto;
mod gadgets;
mod generator;
pub mod proof;
#[cfg(test)]
mod tests;

pub use action::{
    ActionCircuit, ActionWitness, ENCRYPTED_NOTE_FIELDS, K, NoteEncryptionWitness, NoteWitness,
    PublicInputs, SpendWitness, encrypted_note_digest_from_parts, note_encryption_mask,
    note_encryption_tag, rows,
};
pub use crypto::merkle::MerklePath;
pub(crate) use crypto::poseidon::asset_to_fields;
pub use proof::{
    Error, Proof, ProofBatch, ProvingKey, ShieldedTransferProof, VerifyingKey, validate_bundle,
};

/// Rhombus shielded note tree depth.
pub const MERKLE_DEPTH: usize = 48;

/// Poseidon hash used for one binary note-tree level.
pub fn merkle_node_hash(
    left: &pasta_curves::pallas::Base,
    right: &pasta_curves::pallas::Base,
) -> pasta_curves::pallas::Base {
    crypto::poseidon::merkle_node(left, right)
}
