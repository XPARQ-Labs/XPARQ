//! Domain types for XPARQ's shielded value pool.
//!
//! These types define the shielded monetary state and Halo2 proof boundary.
//! Consensus verifies private-to-private transfers, tracks anchors and
//! nullifiers, and commits pool changes into the canonical ledger state.

#[cfg(feature = "shielded")]
pub mod circuit;
mod encoding;
#[cfg(feature = "shielded")]
pub mod wallet;

use borsh::{BorshDeserialize, BorshSerialize};
use std::collections::BTreeSet;

use crate::monetary::coin::Zeno;
use crypto::{HASH_SIZE, Hash};

/// A commitment to a shielded note, suitable as a leaf in the note tree.
///
/// The commitment hides the note recipient and value. Its derivation belongs
/// to the circuit-compatible cryptographic layer, not to this wrapper.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, BorshSerialize, BorshDeserialize,
)]
pub struct NoteCommitment(Hash);

impl NoteCommitment {
    /// Commitment byte length.
    pub const SIZE: usize = HASH_SIZE;

    /// Wraps an already-derived commitment.
    pub const fn from_hash(hash: Hash) -> Self {
        Self(hash)
    }

    /// Returns the underlying commitment hash.
    pub const fn as_hash(&self) -> &Hash {
        &self.0
    }

    /// Consumes the wrapper and returns the underlying commitment hash.
    pub const fn into_hash(self) -> Hash {
        self.0
    }
}

/// A public nullifier that marks one shielded note as spent.
///
/// Consensus must reject a nullifier already present in the chain's spent set.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, BorshSerialize, BorshDeserialize,
)]
pub struct Nullifier(Hash);

impl Nullifier {
    /// Nullifier byte length.
    pub const SIZE: usize = HASH_SIZE;

    /// Wraps an already-derived nullifier.
    pub const fn from_hash(hash: Hash) -> Self {
        Self(hash)
    }

    /// Returns the underlying nullifier hash.
    pub const fn as_hash(&self) -> &Hash {
        &self.0
    }

    /// Consumes the wrapper and returns the underlying nullifier hash.
    pub const fn into_hash(self) -> Hash {
        self.0
    }
}

/// Public data committed to by a shielded transaction proof.
///
/// The proof must establish note membership under `anchor`, ownership of each
/// spent note, uniqueness of each nullifier, value conservation, and that each
/// serialized core ciphertext encrypts the committed output note.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize)]
pub struct ShieldedTransaction {
    /// Shielded transaction wire-format version.
    pub format_version: u8,
    /// Canonical asset identifier shared by every note in this transaction.
    /// The asset identifier is included in note commitments and the proof.
    pub asset: crate::monetary::asset::AssetContract,
    /// Transparent asset shares consumed for a deposit. Empty for withdrawals
    /// and shielded-only transfers.
    pub transparent_inputs: Vec<crate::monetary::asset::Share>,
    /// Amount created as a transparent asset share on withdrawal.
    pub transparent_output: Option<(crate::monetary::asset::Unit, crate::common::Owner)>,
    /// Authenticated account that owns any transparent deposit shares.
    pub actor: crypto::ProgramId,
    /// Note-tree root against which spends are proven.
    pub anchor: Hash,
    /// Notes consumed by the transaction.
    pub nullifiers: Vec<Nullifier>,
    /// Newly created shielded notes.
    pub outputs: Vec<NoteCommitment>,
    /// Encrypted note plaintexts aligned one-for-one with `outputs`.
    pub encrypted_outputs: Vec<ShieldedEncryptedNote>,
    /// Per-action randomized spend keys and value commitments, in the same
    /// order as `nullifiers` and `outputs`.
    pub action_commitments: Vec<ShieldedActionCommitments>,
    /// Transaction-wide value commitment repeated by every action proof.
    pub cv_net_total: [u8; 32],
    /// Public amount moved into or out of the shielded pool.
    /// Positive values shield transparent funds; negative values unshield to
    /// a transparent asset output (or fund XPQ fees and burn).
    pub transparent_delta: i128,
    /// A second proof that unshields XPQ from the native shielded pool to fund
    /// this call's miner fee and protocol burn. It is absent when this
    /// transaction itself is the XPQ fee proof.
    pub xpq_fee_payment: Option<Box<ShieldedTransaction>>,
    /// Opaque proof bytes verified by the configured Halo2 verifier.
    pub proof: Vec<u8>,
}

/// A receiver-encrypted note payload carried alongside its public commitment.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize)]
pub struct ShieldedEncryptedNote {
    /// Ephemeral Pallas public key used for note key agreement.
    pub ephemeral_key: [u8; 32],
    /// Seven canonical Pallas base-field ciphertexts, a Poseidon tag, then
    /// the independently AEAD-encrypted memo.
    pub ciphertext: Vec<u8>,
}

/// Current shielded transaction encoding version.
pub const SHIELDED_TRANSACTION_VERSION: u8 = 1;
/// Domain-separated hash of the canonical Halo2 verifying-key description.
/// Frozen by the circuit regression test and committed by the chain identity.
pub const SHIELDED_CIRCUIT_FINGERPRINT: [u8; 32] = [
    120, 160, 43, 138, 111, 91, 39, 40, 161, 69, 66, 156, 101, 132, 236, 115, 204, 44, 162, 216,
    157, 181, 194, 100, 39, 252, 35, 109, 16, 171, 40, 135,
];
/// Reserved asset identifier for the native XPQ shielded pool.
pub const XPQ_SHIELDED_ASSET: crate::monetary::asset::AssetContract =
    crate::monetary::asset::AssetContract::from_bytes([0; HASH_SIZE]);
/// Maximum memo size encoded in an encrypted note.
pub const SHIELDED_NOTE_MEMO_SIZE: usize = 512;
/// Required v1 ciphertext size: seven field ciphertexts, Poseidon tag,
/// two-byte memo length, fixed memo, and ChaCha20-Poly1305 tag.
pub const SHIELDED_NOTE_CIPHERTEXT_SIZE: usize = 7 * 32 + 32 + 2 + SHIELDED_NOTE_MEMO_SIZE + 16;

#[cfg(feature = "shielded")]
const ENCRYPTED_NOTE_FIELDS_BYTES: usize = 7 * 32;
#[cfg(feature = "shielded")]
const ENCRYPTED_NOTE_TAG_BYTES: usize = 32;

/// Public curve points carried by one shielded action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ShieldedActionCommitments {
    /// Randomized spend verification key, in canonical Pallas encoding.
    pub rk: [u8; 32],
    /// Signed input-minus-output value commitment, in canonical Pallas encoding.
    pub cv_net: [u8; 32],
}

#[cfg(feature = "shielded")]
impl ShieldedTransaction {
    /// Attach the transparent side of an asset deposit or withdrawal.
    pub fn with_transparent_asset(
        mut self,
        actor: crypto::ProgramId,
        inputs: Vec<crate::monetary::asset::Share>,
        output: Option<(crate::monetary::asset::Unit, crate::common::Owner)>,
    ) -> Self {
        self.actor = actor;
        self.transparent_inputs = inputs;
        self.transparent_output = output;
        self
    }

    /// Builds the network transaction envelope from circuit public inputs and
    /// the generated proof bytes.
    ///
    /// # Errors
    /// Rejects an empty, inconsistent, or unbalanced action bundle.
    pub fn from_public_inputs(
        asset: crate::monetary::asset::AssetContract,
        anchor: pasta_curves::pallas::Base,
        transparent_delta: i128,
        public: &[circuit::PublicInputs],
        encrypted_outputs: Vec<ShieldedEncryptedNote>,
        proof: &circuit::ShieldedTransferProof,
    ) -> Result<Self, ShieldedPublicDataError> {
        use ff::{Field, PrimeField};
        use group::GroupEncoding;
        use pasta_curves::pallas;

        let Some(first) = public.first().copied() else {
            return Err(ShieldedPublicDataError::ActionCount);
        };
        u64::try_from(transparent_delta.unsigned_abs())
            .map_err(|_| ShieldedPublicDataError::InvalidEncoding)?;
        let asset_field = circuit::asset_to_fields(asset.as_bytes());
        let expected_sign = if transparent_delta > 0 {
            -pallas::Base::ONE
        } else {
            pallas::Base::ONE
        };
        if encrypted_outputs.len() != public.len()
            || encrypted_outputs.iter().zip(public).any(|(note, action)| {
                note.ciphertext.len() != SHIELDED_NOTE_CIPHERTEXT_SIZE
                    || encrypted_note_digest(note).ok() != Some(action.encrypted_note_digest)
            })
            || public.iter().any(|action| {
                action.anchor != anchor
                    || action.asset != asset_field
                    || action.transparent_delta != transparent_delta
                    || action.net_sign != expected_sign
            })
        {
            return Err(ShieldedPublicDataError::InconsistentActions);
        }
        circuit::validate_bundle(public).map_err(|_| ShieldedPublicDataError::UnbalancedActions)?;

        Ok(Self {
            format_version: SHIELDED_TRANSACTION_VERSION,
            asset,
            anchor: Hash(anchor.to_repr()),
            nullifiers: public
                .iter()
                .map(|action| Nullifier::from_hash(Hash(action.nf_old.to_repr())))
                .collect(),
            outputs: public
                .iter()
                .map(|action| NoteCommitment::from_hash(Hash(action.cmx_new.to_repr())))
                .collect(),
            encrypted_outputs,
            action_commitments: public
                .iter()
                .map(|action| ShieldedActionCommitments {
                    rk: action.rk.to_bytes(),
                    cv_net: action.cv_net.to_bytes(),
                })
                .collect(),
            cv_net_total: first.cv_net_total.to_bytes(),
            transparent_delta,
            xpq_fee_payment: None,
            transparent_inputs: Vec::new(),
            transparent_output: None,
            actor: crypto::ProgramId::from_bytes([0; 32]),
            proof: proof.as_bytes().to_vec(),
        })
    }

    /// Attach a proof that funds miner fee and protocol burn from shielded XPQ.
    /// The fee proof itself must not carry another fee proof.
    pub fn with_xpq_fee_payment(
        mut self,
        payment: ShieldedTransaction,
    ) -> Result<Self, ShieldedPublicDataError> {
        if payment.asset != XPQ_SHIELDED_ASSET || payment.xpq_fee_payment.is_some() {
            return Err(ShieldedPublicDataError::InconsistentActions);
        }
        self.xpq_fee_payment = Some(Box::new(payment));
        Ok(self)
    }

    /// Reconstructs the Halo2 public instances from the transaction envelope.
    ///
    /// # Errors
    /// Returns an error for mismatched action counts or non-canonical field or
    /// point encodings.
    pub fn public_inputs(&self) -> Result<Vec<circuit::PublicInputs>, ShieldedPublicDataError> {
        use ff::Field;
        use group::Group;
        use pasta_curves::pallas;

        if self.format_version != SHIELDED_TRANSACTION_VERSION
            || u64::try_from(self.transparent_delta.unsigned_abs()).is_err()
            || self.nullifiers.len() != self.outputs.len()
            || self.outputs.len() != self.encrypted_outputs.len()
            || self
                .encrypted_outputs
                .iter()
                .any(|note| note.ciphertext.len() != SHIELDED_NOTE_CIPHERTEXT_SIZE)
            || self.nullifiers.len() != self.action_commitments.len()
            || self.nullifiers.is_empty()
            || self
                .xpq_fee_payment
                .as_ref()
                .is_some_and(|fee| fee.asset != XPQ_SHIELDED_ASSET || fee.xpq_fee_payment.is_some())
        {
            return Err(ShieldedPublicDataError::ActionCount);
        }
        for note in &self.encrypted_outputs {
            if bool::from(decode_point(&note.ephemeral_key)?.is_identity()) {
                return Err(ShieldedPublicDataError::InvalidEncoding);
            }
        }
        let anchor = decode_field(self.anchor.as_bytes())?;
        let cv_net_total = decode_point(&self.cv_net_total)?;
        let net_sign = if self.transparent_delta > 0 {
            -pallas::Base::ONE
        } else {
            pallas::Base::ONE
        };
        self.nullifiers
            .iter()
            .zip(&self.outputs)
            .zip(&self.action_commitments)
            .zip(&self.encrypted_outputs)
            .map(|(((nullifier, output), commitments), encrypted)| {
                Ok(circuit::PublicInputs {
                    asset: circuit::asset_to_fields(self.asset.as_bytes()),
                    anchor,
                    nf_old: decode_field(nullifier.as_hash().as_bytes())?,
                    rk: decode_point(&commitments.rk)?,
                    cmx_new: decode_field(output.as_hash().as_bytes())?,
                    cv_net: decode_point(&commitments.cv_net)?,
                    cv_net_total,
                    net_sign,
                    transparent_delta: i128::from(self.transparent_delta),
                    encrypted_note_digest: encrypted_note_digest(encrypted)?,
                })
            })
            .collect()
    }

    /// Verifies the Halo2 proof and the transaction-wide commitment balance.
    ///
    /// # Errors
    /// Returns an error for malformed public data or an invalid proof.
    pub fn verify_proof(
        &self,
        verifying_key: &circuit::VerifyingKey,
    ) -> Result<(), ShieldedTransactionProofError> {
        let public = self
            .public_inputs()
            .map_err(ShieldedTransactionProofError::PublicData)?;
        let proof = circuit::ShieldedTransferProof::from_bytes(self.proof.clone())?;
        proof.verify(verifying_key, &public)?;
        Ok(())
    }
}

#[cfg(feature = "shielded")]
fn encrypted_note_digest(
    encrypted: &ShieldedEncryptedNote,
) -> Result<pasta_curves::pallas::Base, ShieldedPublicDataError> {
    use ff::Field;
    let epk = decode_point(&encrypted.ephemeral_key)?;
    let (epk_x, epk_y) = circuit::crypto::poseidon::affine_coords(&epk);
    let mut fields = [pasta_curves::pallas::Base::ZERO; circuit::ENCRYPTED_NOTE_FIELDS];
    for (index, field) in fields.iter_mut().enumerate() {
        let start = index * 32;
        let bytes: [u8; 32] = encrypted.ciphertext[start..start + 32]
            .try_into()
            .map_err(|_| ShieldedPublicDataError::InvalidEncoding)?;
        *field = decode_field(&bytes)?;
    }
    let tag_bytes: [u8; 32] = encrypted.ciphertext
        [ENCRYPTED_NOTE_FIELDS_BYTES..ENCRYPTED_NOTE_FIELDS_BYTES + ENCRYPTED_NOTE_TAG_BYTES]
        .try_into()
        .map_err(|_| ShieldedPublicDataError::InvalidEncoding)?;
    let tag = decode_field(&tag_bytes)?;
    Ok(circuit::encrypted_note_digest_from_parts(
        epk_x, epk_y, &fields, tag,
    ))
}

#[cfg(feature = "shielded")]
fn decode_field(bytes: &[u8; 32]) -> Result<pasta_curves::pallas::Base, ShieldedPublicDataError> {
    use ff::PrimeField;
    Option::from(pasta_curves::pallas::Base::from_repr(*bytes))
        .ok_or(ShieldedPublicDataError::InvalidEncoding)
}

#[cfg(feature = "shielded")]
fn decode_point(bytes: &[u8; 32]) -> Result<pasta_curves::pallas::Point, ShieldedPublicDataError> {
    use group::GroupEncoding;
    Option::from(pasta_curves::pallas::Point::from_bytes(bytes))
        .ok_or(ShieldedPublicDataError::InvalidEncoding)
}

/// Errors while decoding shielded action public data.
#[cfg(feature = "shielded")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ShieldedPublicDataError {
    /// Public action arrays have different or zero lengths.
    #[error("shielded action data counts do not match")]
    ActionCount,
    /// Actions disagree on shared public transaction values.
    #[error("shielded public actions do not describe one balanced transaction")]
    InconsistentActions,
    /// Action value commitments do not sum to the aggregate commitment.
    #[error("shielded action commitments do not balance")]
    UnbalancedActions,
    /// A field or point is not canonically encoded.
    #[error("shielded public data has a non-canonical field or point")]
    InvalidEncoding,
}

/// Errors while verifying a shielded transaction proof.
#[cfg(feature = "shielded")]
#[derive(Debug, thiserror::Error)]
pub enum ShieldedTransactionProofError {
    /// Public transaction data could not be decoded.
    #[error(transparent)]
    PublicData(#[from] ShieldedPublicDataError),
    /// Halo2 proof verification failed.
    #[error(transparent)]
    Proof(#[from] circuit::Error),
}

/// Canonical shielded-pool state stored in the kernel ledger.
///
/// Consensus state for the append-only note tree and spent nullifier set.
#[derive(Debug, Clone, Default, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ShieldedPoolState {
    /// Asset whose notes and transparent balance belong to this pool.
    asset: Option<crate::monetary::asset::AssetContract>,
    note_commitments: Vec<NoteCommitment>,
    nullifiers: BTreeSet<Nullifier>,
    /// Public aggregate value held by shielded notes, for supply auditing.
    pool_balance: Zeno,
}

impl ShieldedPoolState {
    /// Replay public shielded transaction fields into a client-side pool view.
    ///
    /// This does not verify the Halo2 proof and must never be used to install
    /// state into consensus. Wallets use it only to reconstruct note-tree
    /// witnesses and anchors from confirmed canonical transactions.
    #[cfg(feature = "shielded")]
    pub fn replay_unverified_public_transaction(
        &mut self,
        transaction: &ShieldedTransaction,
    ) -> Result<(), ShieldedStateError> {
        self.apply_verified(transaction).map(|_| ())
    }

    /// Asset namespace for this tree. `None` denotes the native XPQ pool.
    pub const fn asset(&self) -> Option<crate::monetary::asset::AssetContract> {
        self.asset
    }

    /// Number of commitments accumulated in the pool.
    pub fn note_count(&self) -> usize {
        self.note_commitments.len()
    }

    /// Number of nullifiers already spent in the pool.
    pub fn spent_count(&self) -> usize {
        self.nullifiers.len()
    }

    /// Aggregate shielded value, updated only by public transparent deltas.
    pub const fn pool_balance(&self) -> Zeno {
        self.pool_balance
    }

    /// Current commitment sequence, in append order.
    pub fn commitments(&self) -> &[NoteCommitment] {
        &self.note_commitments
    }

    /// Build the circuit authentication path for a note at its append index.
    #[cfg(feature = "shielded")]
    pub fn witness_path(&self, position: u64) -> Result<circuit::MerklePath, ShieldedStateError> {
        use ff::{Field, PrimeField};
        use pasta_curves::pallas;

        let index = usize::try_from(position).map_err(|_| ShieldedStateError::InvalidPosition)?;
        if index >= self.note_commitments.len() {
            return Err(ShieldedStateError::InvalidPosition);
        }
        let mut level = self
            .note_commitments
            .iter()
            .map(|commitment| {
                Option::from(pallas::Base::from_repr(*commitment.as_hash().as_bytes()))
                    .ok_or(ShieldedStateError::InvalidCommitment)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut siblings = [pallas::Base::ZERO; circuit::MERKLE_DEPTH];
        let mut cursor = index;
        let mut empty = pallas::Base::ZERO;
        for sibling in &mut siblings {
            if cursor % 2 == 0 {
                *sibling = level.get(cursor + 1).copied().unwrap_or(empty);
            } else {
                *sibling = level[cursor - 1];
            }
            if level.len() % 2 != 0 {
                level.push(empty);
            }
            level = level
                .chunks_exact(2)
                .map(|pair| circuit::merkle_node_hash(&pair[0], &pair[1]))
                .collect();
            empty = circuit::merkle_node_hash(&empty, &empty);
            cursor /= 2;
        }
        Ok(circuit::MerklePath::new(position, siblings))
    }

    /// Whether a nullifier has already been spent.
    pub fn contains_nullifier(&self, nullifier: &Nullifier) -> bool {
        self.nullifiers.contains(nullifier)
    }

    /// Current Halo2 note-tree anchor, using the circuit's Poseidon Merkle hash.
    #[cfg(feature = "shielded")]
    pub fn anchor(&self) -> Result<pasta_curves::pallas::Base, ShieldedStateError> {
        use ff::{Field, PrimeField};
        use pasta_curves::pallas;
        let mut level: Vec<pallas::Base> = self
            .note_commitments
            .iter()
            .map(|commitment| {
                Option::from(pallas::Base::from_repr(*commitment.as_hash().as_bytes()))
                    .ok_or(ShieldedStateError::InvalidCommitment)
            })
            .collect::<Result<_, _>>()?;
        let mut empty = pallas::Base::ZERO;
        for _ in 0..crate::shielded::circuit::MERKLE_DEPTH {
            if level.is_empty() {
                level.push(empty);
            }
            if level.len() % 2 != 0 {
                level.push(empty);
            }
            level = level
                .chunks_exact(2)
                .map(|pair| crate::shielded::circuit::merkle_node_hash(&pair[0], &pair[1]))
                .collect();
            empty = crate::shielded::circuit::merkle_node_hash(&empty, &empty);
        }
        Ok(level.first().copied().unwrap_or(empty))
    }

    /// Canonical Borsh state growth from the supplied transition.
    pub fn canonical_state_growth_weight(
        &self,
        transaction: &ShieldedTransaction,
    ) -> Result<u64, ShieldedStateError> {
        let mut next = self.clone();
        next.apply_verified(transaction)?;
        let before = borsh::to_vec(self)
            .map_err(|_| ShieldedStateError::Capacity)?
            .len();
        let after = borsh::to_vec(&next)
            .map_err(|_| ShieldedStateError::Capacity)?
            .len();
        u64::try_from(after.saturating_sub(before)).map_err(|_| ShieldedStateError::Capacity)
    }

    /// Append commitments and nullifiers after a consensus proof verifier has
    /// accepted the transaction. The caller must not invoke this on unverified
    /// public data.
    pub(crate) fn apply_verified(
        &mut self,
        transaction: &ShieldedTransaction,
    ) -> Result<ShieldedRollbackJournal, ShieldedStateError> {
        if self.asset.is_some_and(|asset| asset != transaction.asset) {
            return Err(ShieldedStateError::AssetMismatch);
        }
        if self.asset.is_none() && !self.note_commitments.is_empty() {
            return Err(ShieldedStateError::AssetMismatch);
        }
        if transaction.nullifiers.is_empty() || transaction.outputs.is_empty() {
            return Err(ShieldedStateError::EmptyTransition);
        }
        let unique: BTreeSet<_> = transaction.nullifiers.iter().copied().collect();
        if unique.len() != transaction.nullifiers.len() {
            return Err(ShieldedStateError::DuplicateNullifier);
        }
        if transaction
            .nullifiers
            .iter()
            .any(|nullifier| self.nullifiers.contains(nullifier))
        {
            return Err(ShieldedStateError::NullifierAlreadySpent);
        }
        let old_commitment_len = self.note_commitments.len();
        #[cfg(feature = "shielded")]
        if old_commitment_len
            .checked_add(transaction.outputs.len())
            .is_none_or(|count| count as u128 > (1u128 << crate::shielded::circuit::MERKLE_DEPTH))
        {
            return Err(ShieldedStateError::TreeFull);
        }
        let previous_asset = self.asset;
        let previous_pool_balance = self.pool_balance;
        let delta = transaction.transparent_delta;
        let next_pool_balance = if delta < 0 {
            let withdrawal = Zeno::from_zeno(
                u64::try_from(delta.unsigned_abs())
                    .map_err(|_| ShieldedStateError::BalanceOverflow)?,
            );
            self.pool_balance
                .checked_sub(withdrawal)
                .ok_or(ShieldedStateError::InsufficientPoolBalance)?
        } else {
            let deposit = Zeno::from_zeno(
                u64::try_from(delta).map_err(|_| ShieldedStateError::BalanceOverflow)?,
            );
            self.pool_balance
                .checked_add(deposit)
                .ok_or(ShieldedStateError::BalanceOverflow)?
        };
        self.note_commitments
            .try_reserve(transaction.outputs.len())
            .map_err(|_| ShieldedStateError::Capacity)?;
        self.asset = Some(transaction.asset);
        self.pool_balance = next_pool_balance;
        for output in &transaction.outputs {
            self.note_commitments.push(*output);
        }
        for nullifier in &transaction.nullifiers {
            if !self.nullifiers.insert(*nullifier) {
                return Err(ShieldedStateError::NullifierAlreadySpent);
            }
        }
        Ok(ShieldedRollbackJournal {
            created_commitments: transaction.outputs.clone(),
            inserted_nullifiers: transaction.nullifiers.clone(),
            previous_commitment_len: old_commitment_len,
            previous_pool_balance,
            resulting_pool_balance: self.pool_balance,
            previous_asset,
        })
    }

    pub(crate) fn rollback(
        &mut self,
        journal: ShieldedRollbackJournal,
    ) -> Result<(), ShieldedStateError> {
        let expected_len = journal
            .previous_commitment_len
            .checked_add(journal.created_commitments.len())
            .ok_or(ShieldedStateError::InvalidJournal)?;
        if self.note_commitments.len() != expected_len
            || self.pool_balance != journal.resulting_pool_balance
            || self.note_commitments[journal.previous_commitment_len..]
                != journal.created_commitments
            || journal
                .inserted_nullifiers
                .iter()
                .any(|nullifier| !self.nullifiers.contains(nullifier))
        {
            return Err(ShieldedStateError::InvalidJournal);
        }
        self.note_commitments
            .truncate(journal.previous_commitment_len);
        self.pool_balance = journal.previous_pool_balance;
        self.asset = journal.previous_asset;
        for nullifier in journal.inserted_nullifiers {
            self.nullifiers.remove(&nullifier);
        }
        Ok(())
    }
}

/// Local rollback information for one verified shielded transition.
#[derive(Debug, Clone, Default, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ShieldedRollbackJournal {
    created_commitments: Vec<NoteCommitment>,
    inserted_nullifiers: Vec<Nullifier>,
    previous_commitment_len: usize,
    previous_pool_balance: Zeno,
    resulting_pool_balance: Zeno,
    previous_asset: Option<crate::monetary::asset::AssetContract>,
}

/// Shielded state transition failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShieldedStateError {
    /// Inputs or outputs were empty.
    EmptyTransition,
    /// A stored note commitment is not a canonical Pallas field encoding.
    InvalidCommitment,
    /// Requested leaf position is outside the append-only tree.
    InvalidPosition,
    /// The fixed-depth note tree has no free leaves for these outputs.
    TreeFull,
    /// The unshielded amount exceeds the tracked shielded pool value.
    InsufficientPoolBalance,
    /// The same nullifier appeared twice in a transaction.
    DuplicateNullifier,
    /// A nullifier was already spent.
    NullifierAlreadySpent,
    /// Memory reservation failed.
    Capacity,
    /// Pool value cannot exceed the monetary supply range.
    BalanceOverflow,
    /// This pool's tree is already bound to another asset.
    AssetMismatch,
    /// Rollback data did not match the current state.
    InvalidJournal,
}
