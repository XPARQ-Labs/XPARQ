//! Client-side shielded key, note scanning, and transaction assembly helpers.
//!
//! Consensus only stores commitments and ciphertexts. This module keeps note
//! openings locally and turns them into circuit witnesses when spending.

use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use ff::{Field, FromUniformBytes, PrimeField};
use group::{Group, GroupEncoding};
use pasta_curves::{
    arithmetic::{CurveAffine, CurveExt},
    pallas,
};
use rand_core_halo2::{CryptoRng, RngCore};
use zeroize::Zeroize;

use super::circuit::crypto::curve::Generator;
use super::circuit::crypto::poseidon::{affine_coords, hash as poseidon_hash};
use super::circuit::{ActionWitness, NoteEncryptionWitness, NoteWitness, SpendWitness};
use super::{ShieldedEncryptedNote, ShieldedTransaction};
use crate::crypto::{HashDomain, ShieldedAddress, domain};

const DIVERSIFIER_SIZE: usize = crypto::SHIELDED_DIVERSIFIER_SIZE;
const MEMO_SIZE: usize = super::SHIELDED_NOTE_MEMO_SIZE;
const MEMO_PLAINTEXT_SIZE: usize = 2 + MEMO_SIZE;
const MEMO_CIPHERTEXT_SIZE: usize = MEMO_PLAINTEXT_SIZE + 16;
const NOTE_FIELDS_SIZE: usize = super::circuit::ENCRYPTED_NOTE_FIELDS * 32;
const NOTE_TAG_SIZE: usize = 32;

/// Secret material for one shielded account. Debug output never reveals keys.
pub struct ShieldedAccount {
    ask: [u8; 32],
    nk: [u8; 32],
    rivk: [u8; 32],
}

impl core::fmt::Debug for ShieldedAccount {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ShieldedAccount(<redacted>)")
    }
}

impl Drop for ShieldedAccount {
    fn drop(&mut self) {
        self.ask.zeroize();
        self.nk.zeroize();
        self.rivk.zeroize();
    }
}

/// A decrypted wallet note and its leaf position in the commitment tree.
#[derive(Clone, Debug)]
pub struct WalletNote {
    /// Private note opening used to create the circuit witness.
    pub note: NoteWitness,
    /// Decrypted memo bytes, with trailing zero padding removed.
    pub memo: Vec<u8>,
    /// Position of the note commitment in append order.
    pub position: u64,
}

/// Local note index populated while scanning shielded transactions.
#[derive(Debug, Clone, Default)]
pub struct ShieldedNoteStore {
    notes: Vec<WalletNote>,
    spent: std::collections::BTreeSet<super::Nullifier>,
    next_position: u64,
}

impl ShieldedNoteStore {
    /// Start scanning from a known commitment-tree leaf count.
    pub fn with_next_position(next_position: u64) -> Self {
        Self {
            notes: Vec::new(),
            spent: std::collections::BTreeSet::new(),
            next_position,
        }
    }

    /// Apply a confirmed shielded transaction to the local note index.
    pub fn apply_transaction(
        &mut self,
        account: &ShieldedAccount,
        transaction: &ShieldedTransaction,
    ) -> Result<(), WalletError> {
        let new_position = self
            .next_position
            .checked_add(transaction.outputs.len() as u64)
            .ok_or(WalletError::InvalidKey)?;
        let discovered = account.scan_transaction(transaction, self.next_position)?;
        for note in &mut self.notes {
            let nullifier = account.nullifier(note)?;
            if transaction.nullifiers.contains(&nullifier) {
                self.spent.insert(nullifier);
            }
        }
        self.notes.extend(discovered);
        self.next_position = new_position;
        Ok(())
    }

    /// Unspent notes available for selection.
    pub fn unspent_notes(&self, account: &ShieldedAccount) -> Result<Vec<WalletNote>, WalletError> {
        self.notes
            .iter()
            .filter_map(|note| match account.nullifier(note) {
                Ok(nullifier) if !self.spent.contains(&nullifier) => Some(Ok(note.clone())),
                Ok(_) => None,
                Err(error) => Some(Err(error)),
            })
            .collect()
    }

    /// Known spent nullifiers, for passing to the payment builder.
    pub fn spent_nullifiers(&self) -> Vec<super::Nullifier> {
        self.spent.iter().copied().collect()
    }

    /// Sum of currently unspent notes.
    pub fn balance(&self, account: &ShieldedAccount) -> Option<u64> {
        self.unspent_notes(account)
            .ok()?
            .iter()
            .try_fold(0u64, |total, note| total.checked_add(note.note.value))
    }
}

/// Client-side failures while deriving keys, scanning notes, or creating a proof.
#[derive(Debug, thiserror::Error)]
pub enum WalletError {
    /// A secret key encoding is invalid.
    #[error("invalid shielded key material")]
    InvalidKey,
    /// Address or note point encoding is invalid.
    #[error("invalid shielded address or point")]
    InvalidAddress,
    /// A note ciphertext is malformed or does not authenticate.
    #[error("shielded note decryption failed")]
    Decryption,
    /// A note's plaintext does not match its public commitment.
    #[error("decrypted note does not match its commitment")]
    CommitmentMismatch,
    /// Memo is larger than the supported 512-byte limit.
    #[error("shielded memo exceeds 512 bytes")]
    MemoTooLarge,
    /// Selected notes do not cover the required shielded value.
    #[error("insufficient unspent shielded value")]
    InsufficientFunds,
    /// The assembled ProgramCall exceeds the protocol size limit.
    #[error("shielded transaction exceeds the ProgramCall size limit")]
    TransactionTooLarge,
    /// Circuit proof generation or envelope assembly failed.
    #[error(transparent)]
    Proof(#[from] super::circuit::Error),
    /// Invalid public transaction data.
    #[error(transparent)]
    PublicData(#[from] super::ShieldedPublicDataError),
}

impl ShieldedAccount {
    /// Create an account from caller-provided cryptographic randomness.
    pub fn random(rng: &mut (impl RngCore + CryptoRng)) -> Self {
        let ask = loop {
            let candidate = pallas::Scalar::random(&mut *rng);
            if !bool::from(candidate.is_zero()) {
                break candidate;
            }
        };
        let nk = pallas::Base::random(&mut *rng);
        let rivk = pallas::Base::random(&mut *rng);
        Self {
            ask: ask.to_repr(),
            nk: nk.to_repr(),
            rivk: rivk.to_repr(),
        }
    }

    /// Derive stable shielded secrets from a signature wallet seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            ask: derive_valid_scalar(b"xparq:shielded:ask:v1", seed, true),
            nk: derive_valid_base(b"xparq:shielded:nk:v1", seed),
            rivk: derive_valid_base(b"xparq:shielded:rivk:v1", seed),
        }
    }

    /// Restore key material from its fixed 96-byte secret encoding.
    pub fn from_bytes(bytes: [u8; 96]) -> Result<Self, WalletError> {
        let mut ask = [0u8; 32];
        let mut nk = [0u8; 32];
        let mut rivk = [0u8; 32];
        ask.copy_from_slice(&bytes[..32]);
        nk.copy_from_slice(&bytes[32..64]);
        rivk.copy_from_slice(&bytes[64..]);
        let account = Self { ask, nk, rivk };
        if bool::from(account.ask()?.is_zero()) {
            return Err(WalletError::InvalidKey);
        }
        account.nk()?;
        account.rivk()?;
        Ok(account)
    }

    /// Export secret bytes for encrypted wallet-file storage.
    pub fn to_bytes(&self) -> [u8; 96] {
        let mut bytes = [0u8; 96];
        bytes[..32].copy_from_slice(&self.ask);
        bytes[32..64].copy_from_slice(&self.nk);
        bytes[64..].copy_from_slice(&self.rivk);
        bytes
    }

    /// Derive a version 1 shielded receiving address using a fresh diversifier.
    pub fn address(
        &self,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<ShieldedAddress, WalletError> {
        for _ in 0..128 {
            let mut diversifier = [0u8; DIVERSIFIER_SIZE];
            rng.fill_bytes(&mut diversifier);
            let g_d = diversified_base(&diversifier);
            if bool::from(g_d.is_identity()) {
                continue;
            }
            let ivk = self.ivk()?;
            let pk_d = g_d * ivk;
            if bool::from(pk_d.is_identity()) {
                continue;
            }
            return Ok(ShieldedAddress::new(diversifier, pk_d.to_bytes()));
        }
        Err(WalletError::InvalidAddress)
    }

    /// Checks that a receiving address belongs to this account's viewing key.
    /// Persisted receiving addresses must pass this check before being shown
    /// as destinations for new funds after loading a wallet file.
    pub fn owns_address(&self, address: &ShieldedAddress) -> Result<bool, WalletError> {
        let base = diversified_base(address.diversifier());
        let transmission =
            Option::<pallas::Point>::from(pallas::Point::from_bytes(address.transmission_key()))
                .ok_or(WalletError::InvalidAddress)?;
        if bool::from(base.is_identity()) || bool::from(transmission.is_identity()) {
            return Err(WalletError::InvalidAddress);
        }
        Ok(base * self.ivk()? == transmission)
    }

    /// Scan one transaction and return notes addressed to this account.
    /// `first_position` is the pool leaf count immediately before this tx.
    pub fn scan_transaction(
        &self,
        transaction: &ShieldedTransaction,
        first_position: u64,
    ) -> Result<Vec<WalletNote>, WalletError> {
        let public = transaction.public_inputs()?;
        let asset = super::circuit::asset_to_fields(transaction.asset.as_bytes());
        let ivk = self.ivk()?;
        let mut notes = Vec::new();
        for (index, encrypted) in transaction.encrypted_outputs.iter().enumerate() {
            let position = first_position
                .checked_add(index as u64)
                .ok_or(WalletError::InvalidAddress)?;
            let rho = public[index].nf_old;
            let (note, memo) =
                match decrypt_note(ivk, asset, encrypted, rho, &transaction.outputs[index]) {
                    Ok(note) => note,
                    Err(WalletError::Decryption | WalletError::CommitmentMismatch) => continue,
                    Err(error) => return Err(error),
                };
            notes.push(WalletNote {
                note,
                memo,
                position,
            });
        }
        Ok(notes)
    }

    /// Select unspent notes until their value covers `target`.
    pub fn select_notes(
        &self,
        available: &[WalletNote],
        spent: &[super::Nullifier],
        target: u64,
    ) -> Result<Vec<WalletNote>, WalletError> {
        let spent: std::collections::BTreeSet<_> = spent.iter().copied().collect();
        let mut seen = std::collections::BTreeSet::new();
        let mut candidates = Vec::new();
        for wallet_note in available.iter().filter(|note| note.note.value > 0) {
            let nullifier = self.nullifier(wallet_note)?;
            if !spent.contains(&nullifier) && seen.insert(nullifier) {
                candidates.push(wallet_note.clone());
            }
        }
        candidates.sort_by_key(|note| std::cmp::Reverse(note.note.value));
        let mut selected = Vec::new();
        let mut total = 0u64;
        for candidate in candidates {
            if total >= target {
                break;
            }
            total = total
                .checked_add(candidate.note.value)
                .ok_or(WalletError::InvalidKey)?;
            selected.push(candidate);
        }
        if total < target {
            return Err(WalletError::InsufficientFunds);
        }
        Ok(selected)
    }

    /// Select notes, create shielded change, pad one-to-one action pairs,
    /// encrypt outputs, and prove the complete transaction.
    pub fn build_payment(
        &self,
        asset: crate::monetary::asset::AssetContract,
        anchor: pallas::Base,
        transparent_delta: i128,
        available: &[WalletNote],
        spent: &[super::Nullifier],
        requested_outputs: &[(ShieldedAddress, u64, Vec<u8>)],
        pool_state: &super::ShieldedPoolState,
        proving_key: &super::circuit::ProvingKey,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<ShieldedTransaction, WalletError> {
        if pool_state
            .anchor()
            .map_err(|_| WalletError::InvalidAddress)?
            != anchor
        {
            return Err(WalletError::InvalidAddress);
        }
        let asset_field = super::circuit::asset_to_fields(asset.as_bytes());
        if available
            .iter()
            .any(|note| note.note.value > 0 && note.note.asset != asset_field)
        {
            return Err(WalletError::InvalidKey);
        }
        let mut outputs = requested_outputs.to_vec();
        if outputs.is_empty() {
            outputs.push((self.address(&mut *rng)?, 0, Vec::new()));
        }
        let requested = outputs.iter().try_fold(0u128, |sum, (_, value, _)| {
            sum.checked_add(u128::from(*value))
                .ok_or(WalletError::InvalidKey)
        })?;
        let required = i128::try_from(requested)
            .ok()
            .and_then(|value| value.checked_sub(i128::from(transparent_delta)))
            .ok_or(WalletError::InvalidKey)?;
        if required < 0 {
            return Err(WalletError::InvalidKey);
        }
        let target = u64::try_from(required).map_err(|_| WalletError::InvalidKey)?;
        let mut spends = self.select_notes(available, spent, target)?;
        let selected_total = spends.iter().try_fold(0u64, |sum, note| {
            sum.checked_add(note.note.value)
                .ok_or(WalletError::InvalidKey)
        })?;
        let change = selected_total
            .checked_sub(target)
            .ok_or(WalletError::InsufficientFunds)?;
        if change != 0 {
            outputs.push((self.address(&mut *rng)?, change, Vec::new()));
        }
        while spends.len() < outputs.len() {
            spends.push(self.dummy_note_for_asset(asset_field, &mut *rng)?);
        }
        while outputs.len() < spends.len() {
            outputs.push((self.address(&mut *rng)?, 0, Vec::new()));
        }
        self.build_transaction(
            asset,
            anchor,
            transparent_delta,
            &spends,
            pool_state,
            &outputs,
            proving_key,
            rng,
        )
    }

    fn dummy_note_for_asset(
        &self,
        asset: [pallas::Base; 2],
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<WalletNote, WalletError> {
        let address = self.address(&mut *rng)?;
        let diversifier = *address.diversifier();
        let g_d = diversified_base(&diversifier);
        let pk_d =
            Option::<pallas::Point>::from(pallas::Point::from_bytes(address.transmission_key()))
                .ok_or(WalletError::InvalidAddress)?;
        Ok(WalletNote {
            note: NoteWitness {
                asset,
                g_d,
                pk_d,
                value: 0,
                rho: pallas::Base::random(&mut *rng),
                psi: pallas::Base::random(&mut *rng),
                rcm: pallas::Base::random(&mut *rng),
            },
            memo: Vec::new(),
            position: u64::MAX,
        })
    }

    fn ask(&self) -> Result<pallas::Scalar, WalletError> {
        Option::from(pallas::Scalar::from_repr(self.ask)).ok_or(WalletError::InvalidKey)
    }

    fn nk(&self) -> Result<pallas::Base, WalletError> {
        Option::from(pallas::Base::from_repr(self.nk)).ok_or(WalletError::InvalidKey)
    }

    fn rivk(&self) -> Result<pallas::Base, WalletError> {
        Option::from(pallas::Base::from_repr(self.rivk)).ok_or(WalletError::InvalidKey)
    }

    fn ak(&self) -> Result<pallas::Point, WalletError> {
        Ok(Generator::SpendAuth.point() * self.ask()?)
    }

    fn ivk(&self) -> Result<pallas::Scalar, WalletError> {
        let (ak_x, _) = affine_coords(&self.ak()?);
        let ivk = poseidon_hash([ak_x, self.nk()?, self.rivk()?]);
        Ok(base_to_scalar(ivk))
    }

    /// Build the spend-side circuit witness for one owned note.
    pub fn spend_witness(
        &self,
        note: &WalletNote,
        path: super::circuit::crypto::merkle::MerklePath,
        alpha: pallas::Scalar,
    ) -> Result<SpendWitness, WalletError> {
        Ok(SpendWitness {
            note: note.note,
            path,
            ak: self.ak()?,
            nk: self.nk()?,
            rivk: self.rivk()?,
            alpha,
            ask: self.ask()?,
        })
    }

    /// Derive the chain-visible nullifier for a stored wallet note.
    pub fn nullifier(&self, note: &WalletNote) -> Result<super::Nullifier, WalletError> {
        let commitment = note.note.commitment();
        let nullifier = super::circuit::crypto::poseidon::nullifier(
            &self.nk()?,
            &note.note.rho,
            &note.note.psi,
            &commitment,
        );
        Ok(super::Nullifier::from_hash(crate::crypto::Hash(
            nullifier.to_repr(),
        )))
    }

    /// Build, encrypt, and prove a shielded transaction from selected notes.
    /// Every spend is paired with one output action; the signed transparent
    /// delta must exactly equal the net value moved across the pool boundary.
    pub fn build_transaction(
        &self,
        asset: crate::monetary::asset::AssetContract,
        anchor: pallas::Base,
        transparent_delta: i128,
        spends: &[WalletNote],
        pool_state: &super::ShieldedPoolState,
        outputs: &[(ShieldedAddress, u64, Vec<u8>)],
        proving_key: &super::circuit::ProvingKey,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<ShieldedTransaction, WalletError> {
        if spends.is_empty() || spends.len() != outputs.len() {
            return Err(WalletError::InvalidAddress);
        }
        let asset_field = super::circuit::asset_to_fields(asset.as_bytes());
        if spends.iter().any(|note| note.note.asset != asset_field) {
            return Err(WalletError::InvalidKey);
        }
        if spends.len() > crate::program::MAX_PROGRAM_ITEMS {
            return Err(WalletError::TransactionTooLarge);
        }
        if pool_state
            .anchor()
            .map_err(|_| WalletError::InvalidAddress)?
            != anchor
        {
            return Err(WalletError::InvalidAddress);
        }
        let spent_value = spends.iter().try_fold(0u128, |sum, note| {
            sum.checked_add(u128::from(note.note.value))
                .ok_or(WalletError::InvalidKey)
        })?;
        let output_value = outputs.iter().try_fold(0u128, |sum, (_, value, _)| {
            sum.checked_add(u128::from(*value))
                .ok_or(WalletError::InvalidKey)
        })?;
        let delta = i128::from(transparent_delta);
        if i128::try_from(spent_value)
            .ok()
            .and_then(|v| v.checked_sub(i128::try_from(output_value).ok()?))
            != Some(-delta)
        {
            return Err(WalletError::InvalidKey);
        }

        let transaction_net =
            u64::try_from(transparent_delta.unsigned_abs()).map_err(|_| WalletError::InvalidKey)?;
        let transaction_negative = transparent_delta > 0;
        let mut action_witnesses = Vec::with_capacity(spends.len());
        let mut encrypted_outputs = Vec::with_capacity(outputs.len());
        let mut used_nullifiers = std::collections::BTreeSet::new();
        for (spend, (address, value, memo)) in spends.iter().zip(outputs) {
            let alpha = pallas::Scalar::random(&mut *rng);
            let rcv = pallas::Scalar::random(&mut *rng);
            let path = if spend.position == u64::MAX && spend.note.value == 0 {
                super::circuit::MerklePath::new(
                    0,
                    [pallas::Base::ZERO; super::circuit::MERKLE_DEPTH],
                )
            } else {
                pool_state
                    .witness_path(spend.position)
                    .map_err(|_| WalletError::InvalidAddress)?
            };
            let spend_witness = self.spend_witness(spend, path, alpha)?;
            let rho = spend_witness.nullifier();
            let nullifier = super::Nullifier::from_hash(crate::crypto::Hash(rho.to_repr()));
            if !used_nullifiers.insert(nullifier) {
                return Err(WalletError::InvalidKey);
            }
            let diversifier = *address.diversifier();
            let g_d = diversified_base(&diversifier);
            let pk_d = Option::<pallas::Point>::from(pallas::Point::from_bytes(
                address.transmission_key(),
            ))
            .ok_or(WalletError::InvalidAddress)?;
            if bool::from(g_d.is_identity()) || bool::from(pk_d.is_identity()) {
                return Err(WalletError::InvalidAddress);
            }
            let output_note = NoteWitness {
                asset: asset_field,
                g_d,
                pk_d,
                value: *value,
                rho,
                psi: pallas::Base::random(&mut *rng),
                rcm: pallas::Base::random(&mut *rng),
            };
            let (encrypted, encryption) = encrypt_note(output_note, memo, rho, &mut *rng)?;
            encrypted_outputs.push(encrypted);
            action_witnesses.push(ActionWitness {
                spend: spend_witness,
                output: output_note,
                encryption,
                rcv,
                transaction_net,
                transaction_rcv: pallas::Scalar::ZERO,
                transaction_negative,
                transparent_delta,
            });
        }
        let transaction_rcv = action_witnesses
            .iter()
            .fold(pallas::Scalar::ZERO, |sum, action| sum + action.rcv);
        for action in &mut action_witnesses {
            action.transaction_rcv = transaction_rcv;
        }
        let public = action_witnesses
            .iter()
            .map(|witness| {
                super::circuit::PublicInputs::from_witness(anchor, witness)
                    .map_err(|_| WalletError::InvalidKey)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let proof = super::circuit::ShieldedTransferProof::create(
            proving_key,
            &action_witnesses,
            &public,
            rng,
        )?;
        let transaction = ShieldedTransaction::from_public_inputs(
            asset,
            anchor,
            transparent_delta,
            &public,
            encrypted_outputs,
            &proof,
        )
        .map_err(WalletError::from)?;
        let encoded_len = borsh::to_vec(&transaction)
            .map_err(|_| WalletError::TransactionTooLarge)?
            .len();
        if encoded_len > crate::program::MAX_PROGRAM_INVOCATION_SIZE {
            return Err(WalletError::TransactionTooLarge);
        }
        Ok(transaction)
    }
}

fn diversified_base(diversifier: &[u8; DIVERSIFIER_SIZE]) -> pallas::Point {
    pallas::Point::hash_to_curve("null:DiversifiedBase")(diversifier)
}

fn derive_valid_scalar(tag: &[u8], seed: &[u8; 32], nonzero: bool) -> [u8; 32] {
    for counter in 0u32..=u32::MAX {
        let mut input = Vec::with_capacity(tag.len() + seed.len() + 4);
        input.extend_from_slice(tag);
        input.extend_from_slice(seed);
        input.extend_from_slice(&counter.to_le_bytes());
        let candidate = crate::crypto::hash_bytes(&input).0;
        if let Some(scalar) = Option::<pallas::Scalar>::from(pallas::Scalar::from_repr(candidate))
            && (!nonzero || !bool::from(scalar.is_zero()))
        {
            return candidate;
        }
    }
    unreachable!("a 32-bit counter exhausts canonical scalar derivations")
}

fn derive_valid_base(tag: &[u8], seed: &[u8; 32]) -> [u8; 32] {
    for counter in 0u32..=u32::MAX {
        let mut input = Vec::with_capacity(tag.len() + seed.len() + 4);
        input.extend_from_slice(tag);
        input.extend_from_slice(seed);
        input.extend_from_slice(&counter.to_le_bytes());
        let candidate = crate::crypto::hash_bytes(&input).0;
        if Option::<pallas::Base>::from(pallas::Base::from_repr(candidate)).is_some() {
            return candidate;
        }
    }
    unreachable!("a 32-bit counter exhausts canonical field derivations")
}

fn base_to_scalar(value: pallas::Base) -> pallas::Scalar {
    let mut wide = [0u8; 64];
    wide[..32].copy_from_slice(&value.to_repr());
    pallas::Scalar::from_uniform_bytes(&wide)
}

fn encrypt_note(
    output: NoteWitness,
    memo: &[u8],
    rho: pallas::Base,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<(ShieldedEncryptedNote, NoteEncryptionWitness), WalletError> {
    if memo.len() > MEMO_SIZE {
        return Err(WalletError::MemoTooLarge);
    }
    let esk = loop {
        let candidate = pallas::Scalar::random(&mut *rng);
        if !bool::from(candidate.is_zero())
            && Option::<pallas::Base>::from(pallas::Base::from_repr(candidate.to_repr())).is_some()
        {
            break candidate;
        }
    };
    let epk = output.g_d * esk;
    let shared = output.pk_d * esk;
    let cmx = output.commitment();
    let key = note_key(&shared, &epk);
    let plaintext = [
        affine_coords(&output.g_d).0,
        affine_coords(&output.g_d).1,
        affine_coords(&output.pk_d).0,
        affine_coords(&output.pk_d).1,
        pallas::Base::from(output.value),
        output.psi,
        output.rcm,
    ];
    let mut ciphertext_fields = [pallas::Base::ZERO; super::circuit::ENCRYPTED_NOTE_FIELDS];
    for index in 0..ciphertext_fields.len() {
        ciphertext_fields[index] =
            plaintext[index] + super::circuit::note_encryption_mask(&shared, rho, index);
    }
    let tag = super::circuit::note_encryption_tag(&shared, rho, &ciphertext_fields);
    let memo_aad = note_aad(&epk, rho, cmx, tag);
    let mut memo_plaintext = Vec::with_capacity(MEMO_PLAINTEXT_SIZE);
    memo_plaintext.extend_from_slice(&(memo.len() as u16).to_le_bytes());
    memo_plaintext.extend_from_slice(memo);
    memo_plaintext.resize(MEMO_PLAINTEXT_SIZE, 0);
    let cipher = ChaCha20Poly1305::new_from_slice(&key).map_err(|_| WalletError::Decryption)?;
    let memo_ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&[0u8; 12]),
            Payload {
                msg: &memo_plaintext,
                aad: &memo_aad,
            },
        )
        .map_err(|_| WalletError::Decryption)?;
    if memo_ciphertext.len() != MEMO_CIPHERTEXT_SIZE {
        return Err(WalletError::Decryption);
    }
    let mut ciphertext = Vec::with_capacity(super::SHIELDED_NOTE_CIPHERTEXT_SIZE);
    for field in ciphertext_fields {
        ciphertext.extend_from_slice(&field.to_repr());
    }
    ciphertext.extend_from_slice(&tag.to_repr());
    ciphertext.extend_from_slice(&memo_ciphertext);
    Ok((
        ShieldedEncryptedNote {
            ephemeral_key: epk.to_bytes(),
            ciphertext,
        },
        NoteEncryptionWitness {
            esk,
            ciphertext: ciphertext_fields,
            tag,
        },
    ))
}

fn note_key(shared: &pallas::Point, epk: &pallas::Point) -> [u8; 32] {
    let mut material = Vec::with_capacity(96);
    material.extend_from_slice(b"xparq:shielded-note-kdf:v1");
    material.extend_from_slice(&shared.to_bytes());
    material.extend_from_slice(&epk.to_bytes());
    domain(HashDomain::Raw, &material).into_bytes()
}

fn note_aad(
    epk: &pallas::Point,
    rho: pallas::Base,
    cmx: pallas::Base,
    tag: pallas::Base,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(96);
    aad.extend_from_slice(b"xparq:shielded-note:v1");
    aad.extend_from_slice(&epk.to_bytes());
    aad.extend_from_slice(&rho.to_repr());
    aad.extend_from_slice(&cmx.to_repr());
    aad.extend_from_slice(&tag.to_repr());
    aad
}

fn decrypt_note(
    ivk: pallas::Scalar,
    asset: [pallas::Base; 2],
    encrypted: &ShieldedEncryptedNote,
    rho: pallas::Base,
    commitment: &super::NoteCommitment,
) -> Result<(NoteWitness, Vec<u8>), WalletError> {
    if encrypted.ciphertext.len() != super::SHIELDED_NOTE_CIPHERTEXT_SIZE {
        return Err(WalletError::Decryption);
    }
    let epk = Option::<pallas::Point>::from(pallas::Point::from_bytes(&encrypted.ephemeral_key))
        .ok_or(WalletError::InvalidAddress)?;
    if bool::from(epk.is_identity()) {
        return Err(WalletError::InvalidAddress);
    }
    let shared = epk * ivk;
    let key = note_key(&shared, &epk);
    let cmx = Option::from(pallas::Base::from_repr(*commitment.as_hash().as_bytes()))
        .ok_or(WalletError::CommitmentMismatch)?;
    let mut ciphertext_fields = [pallas::Base::ZERO; super::circuit::ENCRYPTED_NOTE_FIELDS];
    for (index, field) in ciphertext_fields.iter_mut().enumerate() {
        let start = index * 32;
        let bytes: [u8; 32] = encrypted.ciphertext[start..start + 32]
            .try_into()
            .map_err(|_| WalletError::Decryption)?;
        *field = Option::from(pallas::Base::from_repr(bytes)).ok_or(WalletError::Decryption)?;
    }
    let tag_start = NOTE_FIELDS_SIZE;
    let tag_bytes: [u8; 32] = encrypted.ciphertext[tag_start..tag_start + NOTE_TAG_SIZE]
        .try_into()
        .map_err(|_| WalletError::Decryption)?;
    let tag = Option::from(pallas::Base::from_repr(tag_bytes)).ok_or(WalletError::Decryption)?;
    if super::circuit::note_encryption_tag(&shared, rho, &ciphertext_fields) != tag {
        return Err(WalletError::Decryption);
    }
    let mut plaintext = [pallas::Base::ZERO; super::circuit::ENCRYPTED_NOTE_FIELDS];
    for index in 0..plaintext.len() {
        plaintext[index] =
            ciphertext_fields[index] - super::circuit::note_encryption_mask(&shared, rho, index);
    }
    let g_d = point_from_xy(plaintext[0], plaintext[1])?;
    let pk_d = point_from_xy(plaintext[2], plaintext[3])?;
    if g_d * ivk != pk_d {
        return Err(WalletError::CommitmentMismatch);
    }
    let value_repr = plaintext[4].to_repr();
    if value_repr[8..].iter().any(|byte| *byte != 0) {
        return Err(WalletError::Decryption);
    }
    let mut value_bytes = [0u8; 8];
    value_bytes.copy_from_slice(&value_repr[..8]);
    let note = NoteWitness {
        asset,
        g_d,
        pk_d,
        value: u64::from_le_bytes(value_bytes),
        rho,
        psi: plaintext[5],
        rcm: plaintext[6],
    };
    if note.commitment() != cmx {
        return Err(WalletError::CommitmentMismatch);
    }
    let aad = note_aad(&epk, rho, cmx, tag);
    let cipher = ChaCha20Poly1305::new_from_slice(&key).map_err(|_| WalletError::Decryption)?;
    let memo_plaintext = match cipher.decrypt(
        Nonce::from_slice(&[0u8; 12]),
        Payload {
            msg: &encrypted.ciphertext[NOTE_FIELDS_SIZE + NOTE_TAG_SIZE..],
            aad: &aad,
        },
    ) {
        Ok(plaintext) => plaintext,
        // Memo damage cannot make a circuit-validated note unspendable.
        Err(_) => return Ok((note, Vec::new())),
    };
    if memo_plaintext.len() != MEMO_PLAINTEXT_SIZE {
        return Ok((note, Vec::new()));
    }
    let memo_len = u16::from_le_bytes([memo_plaintext[0], memo_plaintext[1]]) as usize;
    if memo_len > MEMO_SIZE {
        return Ok((note, Vec::new()));
    }
    let memo = memo_plaintext[2..2 + memo_len].to_vec();
    Ok((note, memo))
}

fn point_from_xy(x: pallas::Base, y: pallas::Base) -> Result<pallas::Point, WalletError> {
    let affine = Option::<pallas::Affine>::from(pallas::Affine::from_xy(x, y))
        .ok_or(WalletError::Decryption)?;
    Ok(pallas::Point::from(affine))
}
