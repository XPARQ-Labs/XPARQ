//! Asset-bound note ownership, value conservation and output encryption.
//!
//! Public inputs, one instance column, rows in this order:
//! `asset_lo, asset_hi, anchor, nf_old, rk.x, rk.y, cmx_new, cv_net.x, cv_net.y,
//!  cv_net_total.x, cv_net_total.y, net_sign`.

use super::crypto::commitment::{ValueCommitTrapdoor, ValueCommitment};
use super::crypto::curve::Generator;
use super::crypto::merkle::{MERKLE_DEPTH, MerklePath};
use super::crypto::poseidon::{affine_coords, note_commitment};
use ff::{Field, PrimeField};
use group::Group;
use halo2_proofs::circuit::{Layouter, SimpleFloorPlanner, Value};
use halo2_proofs::plonk::{Advice, Circuit, Column, ConstraintSystem, Error, Fixed, Instance};
use pasta_curves::pallas;

use super::gadgets::ecc::{
    ECC_ADVICES, ECC_LAGRANGE, EccGadgetConfig, FullBase, any_coords, coords,
};
use super::gadgets::merkle::{MerkleConfig, position_bits};
use super::gadgets::note::{
    CommittedNote, NOTE_ADVICES, NoteGadgetConfig, NoteValues, net_witness,
};
use super::gadgets::poseidon::{self, WIDTH};
use super::gadgets::range::check_value;
use super::gadgets::witness::Cell;
use pasta_curves::pallas::Base as Fp;

/// Instance rows.
pub mod rows {
    /// Asset identifier.
    pub const ASSET: usize = 0;
    /// Upper 128 bits of the asset identifier.
    pub const ASSET_HI: usize = 1;
    /// The anchor.
    pub const ANCHOR: usize = 2;
    /// The old nullifier.
    pub const NULLIFIER: usize = 3;
    /// `rk.x`.
    pub const RK_X: usize = 4;
    /// `rk.y`.
    pub const RK_Y: usize = 5;
    /// The new note commitment.
    pub const CMX: usize = 6;
    /// `cv_net.x`.
    pub const CV_X: usize = 7;
    /// `cv_net.y`.
    pub const CV_Y: usize = 8;
    /// Aggregate `cv_net.x`.
    pub const NET_TOTAL_X: usize = 9;
    /// Aggregate `cv_net.y`.
    pub const NET_TOTAL_Y: usize = 10;
    /// Aggregate net sign, +1 for transfer and -1 for coinbase.
    pub const NET_SIGN: usize = 11;
    /// Public transparent delta: positive for Shield, negative for Unshield.
    pub const TRANSPARENT_DELTA: usize = 12;
    /// Digest of the ephemeral key and encrypted note fields.
    pub const ENCRYPTED_NOTE_DIGEST: usize = 13;
    /// Number of rows.
    pub const COUNT: usize = 14;
}

/// `log2` of the number of rows the circuit needs.
pub const K: u32 = 15;

/// Number of field elements in the encrypted note opening.
pub const ENCRYPTED_NOTE_FIELDS: usize = 7;

/// The plaintext of a note as the circuit sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoteWitness {
    /// Full 256-bit asset ID split into two lossless 128-bit limbs.
    pub asset: [Fp; 2],
    /// Diversified base of the recipient.
    pub g_d: pallas::Point,
    /// Transmission key of the recipient.
    pub pk_d: pallas::Point,
    /// Value in smallest units.
    pub value: u64,
    /// Uniqueness nonce.
    pub rho: Fp,
    /// Nullifier nonce.
    pub psi: Fp,
    /// Commitment trapdoor.
    pub rcm: Fp,
}

impl NoteWitness {
    /// The commitment, computed outside the circuit.
    pub fn commitment(&self) -> Fp {
        note_commitment(
            &self.g_d,
            &self.pk_d,
            &self.asset,
            self.value,
            &self.rho,
            &self.psi,
            &self.rcm,
        )
    }

    fn values(note: &Value<Self>) -> NoteValues {
        NoteValues {
            value: note.map(|n| n.value),
            psi: note.map(|n| n.psi),
            rcm: note.map(|n| n.rcm),
        }
    }
}

/// Everything the prover knows about the spent note and its owner.
#[derive(Clone, Debug)]
pub struct SpendWitness {
    /// The spent note.
    pub note: NoteWitness,
    /// Its path to the anchor. Ignored by the circuit when the value is 0.
    pub path: MerklePath,
    /// The spend validating key `ak`.
    pub ak: pallas::Point,
    /// The nullifier key.
    pub nk: Fp,
    /// The ivk commitment randomness.
    pub rivk: Fp,
    /// The spend authorization randomizer.
    pub alpha: pallas::Scalar,
    /// Secret spend authorizing key. The circuit proves `ak = [ask] G_spend`.
    pub ask: pallas::Scalar,
}

impl SpendWitness {
    /// The nullifier, computed outside the circuit.
    pub fn nullifier(&self) -> Fp {
        super::crypto::poseidon::nullifier(
            &self.nk,
            &self.note.rho,
            &self.note.psi,
            &self.note.commitment(),
        )
    }

    /// `rk = ak + [alpha] G_spend`, computed outside the circuit.
    #[allow(clippy::arithmetic_side_effects)] // group arithmetic is modular
    pub fn rk(&self) -> pallas::Point {
        self.ak + Generator::SpendAuth.point() * self.alpha
    }
}

/// The full private input of one action.
#[derive(Clone, Debug)]
pub struct ActionWitness {
    /// The spend side.
    pub spend: SpendWitness,
    /// The created note.
    pub output: NoteWitness,
    /// Private randomness and ciphertext opening for the output note.
    pub encryption: NoteEncryptionWitness,
    /// The value commitment trapdoor.
    pub rcv: pallas::Scalar,
    /// Absolute net value of the whole transaction, shared by each action
    /// witness in its proof bundle.
    pub transaction_net: u64,
    /// Sum of all per-action value commitment blindings in the transaction.
    pub transaction_rcv: pallas::Scalar,
    /// Whether the aggregate transaction net is negative (coinbase).
    pub transaction_negative: bool,
    /// Transparent amount entering the shielded pool; positive for Shield.
    pub transparent_delta: i128,
}

/// Witness for the circuit-constrained note encryption.
#[derive(Clone, Debug)]
pub struct NoteEncryptionWitness {
    /// Ephemeral Diffie-Hellman scalar.
    pub esk: pallas::Scalar,
    /// Ciphertext fields: `g_d.x/y, pk_d.x/y, value, psi, rcm`.
    pub ciphertext: [Fp; ENCRYPTED_NOTE_FIELDS],
    /// Poseidon authentication tag.
    pub tag: Fp,
}

impl ActionWitness {
    /// `cv_net`, computed outside the circuit.
    ///
    /// # Errors
    /// Returns an error if the net value does not fit `i64`, which cannot
    /// happen for values below the supply cap.
    pub fn cv_net(&self) -> Result<pallas::Point, super::crypto::Error> {
        let (magnitude, negative) = net_witness(self.spend.note.value, self.output.value);
        let cv = ValueCommitment::commit_magnitude(
            magnitude,
            negative,
            &ValueCommitTrapdoor::from_scalar(self.rcv),
        );
        Ok(*cv.as_point())
    }

    /// The transaction-wide net commitment repeated by each action proof.
    pub fn transaction_cv_net(
        &self,
        negative: bool,
    ) -> Result<pallas::Point, super::crypto::Error> {
        let cv = ValueCommitment::commit_magnitude(
            self.transaction_net,
            negative,
            &ValueCommitTrapdoor::from_scalar(self.transaction_rcv),
        );
        Ok(*cv.as_point())
    }
}

/// The public inputs of one action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicInputs {
    /// Full asset identifier split into two lossless limbs.
    pub asset: [Fp; 2],
    /// The tree root.
    pub anchor: Fp,
    /// The nullifier of the spent note.
    pub nf_old: Fp,
    /// The randomized verification key.
    pub rk: pallas::Point,
    /// The commitment of the created note.
    pub cmx_new: Fp,
    /// The net value commitment.
    pub cv_net: pallas::Point,
    /// The sum of all action net value commitments.
    pub cv_net_total: pallas::Point,
    /// The sign of the aggregate net value: +1 for transfers, -1 for coinbase.
    pub net_sign: Fp,
    /// Public transparent delta: positive for Shield, negative for Unshield.
    pub transparent_delta: i128,
    /// Poseidon digest binding ciphertext bytes and ephemeral key to the proof.
    pub encrypted_note_digest: Fp,
}

impl PublicInputs {
    /// Derives the public inputs from a witness.
    ///
    /// # Errors
    /// Propagates [`ActionWitness::cv_net`] errors.
    pub fn from_witness(anchor: Fp, witness: &ActionWitness) -> Result<Self, super::crypto::Error> {
        let nf_old = witness.spend.nullifier();
        Ok(Self {
            asset: witness.output.asset,
            anchor,
            nf_old,
            rk: witness.spend.rk(),
            cmx_new: note_commitment(
                &witness.output.g_d,
                &witness.output.pk_d,
                &witness.output.asset,
                witness.output.value,
                &nf_old,
                &witness.output.psi,
                &witness.output.rcm,
            ),
            cv_net: witness.cv_net()?,
            cv_net_total: witness.transaction_cv_net(witness.transaction_negative)?,
            net_sign: if witness.transaction_negative {
                -Fp::one()
            } else {
                Fp::one()
            },
            transparent_delta: witness.transparent_delta,
            encrypted_note_digest: encrypted_note_digest(witness),
        })
    }

    /// The single instance column, in row order.
    pub fn to_instance(&self) -> Vec<Vec<Fp>> {
        let (rk_x, rk_y) = affine_coords(&self.rk);
        let (cv_x, cv_y) = affine_coords(&self.cv_net);
        let (net_total_x, net_total_y) = affine_coords(&self.cv_net_total);
        vec![vec![
            self.asset[0],
            self.asset[1],
            self.anchor,
            self.nf_old,
            rk_x,
            rk_y,
            self.cmx_new,
            cv_x,
            cv_y,
            net_total_x,
            net_total_y,
            self.net_sign,
            signed_i128_to_base(self.transparent_delta),
            self.encrypted_note_digest,
        ]]
    }
}

/// Poseidon stream mask for one note plaintext field.
pub fn note_encryption_mask(shared: &pallas::Point, rho: Fp, index: usize) -> Fp {
    let (x, y) = affine_coords(shared);
    super::crypto::poseidon::hash::<5>([
        Fp::from(0x5850_4152_5103u64),
        x,
        y,
        rho,
        Fp::from(index as u64),
    ])
}

/// Poseidon authentication tag over the ciphertext and DH shared secret.
pub fn note_encryption_tag(
    shared: &pallas::Point,
    rho: Fp,
    ciphertext: &[Fp; ENCRYPTED_NOTE_FIELDS],
) -> Fp {
    let (x, y) = affine_coords(shared);
    let mut fields = [Fp::ZERO; 11];
    fields[0] = Fp::from(0x5850_4152_5104u64);
    fields[1] = x;
    fields[2] = y;
    fields[3] = rho;
    fields[4..].copy_from_slice(ciphertext);
    super::crypto::poseidon::hash(fields)
}

/// Hashes the encrypted note and epk into the public action instance.
pub fn encrypted_note_digest(witness: &ActionWitness) -> Fp {
    let epk = witness.output.g_d * witness.encryption.esk;
    let (x, y) = affine_coords(&epk);
    encrypted_note_digest_from_parts(x, y, &witness.encryption.ciphertext, witness.encryption.tag)
}

/// Computes the public ciphertext digest from decoded wire fields.
pub fn encrypted_note_digest_from_parts(
    epk_x: Fp,
    epk_y: Fp,
    ciphertext: &[Fp; ENCRYPTED_NOTE_FIELDS],
    tag: Fp,
) -> Fp {
    let mut fields = [Fp::ZERO; 10];
    fields[0] = epk_x;
    fields[1] = epk_y;
    fields[2..9].copy_from_slice(ciphertext);
    fields[9] = tag;
    super::crypto::poseidon::hash(fields)
}

fn signed_i128_to_base(value: i128) -> Fp {
    let magnitude = Fp::from(u64::try_from(value.unsigned_abs()).expect("shielded amount is u64"));
    if value < 0 { -magnitude } else { magnitude }
}

/// Columns and sub-configurations.
#[derive(Clone, Debug)]
pub struct ActionConfig {
    instance: Column<Instance>,
    note: NoteGadgetConfig,
    merkle: MerkleConfig,
    ecc: EccGadgetConfig,
}

/// The action circuit.
#[derive(Clone, Debug, Default)]
pub struct ActionCircuit {
    witness: Value<ActionWitness>,
}

impl ActionCircuit {
    /// A circuit with a known witness, for proving.
    pub fn new(witness: ActionWitness) -> Self {
        Self {
            witness: Value::known(witness),
        }
    }

    fn spend(&self) -> Value<SpendWitness> {
        self.witness.as_ref().map(|w| w.spend.clone())
    }

    fn old_note(&self) -> Value<NoteWitness> {
        self.witness.as_ref().map(|w| w.spend.note)
    }

    fn new_note(&self) -> Value<NoteWitness> {
        self.witness.as_ref().map(|w| w.output)
    }
}

impl Circuit<Fp> for ActionCircuit {
    type Config = ActionConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let instance = meta.instance_column();
        meta.enable_equality(instance);

        let state: [Column<Advice>; WIDTH] = core::array::from_fn(|_| meta.advice_column());
        let partial_sbox = meta.advice_column();
        let rc_a = core::array::from_fn(|_| meta.fixed_column());
        let rc_b = core::array::from_fn(|_| meta.fixed_column());
        for column in state {
            meta.enable_equality(column);
        }
        let poseidon = poseidon::configure(meta, state, partial_sbox, rc_a, rc_b);

        let note_advices: [Column<Advice>; NOTE_ADVICES] =
            core::array::from_fn(|_| meta.advice_column());
        let note = NoteGadgetConfig::configure(meta, note_advices, poseidon.clone());

        let swap_advices: [Column<Advice>; 5] = core::array::from_fn(|_| meta.advice_column());
        let merkle = MerkleConfig::configure(meta, poseidon.clone(), swap_advices);

        let ecc_advices: [Column<Advice>; ECC_ADVICES] =
            core::array::from_fn(|_| meta.advice_column());
        let lagrange: [Column<Fixed>; ECC_LAGRANGE] = core::array::from_fn(|_| meta.fixed_column());
        let ecc = EccGadgetConfig::configure(meta, ecc_advices, lagrange);

        ActionConfig {
            instance,
            note,
            merkle,
            ecc,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        config.ecc.load_table(&mut layouter)?;
        let old_note = self.spend_side(&config, &mut layouter)?;
        let new_note = self.output_side(&config, &mut layouter, old_note.nf_old.clone())?;
        // 8. both values are 64-bit
        check_value(
            config.ecc.lookup(),
            layouter.namespace(|| "v_old range"),
            &old_note.note.value,
        )?;
        check_value(
            config.ecc.lookup(),
            layouter.namespace(|| "v_new range"),
            &new_note.value,
        )?;
        self.value_commitment(&config, &mut layouter, &old_note.note, &new_note)
    }
}

/// Cells produced by the spend side that later steps need.
struct SpendCells {
    note: CommittedNote,
    nf_old: Cell,
}

impl ActionCircuit {
    /// Spend membership, ownership, key-possession and randomization constraints.
    fn spend_side(
        &self,
        config: &ActionConfig,
        layouter: &mut impl Layouter<Fp>,
    ) -> Result<SpendCells, Error> {
        let spend = self.spend();
        let old = self.old_note();

        let g_d_old = config
            .ecc
            .witness_non_identity(layouter.namespace(|| "g_d_old"), old.map(|n| n.g_d))?;
        let pk_d_old = config
            .ecc
            .witness_non_identity(layouter.namespace(|| "pk_d_old"), old.map(|n| n.pk_d))?;
        let ak = config
            .ecc
            .witness_non_identity(layouter.namespace(|| "ak"), spend.as_ref().map(|s| s.ak))?;

        // 1. old note commitment, scoped to the public transaction asset.
        let asset = [
            config.note.load_instance(
                layouter.namespace(|| "asset low"),
                config.instance,
                rows::ASSET,
            )?,
            config.note.load_instance(
                layouter.namespace(|| "asset high"),
                config.instance,
                rows::ASSET_HI,
            )?,
        ];
        let rho_old = config.note.load(
            layouter.namespace(|| "rho_old"),
            "rho_old",
            old.map(|n| n.rho),
        )?;
        let note = config.note.commit(
            layouter.namespace(|| "old note"),
            &coords(&g_d_old).into(),
            &coords(&pk_d_old).into(),
            asset,
            rho_old,
            NoteWitness::values(&old),
        )?;

        // 2. membership or dummy
        let anchor = config.note.load_instance(
            layouter.namespace(|| "anchor"),
            config.instance,
            rows::ANCHOR,
        )?;
        let bits: [Value<bool>; MERKLE_DEPTH] = core::array::from_fn(|i| {
            spend.as_ref().map(|s| {
                position_bits(s.path.position())
                    .get(i)
                    .copied()
                    .unwrap_or(false)
            })
        });
        let siblings: [Value<Fp>; MERKLE_DEPTH] = core::array::from_fn(|i| {
            spend
                .as_ref()
                .map(|s| s.path.siblings().get(i).copied().unwrap_or(Fp::zero()))
        });
        let root = config.merkle.root(
            layouter.namespace(|| "merkle root"),
            note.cm.clone(),
            &bits,
            &siblings,
        )?;
        config.note.enforce_membership_or_dummy(
            layouter.namespace(|| "membership"),
            &root,
            &anchor,
            &note.value,
        )?;

        // 3. nullifier
        let nk = config.note.load(
            layouter.namespace(|| "nk"),
            "nk",
            spend.as_ref().map(|s| s.nk),
        )?;
        let nf_old =
            config
                .note
                .nullifier(layouter.namespace(|| "nullifier"), nk.clone(), &note)?;
        layouter.constrain_instance(nf_old.cell(), config.instance, rows::NULLIFIER)?;

        // 4. Prove knowledge of the spend authorizing key for ak.
        let ak_from_secret = config.ecc.mul_fixed(
            layouter.namespace(|| "[ask] G_spend"),
            FullBase::SpendAuth,
            spend.as_ref().map(|s| s.ask),
        )?;
        ak.constrain_equal(layouter.namespace(|| "ak = [ask] G_spend"), &ak_from_secret)?;

        // 5. spend authority: pk_d_old = [ivk] g_d_old
        let rivk = config.note.load(
            layouter.namespace(|| "rivk"),
            "rivk",
            spend.as_ref().map(|s| s.rivk),
        )?;
        let (ak_x, _) = coords(&ak);
        let ivk = config
            .note
            .ivk(layouter.namespace(|| "ivk"), ak_x, nk, rivk)?;
        let pk_d_derived =
            config
                .ecc
                .mul_by_base(layouter.namespace(|| "[ivk] g_d"), &ivk, &g_d_old)?;
        pk_d_old.constrain_equal(layouter.namespace(|| "pk_d = [ivk] g_d"), &pk_d_derived)?;

        // 6. rk = ak + [alpha] G_spend
        let alpha_g = config.ecc.mul_fixed(
            layouter.namespace(|| "[alpha] G_spend"),
            FullBase::SpendAuth,
            spend.as_ref().map(|s| s.alpha),
        )?;
        let rk = alpha_g.add(layouter.namespace(|| "rk"), &ak)?;
        constrain_point(config, layouter, &rk, rows::RK_X, rows::RK_Y)?;

        Ok(SpendCells { note, nf_old })
    }

    /// Constraints 6, 7 and the non-identity checks of the new note.
    fn output_side(
        &self,
        config: &ActionConfig,
        layouter: &mut impl Layouter<Fp>,
        nf_old: Cell,
    ) -> Result<CommittedNote, Error> {
        let new = self.new_note();
        let asset = [
            config.note.load_instance(
                layouter.namespace(|| "asset low"),
                config.instance,
                rows::ASSET,
            )?,
            config.note.load_instance(
                layouter.namespace(|| "asset high"),
                config.instance,
                rows::ASSET_HI,
            )?,
        ];
        let g_d_new = config
            .ecc
            .witness_non_identity(layouter.namespace(|| "g_d_new"), new.map(|n| n.g_d))?;
        let pk_d_new = config
            .ecc
            .witness_non_identity(layouter.namespace(|| "pk_d_new"), new.map(|n| n.pk_d))?;
        let note = config.note.commit(
            layouter.namespace(|| "new note"),
            &coords(&g_d_new).into(),
            &coords(&pk_d_new).into(),
            asset,
            nf_old.clone(),
            NoteWitness::values(&new),
        )?;
        layouter.constrain_instance(note.cm.cell(), config.instance, rows::CMX)?;
        self.enforce_output_encryption(config, layouter, &g_d_new, &pk_d_new, &note, nf_old)?;
        Ok(note)
    }

    /// Proves DH key agreement, encryption of all note-opening fields and the
    /// public ciphertext digest. The memo remains separately authenticated.
    fn enforce_output_encryption(
        &self,
        config: &ActionConfig,
        layouter: &mut impl Layouter<Fp>,
        g_d: &super::gadgets::ecc::NonIdPoint,
        pk_d: &super::gadgets::ecc::NonIdPoint,
        note: &CommittedNote,
        rho: Cell,
    ) -> Result<(), Error> {
        let encryption = self.witness.as_ref().map(|w| w.encryption.clone());
        let esk = config.note.load(
            layouter.namespace(|| "note encryption esk"),
            "note encryption esk",
            encryption
                .as_ref()
                .map(|e| Option::<Fp>::from(Fp::from_repr(e.esk.to_repr())).unwrap_or(Fp::ZERO)),
        )?;
        let epk = config
            .ecc
            .mul_by_base(layouter.namespace(|| "epk = esk * g_d"), &esk, g_d)?;
        let shared =
            config
                .ecc
                .mul_by_base(layouter.namespace(|| "shared = esk * pk_d"), &esk, pk_d)?;
        let (epk_x, epk_y) = any_coords(&epk);
        let (shared_x, shared_y) = any_coords(&shared);

        let (g_x, g_y) = coords(g_d);
        let (pk_x, pk_y) = coords(pk_d);
        let plaintext = [
            g_x,
            g_y,
            pk_x,
            pk_y,
            note.value.clone(),
            note.psi.clone(),
            note.rcm.clone(),
        ];
        let mut ciphertext_cells = Vec::with_capacity(ENCRYPTED_NOTE_FIELDS);
        for (index, plain) in plaintext.iter().enumerate() {
            let domain = config.note.load_constant(
                layouter.namespace(|| format!("note encryption domain {index}")),
                "note encryption domain",
                Fp::from(0x5850_4152_5103u64),
            )?;
            let field_index = config.note.load_constant(
                layouter.namespace(|| format!("note encryption index {index}")),
                "note encryption index",
                Fp::from(index as u64),
            )?;
            let mask = poseidon::hash::<5>(
                &config.note.poseidon,
                layouter.namespace(|| format!("note encryption mask {index}")),
                [
                    domain,
                    shared_x.clone(),
                    shared_y.clone(),
                    rho.clone(),
                    field_index,
                ],
            )?;
            let ciphertext = config.note.load(
                layouter.namespace(|| format!("ciphertext field {index}")),
                "ciphertext field",
                encryption.as_ref().map(|e| e.ciphertext[index]),
            )?;
            config.note.enforce_ciphertext_field(
                layouter.namespace(|| format!("ciphertext relation {index}")),
                plain,
                &mask,
                &ciphertext,
            )?;
            ciphertext_cells.push(ciphertext);
        }

        let tag_domain = config.note.load_constant(
            layouter.namespace(|| "note encryption tag domain"),
            "note encryption tag domain",
            Fp::from(0x5850_4152_5104u64),
        )?;
        let tag_fields = [
            tag_domain,
            shared_x,
            shared_y,
            rho,
            ciphertext_cells[0].clone(),
            ciphertext_cells[1].clone(),
            ciphertext_cells[2].clone(),
            ciphertext_cells[3].clone(),
            ciphertext_cells[4].clone(),
            ciphertext_cells[5].clone(),
            ciphertext_cells[6].clone(),
        ];
        let tag = poseidon::hash::<11>(
            &config.note.poseidon,
            layouter.namespace(|| "note encryption authentication tag"),
            tag_fields,
        )?;
        let supplied_tag = config.note.load(
            layouter.namespace(|| "supplied note encryption tag"),
            "supplied note encryption tag",
            encryption.as_ref().map(|e| e.tag),
        )?;
        layouter.assign_region(
            || "authentication tag matches ciphertext",
            |mut region| region.constrain_equal(tag.cell(), supplied_tag.cell()),
        )?;

        let digest_fields = [
            epk_x,
            epk_y,
            ciphertext_cells[0].clone(),
            ciphertext_cells[1].clone(),
            ciphertext_cells[2].clone(),
            ciphertext_cells[3].clone(),
            ciphertext_cells[4].clone(),
            ciphertext_cells[5].clone(),
            ciphertext_cells[6].clone(),
            supplied_tag,
        ];
        let digest = poseidon::hash::<10>(
            &config.note.poseidon,
            layouter.namespace(|| "encrypted note public digest"),
            digest_fields,
        )?;
        let public_digest = config.note.load_instance(
            layouter.namespace(|| "encrypted note digest instance"),
            config.instance,
            rows::ENCRYPTED_NOTE_DIGEST,
        )?;
        layouter.assign_region(
            || "ciphertext digest matches public input",
            |mut region| region.constrain_equal(digest.cell(), public_digest.cell()),
        )
    }

    /// Constraint 9: `cv_net = [v_old - v_new] V + [rcv] R`.
    fn value_commitment(
        &self,
        config: &ActionConfig,
        layouter: &mut impl Layouter<Fp>,
        old_note: &CommittedNote,
        new_note: &CommittedNote,
    ) -> Result<(), Error> {
        let net = self
            .witness
            .as_ref()
            .map(|w| net_witness(w.spend.note.value, w.output.value));
        let (magnitude, sign) = config.note.net_value(
            layouter.namespace(|| "v_old - v_new"),
            &old_note.value,
            &new_note.value,
            net,
        )?;
        let net_v = config
            .ecc
            .mul_value(layouter.namespace(|| "[v_net] V"), &magnitude, &sign)?;
        let rcv_r = config.ecc.mul_fixed(
            layouter.namespace(|| "[rcv] R"),
            FullBase::ValueCommitRandom,
            self.witness.as_ref().map(|w| w.rcv),
        )?;
        let expected = net_v.add(layouter.namespace(|| "[v_net] V + [rcv] R"), &rcv_r)?;
        let cv_net = config.ecc.witness_point(
            layouter.namespace(|| "cv_net"),
            self.witness
                .as_ref()
                .map(|w| w.cv_net().unwrap_or(pallas::Point::identity())),
        )?;
        cv_net.constrain_equal(layouter.namespace(|| "value balance"), &expected)?;
        constrain_point(config, layouter, &cv_net, rows::CV_X, rows::CV_Y)?;

        // The transaction aggregate is range checked once per action proof
        // instance. All instances receive the same signed value and blinding;
        // the public aggregate point is derived from the action commitments.
        let transaction_net = config.note.load(
            layouter.namespace(|| "transaction net magnitude"),
            "transaction net magnitude",
            self.witness.as_ref().map(|w| Fp::from(w.transaction_net)),
        )?;
        let transaction_sign = config.note.load_instance(
            layouter.namespace(|| "transaction net sign"),
            config.instance,
            rows::NET_SIGN,
        )?;
        let transaction_value = config.ecc.mul_value(
            layouter.namespace(|| "[transaction net] V"),
            &transaction_net,
            &transaction_sign,
        )?;
        let transaction_randomness = config.ecc.mul_fixed(
            layouter.namespace(|| "[transaction rcv] R"),
            FullBase::ValueCommitRandom,
            self.witness.as_ref().map(|w| w.transaction_rcv),
        )?;
        let transaction_expected = transaction_value.add(
            layouter.namespace(|| "aggregate net commitment"),
            &transaction_randomness,
        )?;
        let transaction_commitment = config.ecc.witness_point(
            layouter.namespace(|| "transaction cv_net total"),
            self.witness.as_ref().map(|w| {
                w.transaction_cv_net(w.transaction_negative)
                    .unwrap_or(pallas::Point::identity())
            }),
        )?;
        transaction_commitment.constrain_equal(
            layouter.namespace(|| "aggregate transaction balance"),
            &transaction_expected,
        )?;
        constrain_point(
            config,
            layouter,
            &transaction_commitment,
            rows::NET_TOTAL_X,
            rows::NET_TOTAL_Y,
        )?;

        let transparent_delta = config.note.load_instance(
            layouter.namespace(|| "transparent delta"),
            config.instance,
            rows::TRANSPARENT_DELTA,
        )?;
        config.note.enforce_transaction_delta(
            layouter.namespace(|| "transparent value conservation"),
            &transparent_delta,
            &transaction_net,
            &transaction_sign,
        )
    }
}

/// Binds a point's coordinates to two instance rows.
fn constrain_point(
    config: &ActionConfig,
    layouter: &mut impl Layouter<Fp>,
    point: &super::gadgets::ecc::AnyPoint,
    row_x: usize,
    row_y: usize,
) -> Result<(), Error> {
    let (x, y) = any_coords(point);
    layouter.constrain_instance(x.cell(), config.instance, row_x)?;
    layouter.constrain_instance(y.cell(), config.instance, row_y)
}
