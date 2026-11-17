//! Note gadgets: commitment, nullifier and the membership-or-dummy gate.

#![allow(clippy::arithmetic_side_effects)] // gate expressions are symbolic

use super::super::crypto::poseidon::{IVK_INPUTS, NOTE_COMMIT_INPUTS, NULLIFIER_INPUTS};
use halo2_proofs::circuit::{Layouter, Value};
use halo2_proofs::plonk::{
    Advice, Column, ConstraintSystem, Constraints, Error, Instance, Selector,
};
use halo2_proofs::poly::Rotation;

use super::poseidon::{self, PoseidonConfig};
use super::witness::{Cell, load};
use pasta_curves::pallas::Base as Fp;

/// Number of advice columns the note gadget needs.
pub const NOTE_ADVICES: usize = 3;

/// Coordinate cells of a point already constrained elsewhere.
#[derive(Clone, Debug)]
pub struct PointCells {
    /// x-coordinate.
    pub x: Cell,
    /// y-coordinate.
    pub y: Cell,
}

impl From<(Cell, Cell)> for PointCells {
    fn from((x, y): (Cell, Cell)) -> Self {
        Self { x, y }
    }
}

/// The cells a note commitment produces.
#[derive(Clone, Debug)]
pub struct CommittedNote {
    /// The commitment.
    pub cm: Cell,
    /// The value, for the membership gate and the value commitment.
    pub value: Cell,
    /// `rho`, for the nullifier.
    pub rho: Cell,
    /// `psi`, for the nullifier.
    pub psi: Cell,
    /// Commitment trapdoor, reused by output encryption.
    pub rcm: Cell,
}

/// Plaintext fields of a note as `Value`s.
#[derive(Clone, Copy, Debug)]
pub struct NoteValues {
    /// Value in smallest units.
    pub value: Value<u64>,
    /// Nullifier nonce.
    pub psi: Value<Fp>,
    /// Commitment trapdoor.
    pub rcm: Value<Fp>,
}

/// Columns and selectors of the note gadget.
#[derive(Clone, Debug)]
pub struct NoteGadgetConfig {
    advices: [Column<Advice>; NOTE_ADVICES],
    pub(crate) poseidon: PoseidonConfig,
    q_member: Selector,
    q_net: Selector,
    q_delta: Selector,
    q_cipher: Selector,
}

/// The signed difference of two 64-bit values as the value base's scalar
/// wants it: magnitude and whether it is negative.
#[must_use]
pub fn net_witness(old: u64, new: u64) -> (u64, bool) {
    (old.abs_diff(new), new > old)
}

impl NoteGadgetConfig {
    /// Configures the membership gate on `advices` and keeps the Poseidon
    /// configuration for hashing.
    pub fn configure(
        meta: &mut ConstraintSystem<Fp>,
        advices: [Column<Advice>; NOTE_ADVICES],
        poseidon: PoseidonConfig,
    ) -> Self {
        for column in advices {
            meta.enable_equality(column);
        }
        let q_member = meta.selector();
        meta.create_gate("membership or dummy", |meta| {
            let q = meta.query_selector(q_member);
            let root = meta.query_advice(advices[0], Rotation::cur());
            let anchor = meta.query_advice(advices[1], Rotation::cur());
            let value = meta.query_advice(advices[2], Rotation::cur());
            Constraints::with_selector(q, [("(root - anchor) * value", (root - anchor) * value)])
        });
        let q_net = meta.selector();
        meta.create_gate("net value", |meta| {
            let q = meta.query_selector(q_net);
            let old = meta.query_advice(advices[0], Rotation::cur());
            let new = meta.query_advice(advices[1], Rotation::cur());
            let magnitude = meta.query_advice(advices[2], Rotation::cur());
            let sign = meta.query_advice(advices[0], Rotation::next());
            Constraints::with_selector(
                q,
                [("old - new - magnitude * sign", old - new - magnitude * sign)],
            )
        });
        let q_delta = meta.selector();
        meta.create_gate("transaction transparent delta", |meta| {
            let q = meta.query_selector(q_delta);
            let delta = meta.query_advice(advices[0], Rotation::cur());
            let magnitude = meta.query_advice(advices[1], Rotation::cur());
            let sign = meta.query_advice(advices[2], Rotation::cur());
            Constraints::with_selector(q, [("delta + signed net", delta + magnitude * sign)])
        });
        let q_cipher = meta.selector();
        meta.create_gate("encrypted note field", |meta| {
            let q = meta.query_selector(q_cipher);
            let plaintext = meta.query_advice(advices[0], Rotation::cur());
            let mask = meta.query_advice(advices[1], Rotation::cur());
            let ciphertext = meta.query_advice(advices[2], Rotation::cur());
            Constraints::with_selector(
                q,
                [(
                    "plaintext + mask - ciphertext",
                    plaintext + mask - ciphertext,
                )],
            )
        });
        Self {
            advices,
            poseidon,
            q_member,
            q_net,
            q_delta,
            q_cipher,
        }
    }

    /// Loads a field element into a fresh cell.
    ///
    /// # Errors
    /// Propagates layouter errors.
    pub fn load(
        &self,
        layouter: impl Layouter<Fp>,
        name: &'static str,
        value: Value<Fp>,
    ) -> Result<Cell, Error> {
        load(layouter, self.advices[0], name, value)
    }

    /// Loads an advice cell and constrains it to a circuit constant.
    pub fn load_constant(
        &self,
        mut layouter: impl Layouter<Fp>,
        name: &'static str,
        value: Fp,
    ) -> Result<Cell, Error> {
        layouter.assign_region(
            || name,
            |mut region| {
                let cell =
                    region.assign_advice(|| name, self.advices[0], 0, || Value::known(value))?;
                region.constrain_constant(cell.cell(), value)?;
                Ok(cell)
            },
        )
    }

    /// Copies instance row `row` into a fresh cell.
    ///
    /// # Errors
    /// Propagates layouter errors.
    pub fn load_instance(
        &self,
        mut layouter: impl Layouter<Fp>,
        instance: Column<Instance>,
        row: usize,
    ) -> Result<Cell, Error> {
        layouter.assign_region(
            || "instance copy",
            |mut region| {
                region.assign_advice_from_instance(|| "instance", instance, row, self.advices[0], 0)
            },
        )
    }

    /// Commits to a note whose `rho` is an existing cell.
    ///
    /// # Errors
    /// Propagates layouter errors.
    pub fn commit(
        &self,
        mut layouter: impl Layouter<Fp>,
        g_d: &PointCells,
        pk_d: &PointCells,
        asset: [Cell; 2],
        rho: Cell,
        note: NoteValues,
    ) -> Result<CommittedNote, Error> {
        let value = self.load(
            layouter.namespace(|| "value"),
            "value",
            note.value.map(Fp::from),
        )?;
        let psi = self.load(layouter.namespace(|| "psi"), "psi", note.psi)?;
        let rcm = self.load(layouter.namespace(|| "rcm"), "rcm", note.rcm)?;
        let cm = poseidon::hash::<NOTE_COMMIT_INPUTS>(
            &self.poseidon,
            layouter.namespace(|| "note commitment"),
            [
                g_d.x.clone(),
                g_d.y.clone(),
                pk_d.x.clone(),
                pk_d.y.clone(),
                asset[0].clone(),
                asset[1].clone(),
                value.clone(),
                rho.clone(),
                psi.clone(),
                rcm.clone(),
            ],
        )?;
        Ok(CommittedNote {
            cm,
            value,
            rho,
            psi,
            rcm,
        })
    }

    /// `Poseidon(nk, rho, psi, cm)`.
    ///
    /// # Errors
    /// Propagates layouter errors.
    pub fn nullifier(
        &self,
        layouter: impl Layouter<Fp>,
        nk: Cell,
        note: &CommittedNote,
    ) -> Result<Cell, Error> {
        poseidon::hash::<NULLIFIER_INPUTS>(
            &self.poseidon,
            layouter,
            [nk, note.rho.clone(), note.psi.clone(), note.cm.clone()],
        )
    }

    /// `Poseidon(ak.x, nk, rivk)`, the incoming viewing key before reduction.
    ///
    /// # Errors
    /// Propagates layouter errors.
    pub fn ivk(
        &self,
        layouter: impl Layouter<Fp>,
        ak_x: Cell,
        nk: Cell,
        rivk: Cell,
    ) -> Result<Cell, Error> {
        poseidon::hash::<IVK_INPUTS>(&self.poseidon, layouter, [ak_x, nk, rivk])
    }

    /// Witnesses `old - new` as a magnitude and a sign, enforcing
    /// `old - new = magnitude * sign`. With both values below `2^64` and
    /// the magnitude range-checked by the value base multiplication, the
    /// equation holds over the integers.
    ///
    /// # Errors
    /// Propagates layouter errors.
    pub fn net_value(
        &self,
        mut layouter: impl Layouter<Fp>,
        old: &Cell,
        new: &Cell,
        net: Value<(u64, bool)>,
    ) -> Result<(Cell, Cell), Error> {
        layouter.assign_region(
            || "net value",
            |mut region| {
                self.q_net.enable(&mut region, 0)?;
                old.copy_advice(|| "old", &mut region, self.advices[0], 0)?;
                new.copy_advice(|| "new", &mut region, self.advices[1], 0)?;
                let magnitude = region.assign_advice(
                    || "magnitude",
                    self.advices[2],
                    0,
                    || net.map(|(magnitude, _)| Fp::from(magnitude)),
                )?;
                let sign = region.assign_advice(
                    || "sign",
                    self.advices[0],
                    1,
                    || net.map(|(_, negative)| if negative { -Fp::one() } else { Fp::one() }),
                )?;
                Ok((magnitude, sign))
            },
        )
    }

    /// Binds the signed transaction-wide input/output difference to the
    /// transparent amount. Positive `delta` means Shield into the shielded
    /// pool, so the shielded input-minus-output net is `-delta`.
    ///
    /// # Errors
    /// Propagates layouter errors.
    pub fn enforce_transaction_delta(
        &self,
        mut layouter: impl Layouter<Fp>,
        delta: &Cell,
        magnitude: &Cell,
        sign: &Cell,
    ) -> Result<(), Error> {
        layouter.assign_region(
            || "transaction delta",
            |mut region| {
                self.q_delta.enable(&mut region, 0)?;
                delta.copy_advice(|| "transparent delta", &mut region, self.advices[0], 0)?;
                magnitude.copy_advice(|| "net magnitude", &mut region, self.advices[1], 0)?;
                sign.copy_advice(|| "net sign", &mut region, self.advices[2], 0)?;
                Ok(())
            },
        )
    }

    /// Constrains one encrypted plaintext field to equal plaintext plus its
    /// Poseidon stream mask in the Pallas base field.
    pub fn enforce_ciphertext_field(
        &self,
        mut layouter: impl Layouter<Fp>,
        plaintext: &Cell,
        mask: &Cell,
        ciphertext: &Cell,
    ) -> Result<(), Error> {
        layouter.assign_region(
            || "encrypted note field",
            |mut region| {
                self.q_cipher.enable(&mut region, 0)?;
                plaintext.copy_advice(|| "plaintext", &mut region, self.advices[0], 0)?;
                mask.copy_advice(|| "mask", &mut region, self.advices[1], 0)?;
                ciphertext.copy_advice(|| "ciphertext", &mut region, self.advices[2], 0)?;
                Ok(())
            },
        )
    }

    /// Enforces `(root - anchor) * value = 0`.
    ///
    /// # Errors
    /// Propagates layouter errors.
    pub fn enforce_membership_or_dummy(
        &self,
        mut layouter: impl Layouter<Fp>,
        root: &Cell,
        anchor: &Cell,
        value: &Cell,
    ) -> Result<(), Error> {
        layouter.assign_region(
            || "membership or dummy",
            |mut region| {
                self.q_member.enable(&mut region, 0)?;
                root.copy_advice(|| "root", &mut region, self.advices[0], 0)?;
                anchor.copy_advice(|| "anchor", &mut region, self.advices[1], 0)?;
                value.copy_advice(|| "value", &mut region, self.advices[2], 0)?;
                Ok(())
            },
        )
    }
}
