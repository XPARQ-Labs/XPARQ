//! Helpers for loading witnesses into advice cells.

use halo2_proofs::circuit::{AssignedCell, Layouter, Value};
use halo2_proofs::plonk::{Advice, Column, Error};

use pasta_curves::pallas::Base as Fp;

/// An assigned base field cell.
pub type Cell = AssignedCell<Fp, Fp>;

/// Assigns `value` to a fresh cell in `column`.
///
/// # Errors
/// Propagates layouter errors.
pub fn load(
    mut layouter: impl Layouter<Fp>,
    column: Column<Advice>,
    name: &'static str,
    value: Value<Fp>,
) -> Result<Cell, Error> {
    layouter.assign_region(
        || name,
        |mut region| region.assign_advice(|| name, column, 0, || value),
    )
}
