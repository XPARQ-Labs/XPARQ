//! Fixed Pallas generators copied from the Rhombus protocol parameters.

use ff::Field;
use group::{Curve, Group, GroupEncoding};
use pasta_curves::arithmetic::CurveAffine;
use pasta_curves::pallas;

/// Generators used by Rhombus note ownership and value commitments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Generator {
    /// Value base `V`.
    ValueCommitValue,
    /// Blinding base `R`.
    ValueCommitRandom,
    /// Spend authorization base.
    SpendAuth,
}

impl Generator {
    /// Returns the fixed generator point.
    pub fn point(self) -> pallas::Point {
        let repr = match self {
            Self::ValueCommitValue => [
                0x23, 0x4d, 0x7a, 0x39, 0xf8, 0x09, 0x91, 0x9f, 0xce, 0x08, 0x86, 0xde, 0x23, 0x4c,
                0xce, 0x94, 0x96, 0x19, 0x61, 0x70, 0xdc, 0x47, 0x67, 0xf9, 0x7e, 0xca, 0x2f, 0x75,
                0x85, 0x70, 0x12, 0x29,
            ],
            Self::ValueCommitRandom => [
                0x91, 0x5a, 0x3c, 0x88, 0x68, 0xc6, 0xc3, 0x0e, 0x2f, 0x80, 0x90, 0xee, 0x45, 0xd7,
                0x6e, 0x40, 0x48, 0x20, 0x8d, 0xea, 0x5b, 0x23, 0x66, 0x4f, 0xbb, 0x09, 0xa4, 0x0f,
                0x55, 0x44, 0xf4, 0x07,
            ],
            Self::SpendAuth => [
                0x63, 0xc9, 0x75, 0xb8, 0x84, 0x72, 0x1a, 0x8d, 0x0c, 0xa1, 0x70, 0x7b, 0xe3, 0x0c,
                0x7f, 0x0c, 0x5f, 0x44, 0x5f, 0x3e, 0x7c, 0x18, 0x8d, 0x3b, 0x06, 0xd6, 0xf1, 0x28,
                0xb3, 0x23, 0x55, 0xb7,
            ],
        };
        Option::<pallas::Point>::from(pallas::Point::from_bytes(&repr))
            .unwrap_or_else(pallas::Point::identity)
    }
}

/// Affine coordinates, using `(0, 0)` for the identity like the Rhombus chip.
pub fn affine_coords(point: &pallas::Point) -> (pallas::Base, pallas::Base) {
    Option::from(point.to_affine().coordinates()).map_or(
        (pallas::Base::ZERO, pallas::Base::ZERO),
        |coordinates: pasta_curves::arithmetic::Coordinates<_>| {
            (*coordinates.x(), *coordinates.y())
        },
    )
}
