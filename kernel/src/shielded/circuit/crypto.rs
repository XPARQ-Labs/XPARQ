//! Circuit-facing Pallas primitives matched to the Rhombus protocol.

pub mod commitment {
    use pasta_curves::pallas;

    use super::curve::{Generator, pedersen};

    /// Hiding commitment blinding scalar.
    #[derive(Clone, Debug)]
    pub struct ValueCommitTrapdoor(pallas::Scalar);

    impl ValueCommitTrapdoor {
        /// Wraps a scalar for a value commitment.
        pub fn from_scalar(value: pallas::Scalar) -> Self {
            Self(value)
        }
    }

    /// Pedersen commitment to a signed value.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ValueCommitment(pallas::Point);

    impl ValueCommitment {
        /// Commits to an unsigned 64-bit magnitude and an explicit sign.
        pub fn commit_magnitude(
            magnitude: u64,
            negative: bool,
            trapdoor: &ValueCommitTrapdoor,
        ) -> Self {
            let magnitude = pallas::Scalar::from(magnitude);
            let signed = if negative { -magnitude } else { magnitude };
            Self(pedersen(
                signed,
                trapdoor.0,
                Generator::ValueCommitValue,
                Generator::ValueCommitRandom,
            ))
        }

        /// The committed curve point.
        pub fn as_point(&self) -> &pallas::Point {
            &self.0
        }
    }
}

pub mod curve {
    use pasta_curves::pallas;

    pub use super::super::generator::Generator;

    /// Pedersen commitment using fixed protocol generators.
    pub fn pedersen(
        value: pallas::Scalar,
        blind: pallas::Scalar,
        value_base: Generator,
        blind_base: Generator,
    ) -> pallas::Point {
        value_base.point() * value + blind_base.point() * blind
    }
}

pub mod merkle {
    use pasta_curves::pallas;

    /// Rhombus note tree depth.
    pub const MERKLE_DEPTH: usize = super::super::MERKLE_DEPTH;

    /// Authentication path from a leaf to the tree root.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct MerklePath {
        position: u64,
        siblings: [pallas::Base; MERKLE_DEPTH],
    }

    impl MerklePath {
        /// Builds a path with siblings ordered from leaf level upward.
        pub fn new(position: u64, siblings: [pallas::Base; MERKLE_DEPTH]) -> Self {
            Self { position, siblings }
        }

        /// Leaf index.
        pub fn position(&self) -> u64 {
            self.position
        }

        /// Sibling nodes from leaf level upward.
        pub fn siblings(&self) -> &[pallas::Base; MERKLE_DEPTH] {
            &self.siblings
        }

        /// Recomputes the tree root for a commitment leaf.
        pub fn root(&self, leaf: &pallas::Base) -> pallas::Base {
            self.siblings
                .iter()
                .enumerate()
                .fold(*leaf, |node, (level, sibling)| {
                    if (self.position >> level) & 1 == 1 {
                        super::poseidon::merkle_node(sibling, &node)
                    } else {
                        super::poseidon::merkle_node(&node, sibling)
                    }
                })
        }
    }
}

pub mod poseidon {
    use ff::PrimeField;
    use halo2_poseidon::{ConstantLength, Hash, P128Pow5T3};
    use pasta_curves::pallas;

    /// Sponge width.
    pub const WIDTH: usize = 3;
    /// Sponge rate.
    pub const RATE: usize = 2;
    /// Merkle node input count.
    pub const MERKLE_INPUTS: usize = 2;
    /// Incoming viewing key input count.
    pub const IVK_INPUTS: usize = 3;
    /// Nullifier input count.
    pub const NULLIFIER_INPUTS: usize = 4;
    /// Note commitment input count.
    pub const NOTE_COMMIT_INPUTS: usize = 10;

    /// Losslessly maps the 32-byte asset ID to two 128-bit field limbs.
    pub fn asset_to_fields(asset: &[u8; 32]) -> [pallas::Base; 2] {
        let mut lo = [0u8; 32];
        let mut hi = [0u8; 32];
        lo[..16].copy_from_slice(&asset[..16]);
        hi[..16].copy_from_slice(&asset[16..]);
        [
            Option::from(pallas::Base::from_repr(lo)).expect("128-bit limb is canonical"),
            Option::from(pallas::Base::from_repr(hi)).expect("128-bit limb is canonical"),
        ]
    }

    /// Constant-length Poseidon hash matching the circuit gadget.
    pub fn hash<const N: usize>(inputs: [pallas::Base; N]) -> pallas::Base {
        Hash::<pallas::Base, P128Pow5T3, ConstantLength<N>, WIDTH, RATE>::init().hash(inputs)
    }

    /// Hashes a Merkle node.
    pub fn merkle_node(left: &pallas::Base, right: &pallas::Base) -> pallas::Base {
        hash::<MERKLE_INPUTS>([*left, *right])
    }

    /// Derives the nullifier.
    pub fn nullifier(
        nk: &pallas::Base,
        rho: &pallas::Base,
        psi: &pallas::Base,
        cm: &pallas::Base,
    ) -> pallas::Base {
        hash([*nk, *rho, *psi, *cm])
    }

    /// Commits to a note's receiver and plaintext fields.
    pub fn note_commitment(
        g_d: &pallas::Point,
        pk_d: &pallas::Point,
        asset: &[pallas::Base; 2],
        value: u64,
        rho: &pallas::Base,
        psi: &pallas::Base,
        rcm: &pallas::Base,
    ) -> pallas::Base {
        let (g_x, g_y) = affine_coords(g_d);
        let (pk_x, pk_y) = affine_coords(pk_d);
        hash([
            g_x,
            g_y,
            pk_x,
            pk_y,
            asset[0],
            asset[1],
            pallas::Base::from(value),
            *rho,
            *psi,
            *rcm,
        ])
    }

    /// Returns affine coordinates, encoding identity as `(0, 0)`.
    pub fn affine_coords(point: &pallas::Point) -> (pallas::Base, pallas::Base) {
        super::super::generator::affine_coords(point)
    }
}

/// Crypto primitive failures used while assembling action public inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A value cannot be represented by the signed action commitment.
    #[error("value exceeds the supported signed range")]
    ValueOverflow,
}
