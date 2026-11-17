//! Key generation, proving and verifying for a bundle of actions.
//!
//! One proof covers every action of a transaction: the same circuit is
//! instantiated once per action and Halo2 proves them together. Keys are
//! deterministic functions of the circuit, so every node derives the same
//! keys; the verifying key is pinned by hash in the tests.

use group::Group;
use halo2_proofs::plonk::{
    self, SingleVerifier, VerificationStrategy, create_proof, keygen_pk, keygen_vk, verify_proof,
};
use halo2_proofs::poly::commitment::{Guard, MSM, Params};
use halo2_proofs::transcript::{Blake2bRead, Blake2bWrite, Challenge255, EncodedChallenge};
use pasta_curves::vesta;
use rand_core_halo2::{CryptoRng, RngCore};

use super::action::{ActionCircuit, ActionWitness, K, PublicInputs};
use super::crypto::Error as CryptoError;
use pasta_curves::pallas::Base as Fp;

/// Errors returned while creating or verifying a shielded transfer proof.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum Error {
    /// Halo2 reported a proving or key generation error.
    #[error("Halo2: {0}")]
    Halo2(String),
    /// Public inputs could not be derived from the supplied witness.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// Action witness and public input counts are empty or do not match.
    #[error("action witnesses and public inputs must have the same non-zero length")]
    CountMismatch,
    /// The proof or action commitment bundle failed validation.
    #[error("shielded transfer proof verification failed")]
    InvalidProof,
}

impl From<plonk::Error> for Error {
    fn from(error: plonk::Error) -> Self {
        Self::Halo2(error.to_string())
    }
}

/// The commitment scheme parameters, shared by both keys.
fn params() -> Params<vesta::Affine> {
    static PARAMETERS: std::sync::OnceLock<Params<vesta::Affine>> = std::sync::OnceLock::new();
    PARAMETERS.get_or_init(|| Params::new(K)).clone()
}

/// Versioned XPARQ shielded transaction proof envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShieldedTransferProof(Vec<u8>);

impl ShieldedTransferProof {
    const MAGIC: &'static [u8; 4] = b"XPZ1";

    /// Wraps an action proof in the version marker.
    pub fn new(action: &Proof) -> Result<Self, Error> {
        if action.as_bytes().is_empty() {
            return Err(Error::CountMismatch);
        }
        let mut bytes = Vec::with_capacity(Self::MAGIC.len() + action.as_bytes().len());
        bytes.extend_from_slice(Self::MAGIC);
        bytes.extend_from_slice(action.as_bytes());
        Ok(Self(bytes))
    }

    /// Creates a shielded transaction proof from its action witnesses.
    pub fn create(
        action_pk: &ProvingKey,
        action_witnesses: &[ActionWitness],
        action_public: &[PublicInputs],
        rng: impl RngCore + CryptoRng,
    ) -> Result<Self, Error> {
        validate_bundle(action_public)?;
        Self::new(&Proof::create(
            action_pk,
            action_witnesses,
            action_public,
            rng,
        )?)
    }

    /// Parses the canonical versioned transaction proof envelope.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, Error> {
        if bytes.len() <= Self::MAGIC.len() || &bytes[..Self::MAGIC.len()] != Self::MAGIC {
            return Err(Error::InvalidProof);
        }
        Ok(Self(bytes))
    }

    /// The canonical serialized v1 proof envelope.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Returns the action proof carried by the v1 envelope.
    pub fn proof(&self) -> Result<Proof, Error> {
        if self.0.len() <= Self::MAGIC.len() || &self.0[..Self::MAGIC.len()] != Self::MAGIC {
            return Err(Error::InvalidProof);
        }
        Ok(Proof::from_bytes(self.0[Self::MAGIC.len()..].to_vec()))
    }

    /// Verifies the transfer proof and its public action commitments.
    pub fn verify(&self, vk: &VerifyingKey, action_public: &[PublicInputs]) -> Result<(), Error> {
        self.proof()?.verify(vk, action_public)
    }
}

/// The proving key with its parameters.
#[derive(Debug)]
pub struct ProvingKey {
    params: Params<vesta::Affine>,
    pk: plonk::ProvingKey<vesta::Affine>,
}

impl ProvingKey {
    /// Generates the proving key for the action circuit.
    ///
    /// # Errors
    /// Propagates key generation errors.
    pub fn build() -> Result<Self, Error> {
        let params = params();
        let vk = keygen_vk(&params, &ActionCircuit::default())?;
        let pk = keygen_pk(&params, vk, &ActionCircuit::default())?;
        Ok(Self { params, pk })
    }

    /// The matching verifying key.
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey {
            params: self.params.clone(),
            vk: self.pk.get_vk().clone(),
        }
    }
}

/// The verifying key with its parameters.
#[derive(Debug)]
pub struct VerifyingKey {
    params: Params<vesta::Affine>,
    vk: plonk::VerifyingKey<vesta::Affine>,
}

impl VerifyingKey {
    /// Generates the verifying key for the action circuit.
    ///
    /// # Errors
    /// Propagates key generation errors.
    pub fn build() -> Result<Self, Error> {
        let params = params();
        let vk = keygen_vk(&params, &ActionCircuit::default())?;
        Ok(Self { params, vk })
    }

    /// A stable textual description of the circuit and key, for pinning.
    pub fn pinned_description(&self) -> String {
        format!("{:#?}", self.vk.pinned())
    }
}

/// A proof over one or more actions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof(Vec<u8>);

impl Proof {
    /// Wraps proof bytes received from the network.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// The proof bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Proves every action. `public` must line up with `witnesses`.
    ///
    /// # Errors
    /// Returns [`Error::CountMismatch`] on unequal or empty inputs, or a
    /// proving system error.
    pub fn create(
        pk: &ProvingKey,
        witnesses: &[ActionWitness],
        public: &[PublicInputs],
        rng: impl RngCore + CryptoRng,
    ) -> Result<Self, Error> {
        if witnesses.is_empty() || witnesses.len() != public.len() {
            return Err(Error::CountMismatch);
        }
        validate_bundle(public)?;
        let circuits: Vec<ActionCircuit> =
            witnesses.iter().cloned().map(ActionCircuit::new).collect();
        let mut transcript = Blake2bWrite::<_, vesta::Affine, Challenge255<_>>::init(Vec::new());
        with_instances(public, |instances| {
            create_proof(
                &pk.params,
                &pk.pk,
                &circuits,
                instances,
                rng,
                &mut transcript,
            )
        })?;
        Ok(Self(transcript.finalize()))
    }

    /// Verifies the proof against the public inputs of every action.
    ///
    /// # Errors
    /// Returns [`Error::InvalidProof`] if verification fails.
    pub fn verify(&self, vk: &VerifyingKey, public: &[PublicInputs]) -> Result<(), Error> {
        if public.is_empty() {
            return Err(Error::CountMismatch);
        }
        validate_bundle(public)?;
        let strategy = SingleVerifier::new(&vk.params);
        let mut remaining = self.0.as_slice();
        {
            let mut transcript =
                Blake2bRead::<_, vesta::Affine, Challenge255<_>>::init(&mut remaining);
            with_instances(public, |instances| {
                verify_proof(&vk.params, &vk.vk, strategy, instances, &mut transcript)
            })
            .map_err(|_| Error::InvalidProof)?;
        }
        if !remaining.is_empty() {
            return Err(Error::InvalidProof);
        }
        Ok(())
    }
}

/// Validates all public action instances for one transaction before proving or
/// verification. This checks shared anchor, delta, aggregate data, and point sum.
pub fn validate_bundle(public: &[PublicInputs]) -> Result<(), Error> {
    let Some(first) = public.first().copied() else {
        return Err(Error::CountMismatch);
    };
    let mut sum = pasta_curves::pallas::Point::identity();
    for action in public {
        if action.anchor != first.anchor
            || action.asset != first.asset
            || action.cv_net_total != first.cv_net_total
            || action.net_sign != first.net_sign
            || action.transparent_delta != first.transparent_delta
        {
            return Err(Error::InvalidProof);
        }
        sum += action.cv_net;
    }
    if sum != first.cv_net_total {
        return Err(Error::InvalidProof);
    }
    Ok(())
}

/// Verifies many proofs at once, amortizing the expensive part of
/// verification across a block.
pub struct ProofBatch {
    items: Vec<(Proof, Vec<PublicInputs>)>,
}

impl ProofBatch {
    /// An empty batch.
    pub fn new() -> Self {
        Self { items: Vec::new() }
    }

    /// Number of queued proofs.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether nothing is queued.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Queues a proof with the public inputs of its actions.
    ///
    /// # Errors
    /// Returns [`Error::CountMismatch`] on empty public inputs.
    pub fn add(&mut self, proof: &Proof, public: &[PublicInputs]) -> Result<(), Error> {
        if public.is_empty() {
            return Err(Error::CountMismatch);
        }
        validate_bundle(public)?;
        self.items.push((proof.clone(), public.to_vec()));
        Ok(())
    }

    /// Verifies everything queued. An empty batch verifies trivially.
    ///
    /// # Errors
    /// Returns [`Error::InvalidProof`] if any queued proof is wrong; the
    /// batch does not say which one.
    pub fn verify(self, vk: &VerifyingKey) -> Result<(), Error> {
        use ff::Field;
        let mut accumulated = vk.params.empty_msm();
        for (proof, public) in self.items {
            let mut remaining = proof.as_bytes();
            let msm = {
                let mut transcript =
                    Blake2bRead::<_, vesta::Affine, Challenge255<_>>::init(&mut remaining);
                with_instances(&public, |instances| {
                    verify_proof(
                        &vk.params,
                        &vk.vk,
                        BatchMsm(vk.params.empty_msm()),
                        instances,
                        &mut transcript,
                    )
                })
                .map_err(|_| Error::InvalidProof)?
            };
            if !remaining.is_empty() {
                return Err(Error::InvalidProof);
            }
            accumulated.scale(Fp::random(rand_core_halo2::OsRng));
            accumulated.add_msm(&msm);
        }
        if accumulated.eval() {
            Ok(())
        } else {
            Err(Error::InvalidProof)
        }
    }
}

// Keep the transcript exhaustion check outside Halo2's batch verifier, which
// otherwise accepts a valid proof prefix followed by arbitrary trailing bytes.
struct BatchMsm<'a>(MSM<'a, vesta::Affine>);
impl<'a> VerificationStrategy<'a, vesta::Affine> for BatchMsm<'a> {
    type Output = MSM<'a, vesta::Affine>;
    fn process<E: EncodedChallenge<vesta::Affine>>(
        self,
        f: impl FnOnce(MSM<'a, vesta::Affine>) -> Result<Guard<'a, vesta::Affine, E>, plonk::Error>,
    ) -> Result<Self::Output, plonk::Error> {
        Ok(f(self.0)?.use_challenges())
    }
}

impl Default for ProofBatch {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for ProofBatch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProofBatch")
            .field("count", &self.len())
            .finish_non_exhaustive()
    }
}

/// Builds the nested instance slices Halo2 borrows and runs `f` on them.
fn with_instances<R>(public: &[PublicInputs], f: impl FnOnce(&[&[&[Fp]]]) -> R) -> R {
    let owned: Vec<Vec<Vec<Fp>>> = public.iter().map(PublicInputs::to_instance).collect();
    let columns: Vec<Vec<&[Fp]>> = owned
        .iter()
        .map(|circuit| circuit.iter().map(Vec::as_slice).collect())
        .collect();
    let circuits: Vec<&[&[Fp]]> = columns.iter().map(Vec::as_slice).collect();
    f(&circuits)
}
