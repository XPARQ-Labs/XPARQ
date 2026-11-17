use super::*;
use ff::{Field, FromUniformBytes, PrimeField};
use halo2_proofs::dev::MockProver;
use pasta_curves::arithmetic::CurveExt;
use pasta_curves::pallas;

fn shield_witness() -> (ActionWitness, PublicInputs) {
    let ask = pallas::Scalar::from(3);
    let ak = crypto::curve::Generator::SpendAuth.point() * ask;
    let nk = pallas::Base::from(5);
    let rivk = pallas::Base::from(7);
    let ivk_base = crypto::poseidon::hash([crypto::poseidon::affine_coords(&ak).0, nk, rivk]);
    let mut wide = [0; 64];
    wide[..32].copy_from_slice(&ivk_base.to_repr());
    let ivk = pallas::Scalar::from_uniform_bytes(&wide);
    let g_d = pallas::Point::hash_to_curve("xparq:test:receiver")(b"shielded");
    let pk_d = g_d * ivk;
    let old = NoteWitness {
        asset: asset_to_fields(&[0; 32]),
        g_d,
        pk_d,
        value: 0,
        rho: pallas::Base::from(13),
        psi: pallas::Base::from(17),
        rcm: pallas::Base::from(19),
    };
    let spend = SpendWitness {
        note: old,
        path: MerklePath::new(0, [pallas::Base::ZERO; MERKLE_DEPTH]),
        ak,
        nk,
        rivk,
        ask,
        alpha: pallas::Scalar::from(23),
    };
    let output = NoteWitness {
        value: 42,
        rho: spend.nullifier(),
        ..old
    };
    let esk = pallas::Scalar::from(29);
    let shared = output.pk_d * esk;
    let (gx, gy) = crypto::poseidon::affine_coords(&g_d);
    let (px, py) = crypto::poseidon::affine_coords(&pk_d);
    let plaintext = [
        gx,
        gy,
        px,
        py,
        pallas::Base::from(42),
        output.psi,
        output.rcm,
    ];
    let ciphertext =
        core::array::from_fn(|i| plaintext[i] + note_encryption_mask(&shared, output.rho, i));
    let encryption = NoteEncryptionWitness {
        esk,
        ciphertext,
        tag: note_encryption_tag(&shared, output.rho, &ciphertext),
    };
    let witness = ActionWitness {
        spend,
        output,
        encryption,
        rcv: pallas::Scalar::from(31),
        transaction_net: 42,
        transaction_rcv: pallas::Scalar::from(31),
        transaction_negative: true,
        transparent_delta: 42,
    };
    let public = PublicInputs::from_witness(pallas::Base::ZERO, &witness).unwrap();
    (witness, public)
}

fn satisfies(witness: ActionWitness, public: PublicInputs) -> bool {
    MockProver::run(K, &ActionCircuit::new(witness), public.to_instance())
        .unwrap()
        .verify()
        .is_ok()
}

#[test]
fn shielded_circuit_binds_ciphertext_commitment_authority_asset_and_value() {
    let (witness, public) = shield_witness();
    assert!(satisfies(witness.clone(), public));

    // A malicious prover authenticates encryption of a different trapdoor,
    // retaining the original note commitment. It must fail the shared-cell constraint.
    let mut wrong_rcm = witness.clone();
    wrong_rcm.encryption.ciphertext[6] += pallas::Base::ONE;
    let shared = wrong_rcm.output.pk_d * wrong_rcm.encryption.esk;
    wrong_rcm.encryption.tag = note_encryption_tag(
        &shared,
        wrong_rcm.output.rho,
        &wrong_rcm.encryption.ciphertext,
    );
    let mut wrong_public = public;
    wrong_public.encrypted_note_digest = super::action::encrypted_note_digest(&wrong_rcm);
    assert!(!satisfies(wrong_rcm, wrong_public));

    let mut wrong_ask = witness.clone();
    wrong_ask.spend.ask += pallas::Scalar::ONE;
    assert!(!satisfies(wrong_ask, public));
    let mut wrong_asset = public;
    wrong_asset.asset[1] += pallas::Base::ONE;
    assert!(!satisfies(witness.clone(), wrong_asset));
    let mut wrong_delta = public;
    wrong_delta.transparent_delta += 1;
    assert!(!satisfies(witness, wrong_delta));
}

#[test]
fn shielded_asset_encoding_matches_frozen_vectors() {
    let fixture = include_str!("../../../tests/vectors/shielded_asset_id_v1.txt");
    let get = |key: &str| -> Vec<u8> {
        let encoded = fixture
            .lines()
            .find_map(|line| line.strip_prefix(key).and_then(|s| s.strip_prefix(' ')))
            .unwrap();
        encoded
            .as_bytes()
            .chunks_exact(2)
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect()
    };
    for (id, low, high) in [
        ("asset_id", "asset_lo", "asset_hi"),
        ("asset_id_max", "asset_max_lo", "asset_max_hi"),
    ] {
        let fields = asset_to_fields(&get(id).try_into().unwrap());
        assert_eq!(fields[0].to_repr().as_slice(), get(low));
        assert_eq!(fields[1].to_repr().as_slice(), get(high));
    }
}

#[test]
fn shielded_verifying_key_matches_protocol_fingerprint() {
    let key = VerifyingKey::build().unwrap();
    let actual = ::crypto::domain(
        ::crypto::HashDomain::Raw,
        key.pinned_description().as_bytes(),
    )
    .into_bytes();
    assert_eq!(actual, crate::shielded::SHIELDED_CIRCUIT_FINGERPRINT);
}
