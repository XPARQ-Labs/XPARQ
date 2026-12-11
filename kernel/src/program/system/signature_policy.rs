//! Stateless system authorization program. An instance is configured by the
//! canonical scheme/public-key hash. The key is revealed in its spending proof.
use crate::program::{AccountAuthorization, AuthorizationCommitment, ProgramId};
use crypto::{program_id_from_public_key, verify};

pub fn authorize(
    instance: ProgramId,
    commitment: &AuthorizationCommitment,
    proof: &AccountAuthorization,
    height: u64,
) -> bool {
    if !proof.active_at_height(height) {
        return false;
    }
    let identity =
        program_id_from_public_key(&proof.public_key).is_ok_and(|identity| identity == instance);
    identity && verify(&proof.public_key, commitment.as_bytes(), &proof.signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto::{AccountSignatureScheme, HashDomain, SigningSeed, domain};

    #[test]
    fn unsalted_policy_rejects_the_legacy_identity_even_with_a_valid_signature() {
        let seed = SigningSeed::new(AccountSignatureScheme::MlDsa44, Box::new([14; 32]));
        let public_key = seed.public_key();
        let instance = program_id_from_public_key(&public_key).unwrap();
        let commitment = AuthorizationCommitment::from_bytes([8; crypto::HASH_SIZE]);
        let proof = AccountAuthorization {
            public_key,
            signature: seed.sign(commitment.as_bytes()),
        };
        assert!(authorize(instance, &commitment, &proof, 0));
        for legacy_suffix in [[0; 16], [1; 16]] {
            let mut material = b"xparq:signature-policy:v3".to_vec();
            material.push(proof.public_key.scheme().id());
            material.extend_from_slice(&proof.public_key.bytes);
            material.extend_from_slice(&legacy_suffix);
            let legacy_instance =
                ProgramId(domain(HashDomain::ProgramAccount, &material).into_bytes());
            assert_ne!(legacy_instance, instance);
            assert!(!authorize(legacy_instance, &commitment, &proof, 0));
        }
        let other = SigningSeed::new(AccountSignatureScheme::MlDsa44, Box::new([15; 32]));
        let wrong_signature = AccountAuthorization {
            public_key: proof.public_key,
            signature: other.sign(commitment.as_bytes()),
        };
        assert!(!authorize(instance, &commitment, &wrong_signature, 0));
    }
}
