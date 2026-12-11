extern crate self as wallet;

mod memory;
pub mod native;

use bip39::{Language, Mnemonic};

use kernel::crypto::{
    ProgramId, PublicKey, Signature, SigningSeed, hash_bytes, program_id_from_public_key,
    program_id_from_string, program_id_to_string,
};

use serde::{Deserialize, Serialize};

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const WALLET_FILE_VERSION: u32 = 3;
/// Binary wallet container marker. The following bytes are canonical Borsh.
const WALLET_DAT_MAGIC: &[u8; 8] = b"XPQWAL01";

pub const BIP39_MNEMONIC_DEFAULT_WORDS: usize = 12;

pub const BIP39_MNEMONIC_12_ENTROPY_BYTES: usize = 16;

pub const BIP39_MNEMONIC_24_ENTROPY_BYTES: usize = 32;

pub fn harden_process_memory() -> Result<(), String> {
    memory::harden_process_memory()
}

#[derive(Debug)]

pub struct AccountWallet {
    pub mnemonic: Option<String>,

    pub program_id: ProgramId,

    pub public_key: PublicKey,

    signing_seed: SigningSeed,
}

impl Drop for AccountWallet {
    fn drop(&mut self) {
        self.mnemonic.zeroize();
    }
}

#[derive(
    Deserialize, Serialize, borsh::BorshSerialize, borsh::BorshDeserialize, Zeroize, ZeroizeOnDrop,
)]
#[serde(deny_unknown_fields)]

struct WalletFile {
    version: u32,
    program_id: String,

    mnemonic: String,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    signature_account: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    public_key: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    private_key: Option<String>,
}

#[derive(Deserialize)]

struct WalletHeader {
    program_id: String,
}

pub fn wallet_program_id_from_file_bytes(bytes: &[u8]) -> Result<ProgramId, String> {
    let payload = wallet_payload(bytes)?;
    let program_id = if bytes.starts_with(WALLET_DAT_MAGIC) {
        let wallet_file: WalletFile = borsh::from_slice(payload)
            .map_err(|error| format!("failed to parse wallet.dat: {error}"))?;
        wallet_file.program_id.clone()
    } else {
        let header: WalletHeader = serde_json::from_slice(payload)
            .map_err(|error| format!("failed to parse wallet: {error}"))?;
        header.program_id
    };
    program_id_from_string(&program_id)
        .map_err(|error| format!("invalid wallet program_id: {error}"))
}

pub fn account_wallet_file_bytes(wallet: &AccountWallet) -> Result<Zeroizing<Vec<u8>>, String> {
    let mnemonic = wallet
        .mnemonic
        .as_deref()
        .ok_or_else(|| "wallet has no mnemonic recovery material".to_string())?;

    decode_bip39_mnemonic(mnemonic)?;

    wallet.validate_account_metadata()?;
    let wallet_file = WalletFile {
        version: WALLET_FILE_VERSION,
        program_id: program_id_to_string(&wallet.program_id),

        mnemonic: mnemonic.to_string(),

        signature_account: Some(wallet.account().as_str().to_string()),

        public_key: Some(hex::encode(&wallet.public_key.bytes)),

        private_key: Some({
            let seed = wallet.signing_seed.dangerous_export_seed();

            hex::encode(&seed[..])
        }),
    };

    let payload = borsh::to_vec(&wallet_file)
        .map(Zeroizing::new)
        .map_err(|error| format!("failed to encode wallet file: {error}"))?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(WALLET_DAT_MAGIC.len() + payload.len()));
    bytes.extend_from_slice(WALLET_DAT_MAGIC);
    bytes.extend_from_slice(&payload);
    Ok(bytes)
}

pub fn account_wallet_from_file_bytes(bytes: &[u8]) -> Result<AccountWallet, String> {
    let payload = wallet_payload(bytes)?;
    let wallet_file: WalletFile = if bytes.starts_with(WALLET_DAT_MAGIC) {
        borsh::from_slice(payload)
            .map_err(|error| format!("failed to parse wallet.dat: {error}"))?
    } else {
        serde_json::from_slice(payload)
            .map_err(|error| format!("failed to parse wallet: {error}"))?
    };

    let account = wallet_file
        .signature_account
        .as_deref()
        .ok_or("wallet file does not contain a signature account")?
        .parse::<Signature>()
        .map_err(str::to_string)?;

    let mut wallet = account_wallet_from_bip39_mnemonic(&wallet_file.mnemonic, account)?;

    wallet.validate_account_metadata()?;
    let stored_program_id = program_id_from_string(&wallet_file.program_id)
        .map_err(|error| format!("invalid wallet program_id: {error}"))?;

    if wallet.program_id != stored_program_id {
        return Err(
            "wallet program-id does not match its mnemonic and signature account".to_string(),
        );
    }

    if let Some(public_key) = wallet_file.public_key.as_deref()
        && public_key != hex::encode(&wallet.public_key.bytes)
    {
        return Err("wallet public key does not match its mnemonic and signature account".into());
    }

    if let Some(private_key) = wallet_file.private_key.as_deref() {
        let expected_private_key = {
            let seed = wallet.signing_seed.dangerous_export_seed();

            Zeroizing::new(hex::encode(&seed[..]))
        };

        if private_key != expected_private_key.as_str() {
            return Err(
                "wallet private key does not match its mnemonic and signature account".into(),
            );
        }
    }

    wallet.mnemonic = Some(wallet_file.mnemonic.clone());

    Ok(wallet)
}

pub fn wallet_file_signature_account(bytes: &[u8]) -> Result<Option<Signature>, String> {
    let payload = wallet_payload(bytes)?;
    let wallet_file: WalletFile = if bytes.starts_with(WALLET_DAT_MAGIC) {
        borsh::from_slice(payload)
            .map_err(|error| format!("failed to parse wallet.dat: {error}"))?
    } else {
        serde_json::from_slice(payload)
            .map_err(|error| format!("failed to parse wallet: {error}"))?
    };

    wallet_file
        .signature_account
        .as_deref()
        .map(|account| account.parse::<Signature>().map_err(str::to_string))
        .transpose()
}

fn wallet_payload(bytes: &[u8]) -> Result<&[u8], String> {
    let version;
    let payload;
    if let Some(binary) = bytes.strip_prefix(WALLET_DAT_MAGIC) {
        // Check the positional Borsh version before interpreting any v3 fields.
        let encoded_version: [u8; 4] = binary
            .get(..4)
            .ok_or("wallet.dat payload is missing its version")?
            .try_into()
            .map_err(|_| "wallet.dat payload has an invalid version")?;
        version = u32::from_le_bytes(encoded_version);
        payload = binary;
    } else {
        #[derive(Deserialize)]
        struct Version {
            version: u32,
        }
        let header: Version = serde_json::from_slice(bytes)
            .map_err(|error| format!("failed to parse wallet version: {error}"))?;
        version = header.version;
        payload = bytes;
    }
    if version != WALLET_FILE_VERSION {
        return Err(format!(
            "unsupported wallet file version {version}; wallet version 3 uses a new account \
             identity and authorization protocol. Restore the mnemonic with its original \
             signature scheme into a new wallet file. Addresses have changed; old funds \
             are not migrated automatically. Preserve the original wallet and its backup."
        ));
    }
    Ok(payload)
}

pub fn generate_bip39_mnemonic(words: usize) -> Result<Zeroizing<String>, String> {
    let entropy_len = match words {
        12 => BIP39_MNEMONIC_12_ENTROPY_BYTES,

        24 => BIP39_MNEMONIC_24_ENTROPY_BYTES,

        _ => return Err("mnemonic words must be 12 or 24".to_string()),
    };

    let mut entropy = Zeroizing::new(vec![0_u8; entropy_len]);

    getrandom::fill(&mut entropy)
        .map_err(|error| format!("secure random generation failed: {error}"))?;

    encode_bip39_mnemonic(&entropy).map(Zeroizing::new)
}

pub fn account_wallet_from_bip39_mnemonic(
    phrase: &str,

    account: Signature,
) -> Result<AccountWallet, String> {
    let entropy = decode_bip39_mnemonic(phrase)?;

    let mut tag = Vec::from(b"XPARQ_WALLET_SIGNATURE_ACCOUNT".as_slice());

    tag.push(account.id());

    let seed = tagged_wallet_hash(&tag, &entropy);

    let mut boxed_seed = Box::new([0_u8; 32]);

    boxed_seed.copy_from_slice(seed.as_ref());

    let signing_seed = SigningSeed::new(account, boxed_seed);

    let public_key = signing_seed.public_key();

    Ok(AccountWallet {
        mnemonic: None,

        program_id: program_id_from_public_key(&public_key).map_err(|error| error.to_string())?,

        public_key,
        signing_seed,
    })
}

pub fn encode_bip39_mnemonic(entropy: &[u8]) -> Result<String, String> {
    Mnemonic::from_entropy_in(Language::English, entropy)
        .map(|mnemonic| mnemonic.to_string())
        .map_err(|error| format!("failed to encode mnemonic: {error}"))
}

pub fn decode_bip39_mnemonic(phrase: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let normalized = Zeroizing::new(
        phrase
            .split_whitespace()
            .map(str::to_ascii_lowercase)
            .collect::<Vec<_>>()
            .join(" "),
    );

    let word_count = normalized.split_whitespace().count();

    if !matches!(word_count, 12 | 24) {
        return Err("invalid bip39 mnemonic: expected 12 or 24 words".to_string());
    }

    Mnemonic::parse_in_normalized(Language::English, &normalized)
        .map(|mnemonic| Zeroizing::new(mnemonic.to_entropy()))
        .map_err(|error| format!("invalid bip39 mnemonic: {error}"))
}

fn tagged_wallet_hash(tag: &[u8], bytes: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut payload = Zeroizing::new(Vec::with_capacity(tag.len() + bytes.len()));

    payload.extend_from_slice(tag);

    payload.extend_from_slice(bytes);

    Zeroizing::new(hash_bytes(&payload).0)
}

impl AccountWallet {
    fn validate_account_metadata(&self) -> Result<(), String> {
        let expected =
            program_id_from_public_key(&self.public_key).map_err(|error| error.to_string())?;
        if expected != self.program_id {
            return Err("wallet program-id does not match its public key".into());
        }
        Ok(())
    }

    pub const fn account(&self) -> Signature {
        self.signing_seed.account()
    }

    /// Sign a native XPQ.Transfer ProgramCall, binding its transfer and fee.
    /// Set payment.with_anchor(block_hash) to a canonical block containing all inputs.
    pub fn sign_xpq_transfer(
        &self,
        payment: kernel::program::CoinTransition,
    ) -> Result<kernel::program::AuthorizedProgramInvocation, String> {
        self.sign_program_call(extension::coin_program::transfer_call(), payment)
    }

    /// Bind the extension call and its XPQ payment in one authorization.
    pub fn sign_program_call(
        &self,
        call: extension::script::call::ProgramCall,
        payment: kernel::program::CoinTransition,
    ) -> Result<kernel::program::AuthorizedProgramInvocation, String> {
        self.validate_account_metadata()?;
        let signer = self.program_id;
        let chain = kernel::genesis::chain_context().map_err(|e| e.to_string())?;
        let commitment =
            kernel::program::program_invocation_commitment(signer, &call, &payment, chain)
                .map_err(|e| e.to_string())?;
        Ok(kernel::program::AuthorizedProgramInvocation {
            signer,
            call,
            payment,
            authorization: kernel::program::AccountAuthorization {
                public_key: self.public_key.clone(),
                signature: self.signing_seed.sign(commitment.as_bytes()),
            },
        })
    }

    pub fn sign_deploy_program(
        &self,
        deploy: kernel::program::DeployProgram,
        payment: kernel::program::CoinTransition,
    ) -> Result<kernel::operation::AuthorizedDeployProgram, String> {
        if deploy.owner != self.program_id {
            return Err("deploy owner does not match wallet program_id".into());
        }
        self.validate_account_metadata()?;
        let chain = kernel::genesis::chain_context().map_err(|e| e.to_string())?;
        let mut signed = kernel::operation::AuthorizedDeployProgram {
            deploy,
            payment,
            authorization: kernel::program::AccountAuthorization {
                public_key: self.public_key.clone(),
                signature: kernel::crypto::AccountSignature {
                    account: self.account(),
                    bytes: vec![0; self.account().signature_size()],
                },
            },
        };
        let commitment = signed.commitment(chain).map_err(|e| e.to_string())?;
        signed.authorization.signature = self.signing_seed.sign(commitment.as_bytes());
        Ok(signed)
    }
}

#[cfg(test)]

mod tests {

    use super::*;

    fn wallet_json(bytes: &[u8]) -> serde_json::Value {
        let file: WalletFile = borsh::from_slice(wallet_payload(bytes).unwrap()).unwrap();
        serde_json::to_value(&file).unwrap()
    }

    #[test]
    fn wallet_v3_dat_roundtrip_and_json_schema() {
        let phrase = encode_bip39_mnemonic(&[22; BIP39_MNEMONIC_12_ENTROPY_BYTES]).unwrap();
        let mut wallet = account_wallet_from_bip39_mnemonic(&phrase, Signature::MlDsa44).unwrap();
        wallet.mnemonic = Some(phrase);
        let dat = account_wallet_file_bytes(&wallet).unwrap();
        assert!(dat.starts_with(WALLET_DAT_MAGIC));
        assert_eq!(
            &dat[WALLET_DAT_MAGIC.len()..WALLET_DAT_MAGIC.len() + 4],
            &3u32.to_le_bytes()
        );
        let restored = account_wallet_from_file_bytes(&dat).unwrap();
        assert_eq!(restored.program_id, wallet.program_id);
        assert_eq!(restored.public_key, wallet.public_key);
        assert_eq!(
            wallet_program_id_from_file_bytes(&dat).unwrap(),
            wallet.program_id
        );
        assert_eq!(
            wallet_file_signature_account(&dat).unwrap(),
            Some(Signature::MlDsa44)
        );

        let json = wallet_json(&dat);
        let keys = json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            keys,
            std::collections::BTreeSet::from([
                "version",
                "program_id",
                "mnemonic",
                "signature_account",
                "public_key",
                "private_key",
            ])
        );
        assert_eq!(json["version"], 3);
        let json_bytes = serde_json::to_vec(&json).unwrap();
        assert_eq!(
            account_wallet_from_file_bytes(&json_bytes)
                .unwrap()
                .program_id,
            wallet.program_id
        );
        assert_eq!(
            wallet_program_id_from_file_bytes(&json_bytes).unwrap(),
            wallet.program_id
        );
        assert_eq!(
            wallet_file_signature_account(&json_bytes).unwrap(),
            Some(Signature::MlDsa44)
        );
    }

    #[test]
    fn legacy_wallet_versions_are_rejected_before_new_fields_are_decoded() {
        for version in [0u32, 1, 2] {
            // Deliberately invalid positional fields verify that version rejection comes first.
            let mut binary = WALLET_DAT_MAGIC.to_vec();
            binary.extend_from_slice(&version.to_le_bytes());
            binary.extend_from_slice(&[0xff; 16]);
            let json = serde_json::to_vec(&serde_json::json!({
                "version": version,
                "account_salt": "11".repeat(16),
                "account_salts": ["00".repeat(16), "11".repeat(16)],
                "program_id": "legacy-id-must-not-be-remapped",
                "mnemonic": "legacy fields must not be interpreted as wallet v3",
            }))
            .unwrap();
            for bytes in [binary, json] {
                let original = bytes.clone();
                let errors = [
                    account_wallet_from_file_bytes(&bytes).unwrap_err(),
                    wallet_program_id_from_file_bytes(&bytes).unwrap_err(),
                    wallet_file_signature_account(&bytes).unwrap_err(),
                ];
                for error in errors {
                    assert!(
                        error.contains(&format!("unsupported wallet file version {version}")),
                        "{error}"
                    );
                    assert!(error.contains("Restore the mnemonic"), "{error}");
                    assert!(error.contains("Addresses have changed"), "{error}");
                }
                assert_eq!(bytes, original);
            }
        }
        assert!(account_wallet_from_file_bytes(WALLET_DAT_MAGIC).is_err());
    }

    #[test]
    fn one_key_restores_one_identity_and_rejects_mismatched_program_id() {
        let phrase = encode_bip39_mnemonic(&[19; 16]).unwrap();
        for scheme in [Signature::MlDsa44, Signature::MlDsa65, Signature::MlDsa87] {
            let mut wallet = account_wallet_from_bip39_mnemonic(&phrase, scheme).unwrap();
            wallet.mnemonic = Some(phrase.clone());
            let restored_key = account_wallet_from_bip39_mnemonic(&phrase, scheme).unwrap();
            assert_eq!(wallet.program_id, restored_key.program_id);
            assert_eq!(wallet.public_key, restored_key.public_key);
            let bytes = account_wallet_file_bytes(&wallet).unwrap();
            let restored = account_wallet_from_file_bytes(&bytes).unwrap();
            assert_eq!(restored.program_id, wallet.program_id);
            assert_eq!(restored.public_key, wallet.public_key);

            let mut json = wallet_json(&bytes);
            json["program_id"] = "00".repeat(32).into();
            assert!(
                account_wallet_from_file_bytes(&serde_json::to_vec(&json).unwrap())
                    .unwrap_err()
                    .contains("program-id does not match")
            );
            wallet.program_id = ProgramId::ZERO;
            assert!(
                account_wallet_file_bytes(&wallet)
                    .unwrap_err()
                    .contains("program-id does not match")
            );
        }
    }

    #[test]
    fn distinct_wallets_spend_and_deploy_without_cross_owner_authority() {
        use kernel::{
            common::{Height, Owner},
            ledger::{CoinUtxo, LedgerState},
            monetary::coin::{CoinOutput, CoinShare, Zeno},
            operation::BlockOperation,
            program::{CoinTransition, DeployProgram},
        };
        let phrase = encode_bip39_mnemonic(&[20; 16]).unwrap();
        let alice = account_wallet_from_bip39_mnemonic(&phrase, Signature::MlDsa44).unwrap();
        let other_phrase = encode_bip39_mnemonic(&[21; 16]).unwrap();
        let bob = account_wallet_from_bip39_mnemonic(&other_phrase, Signature::MlDsa44).unwrap();
        assert_ne!(alice.public_key, bob.public_key);
        assert_ne!(alice.program_id, bob.program_id);
        let input_a = CoinShare::from_sequence(1);
        let input_b = CoinShare::from_sequence(2);
        let coins = std::collections::BTreeMap::from([
            (
                input_a,
                CoinUtxo {
                    amount: Zeno::from_zeno(1_000_000),
                    owner: Owner::Program(alice.program_id),
                },
            ),
            (
                input_b,
                CoinUtxo {
                    amount: Zeno::from_zeno(1_000_000),
                    owner: Owner::Program(bob.program_id),
                },
            ),
        ]);
        let empty = LedgerState::default();
        let mut state: LedgerState = borsh::from_slice(
            &borsh::to_vec(&(
                (coins, Zeno::from_zeno(2_000_000), 3u64),
                kernel::ledger::CoinRecord {
                    total_mined: Zeno::from_zeno(2_000_000),
                    total_burned: Zeno::ZERO,
                },
                empty.programs(),
                empty.extensions(),
            ))
            .unwrap(),
        )
        .unwrap();
        state.audit_supply_invariants().unwrap();
        let chain = kernel::genesis::chain_context().unwrap();
        let payment = |signer, amount| {
            CoinTransition::coin(
                signer,
                vec![input_a],
                vec![CoinOutput::new(bob.program_id, Zeno::from_zeno(amount))],
            )
            .unwrap()
        };
        let provisional = alice
            .sign_xpq_transfer(payment(alice.program_id, 1_000_000))
            .unwrap();
        let burn =
            kernel::crypto::canonical_length(&BlockOperation::ProgramCall(Box::new(provisional)))
                .unwrap();
        let signed = alice
            .sign_xpq_transfer(payment(alice.program_id, 1_000_000 - burn))
            .unwrap();
        assert!(signed.verify_authorizations(chain, 1).unwrap());
        let mut forged = signed.clone();
        forged.authorization.public_key = bob.public_key.clone();
        assert!(!forged.verify_authorizations(chain, 1).unwrap());
        let mut relabeled = signed.clone();
        relabeled.signer = bob.program_id;
        relabeled.payment.signer = bob.program_id;
        assert!(!relabeled.verify_authorizations(chain, 1).unwrap());
        let original = state.clone();
        assert!(
            state
                .apply_program_call_with_applications(
                    forged,
                    ProgramId::ZERO,
                    chain,
                    1,
                    &extension::SystemApplications
                )
                .is_err()
        );
        assert_eq!(state, original);
        let other = bob
            .sign_xpq_transfer(payment(bob.program_id, 1_000_000 - burn))
            .unwrap();
        assert!(other.verify_authorizations(chain, 1).unwrap());
        assert!(
            state
                .apply_program_call_with_applications(
                    other,
                    ProgramId::ZERO,
                    chain,
                    1,
                    &extension::SystemApplications
                )
                .is_err()
        );
        assert_eq!(state, original);
        state
            .apply_program_call_with_applications(
                signed,
                ProgramId::ZERO,
                chain,
                1,
                &extension::SystemApplications,
            )
            .unwrap();
        assert!(state.utxos().coin(&input_a).is_none());
        assert_eq!(
            state.utxos().coin(&input_b).unwrap().owner,
            Owner::Program(bob.program_id)
        );
        state.audit_supply_invariants().unwrap();
        let mut code = b"XPVM".to_vec();
        code.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 0, 0]);
        code.push(1);
        code.extend_from_slice(&7i64.to_le_bytes());
        code.push(3);
        let program = DeployProgram {
            owner: alice.program_id,
            nonce: 1,
            code: code.into(),
        };
        let deploy_payment = |amount| {
            CoinTransition::coin(
                alice.program_id,
                vec![input_a],
                vec![CoinOutput::new(alice.program_id, Zeno::from_zeno(amount))],
            )
            .unwrap()
        };
        let provisional = alice
            .sign_deploy_program(program.clone(), deploy_payment(1_000_000))
            .unwrap();
        let (id, cost) =
            kernel::consensus::quote_deploy_burn(&provisional, Height(1), &original).unwrap();
        let signed = alice
            .sign_deploy_program(program, deploy_payment(1_000_000 - cost.as_zeno()))
            .unwrap();
        let mut deployed = original;
        deployed
            .apply_deploy_with_applications(
                signed,
                ProgramId::ZERO,
                chain,
                Height(1),
                &extension::SystemApplications,
            )
            .unwrap();
        assert_eq!(
            deployed.programs().program(&id).unwrap().owner,
            alice.program_id
        );
        deployed.audit_supply_invariants().unwrap();
        // Distinct owners using the same code and nonce derive distinct instances.
        let program_b = DeployProgram {
            owner: bob.program_id,
            nonce: 1,
            code: deployed.programs().program(&id).unwrap().code.clone(),
        };
        let payment_b = |amount| {
            CoinTransition::coin(
                bob.program_id,
                vec![input_b],
                vec![CoinOutput::new(bob.program_id, Zeno::from_zeno(amount))],
            )
            .unwrap()
        };
        let provisional = bob
            .sign_deploy_program(program_b.clone(), payment_b(1_000_000))
            .unwrap();
        let (id_b, burn_b) =
            kernel::consensus::quote_deploy_burn(&provisional, Height(1), &deployed).unwrap();
        assert_ne!(id_b, id);
        let signed_b = bob
            .sign_deploy_program(program_b, payment_b(1_000_000 - burn_b.as_zeno()))
            .unwrap();
        deployed
            .apply_deploy_with_applications(
                signed_b,
                ProgramId::ZERO,
                chain,
                Height(1),
                &extension::SystemApplications,
            )
            .unwrap();
        assert_eq!(
            deployed.programs().program(&id_b).unwrap().owner,
            bob.program_id
        );
        deployed.audit_supply_invariants().unwrap();
    }

    #[test]

    fn mnemonic_derives_distinct_recoverable_account_program_ids() {
        let mnemonic = encode_bip39_mnemonic(&[12; BIP39_MNEMONIC_12_ENTROPY_BYTES]).unwrap();

        let accounts = [Signature::MlDsa44, Signature::MlDsa65, Signature::MlDsa87];

        let first =
            accounts.map(|account| account_wallet_from_bip39_mnemonic(&mnemonic, account).unwrap());

        let second =
            accounts.map(|account| account_wallet_from_bip39_mnemonic(&mnemonic, account).unwrap());

        for (left, right) in first.iter().zip(&second) {
            assert_eq!(left.program_id, right.program_id);
        }

        let unique = first
            .iter()
            .map(|wallet| wallet.program_id)
            .collect::<std::collections::BTreeSet<_>>();

        assert_eq!(unique.len(), accounts.len());
    }

    #[test]

    fn account_wallet_file_roundtrip_preserves_account_and_identity() {
        let mnemonic = encode_bip39_mnemonic(&[13; BIP39_MNEMONIC_12_ENTROPY_BYTES]).unwrap();

        for account in [Signature::MlDsa44, Signature::MlDsa65, Signature::MlDsa87] {
            let mut wallet = account_wallet_from_bip39_mnemonic(&mnemonic, account).unwrap();

            wallet.mnemonic = Some(mnemonic.clone());

            let bytes = account_wallet_file_bytes(&wallet).unwrap();

            let json = wallet_json(&bytes);

            assert_eq!(json["public_key"], hex::encode(&wallet.public_key.bytes));

            let expected_private_key = {
                let seed = wallet.signing_seed.dangerous_export_seed();

                Zeroizing::new(hex::encode(&seed[..]))
            };

            assert_eq!(
                json["private_key"].as_str(),
                Some(expected_private_key.as_str())
            );

            assert_eq!(
                wallet_file_signature_account(&bytes).unwrap(),
                Some(account)
            );

            let restored = account_wallet_from_file_bytes(&bytes).unwrap();

            assert_eq!(restored.account(), account);

            assert_eq!(restored.program_id, wallet.program_id);

            assert_eq!(restored.public_key, wallet.public_key);
        }
    }

    #[test]

    fn account_wallet_file_rejects_keys_that_do_not_match_recovery_material() {
        let mnemonic = encode_bip39_mnemonic(&[14; BIP39_MNEMONIC_12_ENTROPY_BYTES]).unwrap();

        let mut wallet = account_wallet_from_bip39_mnemonic(&mnemonic, Signature::MlDsa44).unwrap();

        wallet.mnemonic = Some(mnemonic);

        let bytes = account_wallet_file_bytes(&wallet).unwrap();

        let mut json = wallet_json(&bytes);

        json["public_key"] = serde_json::Value::String("00".repeat(wallet.public_key.bytes.len()));

        let tampered_public = serde_json::to_vec(&json).unwrap();

        assert!(
            account_wallet_from_file_bytes(&tampered_public)
                .unwrap_err()
                .contains("public key does not match")
        );

        json["public_key"] = serde_json::Value::String(hex::encode(&wallet.public_key.bytes));

        json["private_key"] = serde_json::Value::String("00".repeat(32));

        let tampered_private = serde_json::to_vec(&json).unwrap();

        assert!(
            account_wallet_from_file_bytes(&tampered_private)
                .unwrap_err()
                .contains("private key does not match")
        );
    }
}

#[cfg(test)]
mod slh_wallet_tests {
    use super::*;
    #[test]
    fn slh_wallet_roundtrip_and_signature_authorization() {
        let mnemonic = encode_bip39_mnemonic(&[19; 32]).unwrap();
        let mut wallet =
            account_wallet_from_bip39_mnemonic(&mnemonic, Signature::SlhDsaShake128s).unwrap();
        wallet.mnemonic = Some(mnemonic);
        let bytes = account_wallet_file_bytes(&wallet).unwrap();
        let restored = account_wallet_from_file_bytes(&bytes).unwrap();
        assert_eq!(restored.public_key, wallet.public_key);
        assert_eq!(restored.program_id, wallet.program_id);
        let payment = kernel::program::CoinTransition::coin_with_charges(
            wallet.program_id,
            vec![kernel::monetary::coin::CoinShare::from_sequence(18)],
            vec![],
            kernel::program::CoinCharges::new(kernel::monetary::coin::Zeno::from_zeno(1)),
        )
        .unwrap();
        let mut signed = restored.sign_xpq_transfer(payment).unwrap();
        let chain = kernel::genesis::chain_context().unwrap();
        let commitment = kernel::program::program_invocation_commitment(
            signed.signer,
            &signed.call,
            &signed.payment,
            chain,
        )
        .unwrap();
        drop(restored);
        drop(wallet);
        assert!(
            signed
                .authorization
                .verify_commitment(signed.signer, &commitment, 0)
        );
        signed.authorization.signature.bytes[0] ^= 1;
        assert!(
            !signed
                .authorization
                .verify_commitment(signed.signer, &commitment, 0)
        );
    }
}
