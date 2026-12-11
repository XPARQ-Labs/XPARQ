use super::*;

pub(super) fn create_wallet(args: &[String]) -> Result<(), String> {
    reject_removed_account_options(args)?;
    let path = option(args, "--wallet").unwrap_or(DEFAULT_WALLET_PATH);
    let account = signature_account_option(args)?.unwrap_or(Signature::MlDsa44);
    let words = option(args, "--words")
        .unwrap_or("24")
        .parse::<usize>()
        .map_err(|_| "--words must be 12 or 24".to_string())?;
    let mnemonic = generate_bip39_mnemonic(words)?;
    let mut wallet = account_wallet_from_bip39_mnemonic(&mnemonic, account)?;
    wallet.mnemonic = Some(mnemonic.to_string());
    let program_id = wallet.program_id;
    write_account_wallet(path, &wallet)?;
    println!("signature_account: {account}");
    println!(
        "Program ID: {}",
        kernel::crypto::program_id_to_string(&program_id)
    );
    println!("mnemonic: {}", mnemonic.as_str());
    println!("wallet: {path}");
    Ok(())
}

pub(super) fn restore_wallet(args: &[String]) -> Result<(), String> {
    reject_removed_account_options(args)?;
    let path = option(args, "--wallet").unwrap_or(DEFAULT_WALLET_PATH);
    let phrase = option(args, "--mnemonic").ok_or("missing --mnemonic")?;
    let account = signature_account_option(args)?.unwrap_or(Signature::MlDsa44);
    let mut wallet = account_wallet_from_bip39_mnemonic(phrase, account)?;
    wallet.mnemonic = Some(phrase.to_string());
    let program_id = wallet.program_id;
    write_account_wallet(path, &wallet)?;
    println!("signature_account: {account}");
    println!(
        "Program ID: {}",
        kernel::crypto::program_id_to_string(&program_id)
    );
    println!("wallet: {path}");
    Ok(())
}

fn signature_account_option(args: &[String]) -> Result<Option<Signature>, String> {
    option(args, "--account")
        .map(|value| {
            value
                .parse::<Signature>()
                .map_err(|_| "invalid --account; use mldsa44, mldsa65, mldsa87, slhdsa-shake128s, slhdsa-shake192s, or slhdsa-shake256s".to_string())
        })
        .transpose()
}

pub(super) fn print_program_id(args: &[String]) -> Result<(), String> {
    let path = option(args, "--wallet").unwrap_or(DEFAULT_WALLET_PATH);
    let bytes =
        Zeroizing::new(fs::read(path).map_err(|error| format!("failed to read {path}: {error}"))?);
    let program_id = wallet_program_id_from_file_bytes(&bytes)?;
    println!("Program ID: {program_id}");
    Ok(())
}

pub(super) fn format_asset_amount(value: &str, decimals: u8) -> Result<String, String> {
    if decimals > extension::asset_program::asset::MAX_ASSET_DECIMALS {
        return Err("asset decimals are too large".into());
    }
    let units = value
        .parse::<u128>()
        .map_err(|error| format!("invalid asset amount: {error}"))?;

    if decimals == 0 {
        return Ok(units.to_string());
    }

    let scale = 10_u128
        .checked_pow(decimals as u32)
        .ok_or("asset decimals are too large")?;

    let whole = units / scale;
    let fractional = units % scale;

    let formatted = format!("{whole}.{fractional:0width$}", width = decimals as usize);
    Ok(formatted
        .trim_end_matches('0')
        .trim_end_matches('.')
        .to_owned())
}

fn human_label(key: &str) -> String {
    if key == "signer" {
        return "Signer Program ID".into();
    }
    key.split('_')
        .map(|part| match part {
            "id" => "ID".to_string(),
            "tx" => "TX".to_string(),
            "utxo" => "UTXO".to_string(),
            "xpq" => "XPQ".to_string(),
            other => {
                let mut chars = other.chars();
                match chars.next() {
                    Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                    None => String::new(),
                }
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub(super) fn print_human_json(value: &serde_json::Value) {
    print_human_json_value(None, value, 0);
}

fn print_human_json_value(label: Option<&str>, value: &serde_json::Value, indent: usize) {
    let padding = " ".repeat(indent);

    match value {
        serde_json::Value::Null => {
            if let Some(label) = label {
                println!("{padding}{}: -", human_label(label));
            } else {
                println!("{padding}-");
            }
        }
        serde_json::Value::Bool(value) => {
            if let Some(label) = label {
                println!("{padding}{}: {value}", human_label(label));
            } else {
                println!("{padding}{value}");
            }
        }
        serde_json::Value::Number(value) => {
            if label == Some("program_id") {
                let name = match value.as_u64() {
                    Some(0) => Some("monetary"),
                    Some(1) => Some("monetary legacy route"),
                    Some(2) => Some("VM"),
                    _ => None,
                };
                match name {
                    Some(name) => println!("{padding}System Program: {name} ({value})"),
                    None => println!("{padding}System Program: {value}"),
                }
                return;
            }
            if let Some(label) = label {
                println!("{padding}{}: {value}", human_label(label));
            } else {
                println!("{padding}{value}");
            }
        }
        serde_json::Value::String(value) => {
            if label == Some("coin_contract")
                && value.len() == 64
                && value.bytes().all(|byte| byte == b'0')
            {
                println!("{padding}Currency: XPQ (native coin)");
                return;
            }
            if let Some(label) = label {
                println!("{padding}{}: {value}", human_label(label));
            } else {
                println!("{padding}{value}");
            }
        }
        serde_json::Value::Array(values) => {
            let child_indent = if let Some(label) = label {
                println!("{padding}{}:", human_label(label));
                indent + 2
            } else {
                indent
            };

            if values.is_empty() {
                println!("{}None", " ".repeat(child_indent));
                return;
            }

            for (index, value) in values.iter().enumerate() {
                let item = format!("Item {}", index + 1);
                print_human_json_value(Some(&item), value, child_indent);
            }
        }
        serde_json::Value::Object(values) => {
            let child_indent = if let Some(label) = label {
                println!("{padding}{}:", human_label(label));
                indent + 2
            } else {
                indent
            };

            if values.len() == 2 && values.get("type").and_then(|v| v.as_str()) == Some("program") {
                if let Some(id) = values.get("value").and_then(|v| v.as_str()) {
                    println!("{}Owner Program ID: {id}", " ".repeat(child_indent));
                    return;
                }
            }

            for (key, value) in values {
                print_human_json_value(Some(key), value, child_indent);
            }
        }
    }
}

#[cfg(test)]
mod account_cli_tests {
    use super::*;

    #[test]
    fn removed_salt_flags_and_account_commands_do_not_write_wallet_files() {
        let tick = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("xparq-unsalted-cli-{}-{tick}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("wallet.dat");
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        for flag in [
            "--salt",
            "--salt=00000000000000000000000000000000",
            "--legacy-salt",
        ] {
            let args = vec![
                "--wallet".into(),
                path.to_str().unwrap().into(),
                "--mnemonic".into(),
                phrase.into(),
                flag.into(),
            ];
            assert!(
                create_wallet(&args)
                    .unwrap_err()
                    .contains("no longer supported")
            );
            assert!(
                restore_wallet(&args)
                    .unwrap_err()
                    .contains("no longer supported")
            );
            let mut command = vec!["new".into()];
            command.extend(args);
            assert!(
                super::super::run(command)
                    .unwrap_err()
                    .contains("no longer supported")
            );
            assert!(!path.exists());
        }
        let original = b"existing legacy wallet must remain untouched";
        fs::write(&path, original).unwrap();
        for command in ["accounts", "account-add", "account-use"] {
            let error = super::super::run(vec![
                command.into(),
                "--wallet".into(),
                path.to_str().unwrap().into(),
            ])
            .unwrap_err();
            assert!(error.contains("removed"));
            assert_eq!(fs::read(&path).unwrap(), original);
        }
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn restore_recovers_one_identity_without_overwriting_existing_wallet() {
        let tick = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "xparq-restore-unsalted-{}-{tick}",
            std::process::id()
        ));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("restored.dat");
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let args = vec![
            "--wallet".into(),
            path.to_str().unwrap().into(),
            "--mnemonic".into(),
            phrase.into(),
        ];
        restore_wallet(&args).unwrap();
        let bytes = Zeroizing::new(fs::read(&path).unwrap());
        let restored = account_wallet_from_file_bytes(&bytes).unwrap();
        let expected = account_wallet_from_bip39_mnemonic(phrase, Signature::MlDsa44).unwrap();
        assert_eq!(restored.program_id, expected.program_id);
        assert_eq!(
            wallet_program_id_from_file_bytes(&bytes).unwrap(),
            expected.program_id
        );
        assert!(
            restore_wallet(&args)
                .unwrap_err()
                .contains("already exists")
        );
        assert_eq!(fs::read(&path).unwrap(), *bytes);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        fs::remove_dir_all(directory).unwrap();
    }
}
