use super::transaction::{
    automatic_fee_transaction, reject_manual_fee, select_account_inputs_with_state_burn,
    submit_or_print_transaction,
};
use super::*;
use extension::{
    asset_program::{
        asset::{
            ASSET_DECIMALS, AssetContract, AssetOutput, MAX_ASSET_DECIMALS, Metadata, Share, Unit,
        },
        opcode::AssetOpcode,
        type_::{Burn, Mint, Register, Transfer},
    },
    script::call::{ProgramCall, SystemProgramId},
};

use kernel::common::Owner;

fn amount(args: &[String], name: &str, decimals: u8) -> Result<Unit, String> {
    parse_asset_display_amount(
        option(args, name).ok_or_else(|| format!("missing {name}"))?,
        decimals,
    )
    .map(Unit::from_units)
}

fn registration_decimals(args: &[String]) -> Result<u8, String> {
    if !has_flag(args, "--decimals") {
        return Ok(ASSET_DECIMALS);
    }
    let decimals = option(args, "--decimals")
        .ok_or("missing --decimals value")?
        .parse::<u8>()
        .map_err(|_| format!("--decimals must be an integer from 0 to {MAX_ASSET_DECIMALS}"))?;
    validate_decimals(decimals)?;
    Ok(decimals)
}

fn validate_decimals(decimals: u8) -> Result<(), String> {
    if decimals > MAX_ASSET_DECIMALS {
        return Err(format!(
            "asset decimals must be from 0 to {MAX_ASSET_DECIMALS}"
        ));
    }
    Ok(())
}

pub(super) fn response_decimals(value: &serde_json::Value) -> Result<u8, String> {
    let decimals = value["decimals"]
        .as_u64()
        .and_then(|value| u8::try_from(value).ok())
        .ok_or("invalid or missing asset decimals in node response")?;
    validate_decimals(decimals)?;
    Ok(decimals)
}

fn asset_decimals(rpc: &str, asset: AssetContract) -> Result<u8, String> {
    let info: serde_json::Value = http_get_json(rpc, &format!("/program/asset/{asset}"))?;
    response_decimals(&info)
}
fn asset(args: &[String]) -> Result<AssetContract, String> {
    option(args, "--asset")
        .ok_or("missing --asset")?
        .parse()
        .map_err(|_| "invalid program asset id".into())
}
fn encode<T: borsh::BorshSerialize>(opcode: AssetOpcode, value: &T) -> Result<ProgramCall, String> {
    kernel::program::system::monetary::asset_call(opcode, value)
        .map_err(|e| format!("invalid monetary call: {e:?}"))
}
fn recipient(args: &[String]) -> Result<Owner, String> {
    super::util::parse_owner(option(args, "--to").ok_or("missing --to")?)
}
pub(super) const MAX_PROGRAM_TRANSFER_RECIPIENTS: usize =
    extension::asset_program::opcode::MAX_ASSET_OUTPUTS - 1;

fn transfer_outputs(args: &[String], decimals: u8) -> Result<Vec<AssetOutput>, String> {
    let entries = repeated_options(args, "--output");
    if entries.is_empty() {
        let output = AssetOutput::new(recipient(args)?, amount(args, "--amount", decimals)?);
        if output.amount.is_zero() {
            return Err("transfer amount must be positive".into());
        }
        return Ok(vec![output]);
    }
    if option(args, "--to").is_some() || option(args, "--amount").is_some() {
        return Err("use either --to/--amount or repeated --output PROGRAM_ID=AMOUNT".into());
    }
    if entries.len() > MAX_PROGRAM_TRANSFER_RECIPIENTS {
        return Err(format!(
            "program transfer supports at most {MAX_PROGRAM_TRANSFER_RECIPIENTS} recipients"
        ));
    }
    entries
        .into_iter()
        .map(|entry| {
            let (program_id, value) = entry
                .split_once('=')
                .ok_or("expected --output PROGRAM_ID=AMOUNT")?;
            let owner = super::util::parse_owner(program_id)?;
            let amount = Unit::from_units(parse_asset_display_amount(value, decimals)?);
            if amount.is_zero() {
                return Err("transfer amounts must be positive".into());
            }
            Ok(AssetOutput::new(owner, amount))
        })
        .collect()
}

fn output_total(outputs: &[AssetOutput]) -> Result<Unit, String> {
    outputs.iter().try_fold(Unit::ZERO, |total, output| {
        total
            .checked_add(output.amount)
            .ok_or_else(|| "program transfer amount overflow".to_string())
    })
}

fn shares(
    rpc: &str,
    owner: ProgramId,
    asset: AssetContract,
    required: Option<Unit>,
) -> Result<(Vec<Share>, Unit), String> {
    let program_id = kernel::crypto::program_id_to_string(&owner);
    let response: serde_json::Value = http_get_json(
        rpc,
        &format!("/program/asset/{asset}/balance/{program_id}?limit=256"),
    )?;
    let mut inputs = Vec::new();
    let mut total = Unit::ZERO;
    for share in response["shares"]
        .as_array()
        .ok_or("invalid program shares response")?
    {
        if inputs.len() == 256 {
            break;
        }
        inputs.push(
            share["share_id"]
                .as_str()
                .ok_or("invalid program share id")?
                .parse()
                .map_err(|_| "invalid program share id")?,
        );
        let value = share["amount"]
            .as_str()
            .ok_or("invalid program share amount")?
            .parse::<u64>()
            .map_err(|_| "invalid program share amount")?;
        total = total
            .checked_add(Unit::from_units(value))
            .ok_or("program amount overflow")?;
        if required.is_some_and(|r| total >= r) {
            break;
        }
    }
    if inputs.is_empty() || required.is_some_and(|r| total < r) {
        return Err("insufficient program asset balance within 256 shares; consolidate or wait for pending transactions to confirm".into());
    }
    Ok((inputs, total))
}

fn submit(
    args: &[String],
    wallet: LoadedWallet,
    call: ProgramCall,
    anchor: kernel::crypto::BlockHash,
) -> Result<(), String> {
    submit_with_coin_outputs(args, wallet, call, Vec::new(), 0, anchor)
}

fn submit_with_coin_outputs(
    args: &[String],
    wallet: LoadedWallet,
    call: ProgramCall,
    coin_outputs: Vec<CoinOutput>,
    coin_total: u64,
    anchor: kernel::crypto::BlockHash,
) -> Result<(), String> {
    reject_manual_fee(args)?;
    extension::script::execute::decode_program(&call)
        .map_err(|e| format!("invalid ProgramCall: {e:?}"))?;
    let rpc = option(args, "--rpc").unwrap_or(default_rpc_addr());
    let deposit = option(args, "--deposit")
        .map(parse_amount)
        .transpose()?
        .map_or(0, Zeno::as_zeno);
    let deposit_owner = if deposit > 0 {
        let (id, _) = kernel::program::vm_app::call_input(&call)
            .map_err(|_| "--deposit requires a VM call")?;
        Some(Owner::Program(id))
    } else {
        None
    };
    let coin_output_count =
        u64::try_from(coin_outputs.len()).map_err(|_| "coin output count overflow")?;
    let created_coin_without_change = 1_u64
        .checked_add(u64::from(deposit_owner.is_some()))
        .and_then(|count| count.checked_add(coin_output_count))
        .ok_or("coin output count overflow")?;
    let quote_required = deposit
        .checked_add(coin_total)
        .and_then(|amount| amount.checked_add(1))
        .ok_or("coin outputs, deposit and fee overflow")?;
    // Quote state growth using a signed envelope; the quote performs no mutation.
    let (inputs, _, _, change) = select_account_inputs_with_state_burn(
        rpc,
        &wallet,
        quote_required,
        created_coin_without_change,
        0,
        0,
    )?;
    let mut outputs = coin_outputs.clone();
    if change > 0 {
        outputs.push(CoinOutput::new(
            wallet.program_id(),
            Zeno::from_zeno(change),
        ));
    }
    if let Some(owner) = deposit_owner {
        outputs.push(CoinOutput::to_owner(owner, Zeno::from_zeno(deposit)));
    }
    let payment = CoinTransition::coin_with_charges(
        wallet.program_id(),
        inputs,
        outputs,
        CoinCharges::new(Zeno::ONE),
    )
    .map_err(|e| e.to_string())?
    .with_anchor(anchor);
    let dummy = AuthorizedProgramEnvelope::Program(Box::new(
        wallet.0.sign_program_call(call.clone(), payment)?,
    ));
    let quote: serde_json::Value = http_post_bytes(
        rpc,
        "/program/quote",
        &canonical_bytes(&dummy).map_err(|e| e.to_string())?,
    )?;
    let growth = quote["created_state_weight"]
        .as_u64()
        .ok_or("invalid program quote response")?;
    let vm_fuel = if call.program == SystemProgramId::VM {
        quote["vm_fuel"]
            .as_u64()
            .filter(|fuel| *fuel <= kernel::program::vm::MAX_CALL_FUEL)
            .ok_or("invalid or missing VM fuel quote; use a node supporting VM quotes")?
    } else {
        0
    };
    let vm_created = quote["vm_created_coin_utxos"].as_u64().unwrap_or(0);
    let vm_consumed = quote["vm_consumed_coin_utxos"].as_u64().unwrap_or(0);
    let transaction = automatic_fee_transaction(|fee, archival| {
        let (inputs, _, _, change) = super::transaction::select_account_inputs_with_vm_state_burn(
            rpc,
            &wallet,
            fee.checked_add(vm_fuel)
                .and_then(|v| v.checked_add(deposit))
                .and_then(|v| v.checked_add(coin_total))
                .ok_or("fee, VM fuel, deposit and coin outputs overflow")?,
            created_coin_without_change
                .checked_add(vm_created)
                .ok_or("VM output count overflow")?,
            growth,
            archival,
            vm_consumed,
        )?;
        let mut outputs = coin_outputs.clone();
        if change > 0 {
            outputs.push(CoinOutput::new(
                wallet.program_id(),
                Zeno::from_zeno(change),
            ));
        }
        if let Some(owner) = deposit_owner {
            outputs.push(CoinOutput::to_owner(owner, Zeno::from_zeno(deposit)));
        }
        let payment = CoinTransition::coin_with_charges(
            wallet.program_id(),
            inputs,
            outputs,
            CoinCharges::new(Zeno::from_zeno(fee)),
        )
        .map_err(|e| e.to_string())?
        .with_anchor(anchor);
        Ok(AuthorizedProgramEnvelope::Program(Box::new(
            wallet.0.sign_program_call(call.clone(), payment)?,
        )))
    })?;
    drop(wallet);
    submit_or_print_transaction(args, &transaction)
}

pub(super) fn command(command: &str, args: &[String]) -> Result<(), String> {
    if command != "program-register" && has_flag(args, "--decimals") {
        return Err(
            "--decimals can only be set at asset registration and cannot be changed".into(),
        );
    }
    if command == "program-account" {
        let id = option(args, "--program-id").ok_or("missing --program-id")?;
        let rpc = option(args, "--rpc").unwrap_or(default_rpc_addr());
        let value: serde_json::Value = http_get_json(rpc, &format!("/program/account/{id}"))?;
        super::cli::print_human_json(&value);
        return Ok(());
    }
    if command == "program-deploy" {
        return super::deploy::deploy_program(args);
    }
    let rpc = option(args, "--rpc").unwrap_or(default_rpc_addr());
    if command == "program-info" {
        let id = asset(args)?;
        let mut value: serde_json::Value = http_get_json(rpc, &format!("/program/asset/{id}"))?;
        let decimals = response_decimals(&value)?;
        for field in ["max_supply", "supply", "total_minted", "total_burned"] {
            let units = value[field]
                .as_str()
                .ok_or("invalid asset metadata amount")?;
            value[field] =
                serde_json::Value::String(super::cli::format_asset_amount(units, decimals)?);
        }
        super::cli::print_human_json(&value);
        return Ok(());
    }
    if command == "program-balance" {
        let owner = match option(args, "--program-id") {
            Some(v) => program_id_from_string(v).map_err(|e| e.to_string())?,
            None => {
                load_wallet(option(args, "--wallet").unwrap_or(DEFAULT_WALLET_PATH))?.program_id()
            }
        };
        print_asset_balance(rpc, asset(args)?, owner)?;
        return Ok(());
    }
    if !matches!(
        command,
        "program-register"
            | "program-mint"
            | "program-transfer"
            | "program-burn"
            | "program-consolidate"
            | "program-call"
    ) {
        return Err(format!("unknown program command {command}"));
    }
    if command != "program-transfer" && !repeated_options(args, "--coin-output").is_empty() {
        return Err("--coin-output is only supported with program-transfer".into());
    }
    let wallet = load_wallet(option(args, "--wallet").unwrap_or(DEFAULT_WALLET_PATH))?;
    let anchor = super::rpc::fetch_chain_anchor(rpc)?;
    let call = match command {
        "program-call" => vm_call(args)?,
        "program-register" => {
            let name = normalize_asset_name(option(args, "--name").ok_or("missing --name")?)?;
            let decimals = registration_decimals(args)?;
            let max_supply = amount(args, "--max-supply", decimals)?;
            let initial_mint = amount(args, "--initial-mint", decimals)?;
            let authority = if has_flag(args, "--fixed-supply") {
                ProgramId::ZERO
            } else {
                wallet.program_id()
            };
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|e| e.to_string())?
                .as_nanos() as u64;
            let metadata = Metadata::with_decimals(
                name.clone(),
                max_supply,
                Owner::Program(wallet.program_id()),
                Owner::Program(authority),
                decimals,
            )
            .map_err(|e| e.to_string())?;
            let id = AssetContract::derive(&metadata, nonce).map_err(|e| e.to_string())?;
            let call = encode(
                AssetOpcode::Register,
                &Register {
                    name,
                    decimals,
                    max_supply,
                    initial_mint,
                    mint_authority: Owner::Program(authority),
                    nonce,
                },
            )?;
            submit(args, wallet, call, anchor)?;
            println!("program asset: {id}");
            return Ok(());
        }
        "program-mint" => {
            let id = asset(args)?;
            let info: serde_json::Value = http_get_json(rpc, &format!("/program/asset/{id}"))?;
            let decimals = response_decimals(&info)?;
            let nonce = info["mint_nonce"]
                .as_u64()
                .ok_or("invalid mint nonce")?
                .checked_add(1)
                .ok_or("mint nonce exhausted")?;
            encode(
                AssetOpcode::Mint,
                &Mint {
                    asset: id,
                    nonce,
                    recipient: recipient(args)?,
                    amount: amount(args, "--amount", decimals)?,
                },
            )?
        }
        "program-transfer" | "program-consolidate" => {
            let id = asset(args)?;
            let mut outputs = if command == "program-consolidate" {
                Vec::new()
            } else {
                transfer_outputs(args, asset_decimals(rpc, id)?)?
            };
            let required = if command == "program-consolidate" {
                None
            } else {
                Some(output_total(&outputs)?)
            };
            let (inputs, total) = shares(rpc, wallet.program_id(), id, required)?;
            if command == "program-consolidate" && inputs.len() < 2 {
                return Err("program consolidation requires at least two shares".into());
            }
            let sent = required.unwrap_or(total);
            if command == "program-consolidate" {
                outputs.push(AssetOutput::new(Owner::Program(wallet.program_id()), sent));
            }
            let change = total
                .checked_sub(sent)
                .ok_or("insufficient program balance")?;
            if !change.is_zero() {
                outputs.push(AssetOutput::new(
                    Owner::Program(wallet.program_id()),
                    change,
                ));
            }
            if outputs.len() > extension::asset_program::opcode::MAX_ASSET_OUTPUTS {
                return Err("program transfer exceeds the asset output limit".into());
            }
            encode(
                AssetOpcode::Transfer,
                &Transfer {
                    asset: id,
                    inputs,
                    outputs,
                },
            )?
        }
        "program-burn" => {
            let id = asset(args)?;
            let burn = amount(args, "--amount", asset_decimals(rpc, id)?)?;
            let (inputs, total) = shares(rpc, wallet.program_id(), id, Some(burn))?;
            encode(
                AssetOpcode::Burn,
                &Burn {
                    asset: id,
                    inputs,
                    amount: burn,
                    output: total
                        .checked_sub(burn)
                        .ok_or("insufficient program balance")?,
                },
            )?
        }
        _ => unreachable!(),
    };
    if command == "program-transfer" {
        let (coin_outputs, coin_total) =
            super::transaction::parse_coin_output_options(args, "--coin-output")?;
        submit_with_coin_outputs(args, wallet, call, coin_outputs, coin_total, anchor)
    } else {
        submit(args, wallet, call, anchor)
    }
}

fn print_asset_balance(rpc: &str, asset: AssetContract, owner: ProgramId) -> Result<(), String> {
    let info: serde_json::Value = http_get_json(rpc, &format!("/program/asset/{asset}"))?;
    let balance: serde_json::Value = http_get_json(
        rpc,
        &format!(
            "/program/asset/{asset}/balance/{}?limit=1",
            kernel::crypto::program_id_to_string(&owner)
        ),
    )?;
    let name = info["name"]
        .as_str()
        .ok_or("invalid asset metadata response")?;
    let decimals = response_decimals(&info)?;
    let units = balance["balance"]
        .as_str()
        .ok_or("invalid asset balance response")?;
    let share_count = balance["share_count"]
        .as_u64()
        .ok_or("invalid asset share count response")?;
    println!("Asset: {name}");
    println!("Asset ID: {asset}");
    println!("Program ID: {owner}");
    println!(
        "Balance: {} ({share_count} shares)",
        super::cli::format_asset_amount(units, decimals)?
    );
    Ok(())
}

fn vm_call(args: &[String]) -> Result<ProgramCall, String> {
    let value = option(args, "--program-id").ok_or("missing --program-id")?;
    if value.len() != 64 {
        return Err("program id must contain exactly 64 hexadecimal characters".into());
    }
    let mut payload = hex::decode(value).map_err(|_| "invalid hexadecimal program id")?;
    let data = option(args, "--data")
        .map(hex::decode)
        .transpose()
        .map_err(|_| "invalid hexadecimal call data")?;
    if data
        .as_ref()
        .is_some_and(|v| v.len() > kernel::program::vm_app::MAX_DATA_BYTES)
    {
        return Err("call data exceeds 4096 bytes".into());
    }
    let opcode = if let Some(data) = data {
        payload.extend(data);
        1
    } else {
        0
    };
    Ok(ProgramCall {
        program: SystemProgramId::VM,
        opcode,
        payload,
    })
}

#[cfg(test)]
mod vm_call_tests {
    use super::*;

    #[test]
    fn vm_call_uses_exact_program_id_and_rejects_invalid_ids() {
        let id = "a7".repeat(32);
        let call = vm_call(&["--program-id".into(), id.clone()]).unwrap();
        assert_eq!(call.program, SystemProgramId::VM);
        assert_eq!(call.opcode, 0);
        assert_eq!(call.payload, vec![0xa7; 32]);
        assert!(extension::script::execute::decode_program(&call).is_ok());
        for value in [
            "".to_string(),
            "ab".repeat(31),
            "ab".repeat(33),
            "zz".repeat(32),
            format!("0x{id}"),
        ] {
            assert!(vm_call(&["--program-id".into(), value]).is_err());
        }
        assert!(vm_call(&[]).is_err());
    }
}

pub(super) fn normalize_asset_name(name: &str) -> Result<String, String> {
    let normalized = name.trim().to_string();
    if normalized.is_empty()
        || normalized.len() > extension::asset_program::asset::ASSET_NAME_MAX_LEN
        || !normalized
            .bytes()
            .all(|byte| byte == b' ' || byte.is_ascii_graphic())
    {
        return Err(format!(
            "invalid asset name; use 1-{} printable ASCII characters",
            extension::asset_program::asset::ASSET_NAME_MAX_LEN
        ));
    }
    Ok(normalized)
}

pub(super) fn parse_asset_display_amount(value: &str, decimals: u8) -> Result<u64, String> {
    validate_decimals(decimals)?;
    if value.is_empty() || value.starts_with('+') || value.starts_with('-') {
        return Err("use a non-negative decimal amount".into());
    }
    let mut parts = value.split('.');
    let whole = parts.next().unwrap_or_default();
    let fraction = parts.next();
    if parts.next().is_some()
        || whole.is_empty()
        || !whole.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err("use digits with at most one decimal point".into());
    }
    let fraction = fraction.unwrap_or_default();
    if fraction.len() > decimals as usize || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("at most {decimals} fractional digits are allowed"));
    }
    let scale = 10_u128
        .checked_pow(decimals as u32)
        .ok_or_else(|| "decimal scale overflow".to_string())?;
    let whole = whole
        .parse::<u128>()
        .map_err(|_| "amount exceeds the u128 range".to_string())?;
    let fractional_units = if fraction.is_empty() {
        0
    } else {
        let fraction_value = fraction
            .parse::<u128>()
            .map_err(|_| "invalid fractional amount".to_string())?;
        fraction_value
            .checked_mul(10_u128.pow(decimals as u32 - fraction.len() as u32))
            .ok_or_else(|| "amount exceeds the u128 range".to_string())?
    };
    let units = whole
        .checked_mul(scale)
        .and_then(|units| units.checked_add(fractional_units))
        .ok_or_else(|| "amount exceeds the u128 range".to_string())?;
    u64::try_from(units).map_err(|_| "asset amount exceeds the u64 range".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).into()).collect()
    }

    #[test]
    fn asset_precision_defaults_to_zero_and_is_only_set_at_registration() {
        assert_eq!(registration_decimals(&[]), Ok(0));
        assert_eq!(registration_decimals(&args(&["--decimals", "2"])), Ok(2));
        assert_eq!(registration_decimals(&args(&["--decimals", "19"])), Ok(19));
        for value in ["20", "255", "-1", "1.5", "abc"] {
            assert!(registration_decimals(&args(&["--decimals", value])).is_err());
        }
        assert!(registration_decimals(&args(&["--decimals"])).is_err());
        for action in [
            "program-mint",
            "program-transfer",
            "program-burn",
            "program-info",
        ] {
            assert!(
                command(action, &args(&["--decimals", "2"]))
                    .unwrap_err()
                    .contains("cannot be changed")
            );
        }
    }

    #[test]
    fn amounts_round_trip_at_each_precision_without_float_rounding() {
        for decimals in 0..=MAX_ASSET_DECIMALS {
            for units in [0, 1, 100, 9_007_199_254_740_993, u64::MAX] {
                let display =
                    super::super::cli::format_asset_amount(&units.to_string(), decimals).unwrap();
                assert_eq!(parse_asset_display_amount(&display, decimals), Ok(units));
            }
        }
        assert_eq!(parse_asset_display_amount("123", 0), Ok(123));
        assert_eq!(parse_asset_display_amount("1.25", 2), Ok(125));
        assert_eq!(
            parse_asset_display_amount("0.0000000000000000001", 19),
            Ok(1)
        );
        assert!(parse_asset_display_amount("1.5", 0).is_err());
        assert!(parse_asset_display_amount("0.001", 2).is_err());
        assert!(parse_asset_display_amount("18446744073709551616", 0).is_err());
        assert!(parse_asset_display_amount("1.8446744073709551616", 19).is_err());
        assert!(parse_asset_display_amount("1", 20).is_err());
    }

    #[test]
    fn transfer_outputs_use_the_registered_precision() {
        let recipient = "11".repeat(32);
        let options = args(&["--output", &format!("{recipient}=1.25")]);
        assert_eq!(
            transfer_outputs(&options, 2).unwrap()[0].amount.as_units(),
            125
        );
        assert_eq!(
            transfer_outputs(&options, 8).unwrap()[0].amount.as_units(),
            125_000_000
        );
        assert!(transfer_outputs(&options, 0).is_err());
        let single = args(&["--to", &recipient, "--amount", "1.25"]);
        assert_eq!(
            transfer_outputs(&single, 2).unwrap()[0].amount.as_units(),
            125
        );
        assert!(transfer_outputs(&single, 0).is_err());
    }

    #[test]
    fn rpc_precision_must_be_explicit_and_within_bounds() {
        assert_eq!(
            response_decimals(&serde_json::json!({"decimals": 0})),
            Ok(0)
        );
        assert_eq!(
            response_decimals(&serde_json::json!({"decimals": 19})),
            Ok(19)
        );
        for value in [
            serde_json::json!({}),
            serde_json::json!({"decimals": null}),
            serde_json::json!({"decimals": "2"}),
            serde_json::json!({"decimals": -1}),
            serde_json::json!({"decimals": 20}),
        ] {
            assert!(response_decimals(&value).is_err());
        }
    }
}
