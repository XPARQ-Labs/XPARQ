use super::cli::{prompt, prompt_default};
use super::*;
use kernel::{
    common::Owner,
    crypto::ShieldedAddress,
    monetary::{
        asset::{AssetContract, Share, Unit},
        coin::{CoinOutput, CoinShare, Zeno},
    },
    program::{AuthorizedProgramEnvelope, CoinCharges, CoinTransition},
    shielded::{ShieldedPoolState, ShieldedTransaction, XPQ_SHIELDED_ASSET},
};
use serde::Deserialize;
use std::{
    collections::HashMap,
    str::FromStr,
    sync::{Mutex, OnceLock},
};

mod sync;
static SHIELDED_PROVING_KEY: OnceLock<Result<ShieldedProvingKey, String>> = OnceLock::new();

#[derive(Deserialize)]
struct ShieldedFeeQuote {
    protocol_burn: u64,
    minimum_fee: u64,
}

pub(super) fn command(command: &str, args: &[String]) -> Result<(), String> {
    validate_command_args(command, args)?;
    match command {
        "shielded-address" => receive_address(Some(args)),
        "shielded-balance" if option(args, "--asset").is_some() => show_asset_balance(Some(args)),
        "shielded-balance" => show_balance(Some(args)),
        "shielded-shield" if option(args, "--asset").is_some() => shield_asset(Some(args)),
        "shielded-shield" => shield_xpq(Some(args)),
        "shielded-unshield" if option(args, "--asset").is_some() => unshield_asset(Some(args)),
        "shielded-unshield" => unshield_xpq(Some(args)),
        "shielded-transfer" if option(args, "--asset").is_some() => transfer_asset(Some(args)),
        "shielded-transfer" => transfer_xpq(Some(args)),
        _ => Err(format!("unknown shielded command `{command}`")),
    }
}

fn validate_command_args(command: &str, args: &[String]) -> Result<(), String> {
    let allowed: &[&str] = match command {
        "shielded-address" => &["--wallet"],
        "shielded-balance" => &["--wallet", "--rpc", "--asset", "--rescan"],
        "shielded-shield" => &[
            "--wallet",
            "--rpc",
            "--asset",
            "--amount",
            "--input",
            "--offline",
            "--rescan",
        ],
        "shielded-unshield" => &[
            "--wallet",
            "--rpc",
            "--asset",
            "--amount",
            "--to",
            "--offline",
            "--rescan",
        ],
        "shielded-transfer" => &[
            "--wallet",
            "--rpc",
            "--asset",
            "--amount",
            "--to",
            "--memo",
            "--offline",
            "--rescan",
        ],
        _ => return Err(format!("unknown shielded command `{command}`")),
    };
    let mut seen = std::collections::BTreeSet::new();
    let mut index = 0;
    while index < args.len() {
        let flag = args[index].as_str();
        if !allowed.contains(&flag) {
            return Err(format!("unsupported option `{flag}` for {command}"));
        }
        if !seen.insert(flag) && flag != "--input" {
            return Err(format!("{flag} may only be supplied once"));
        }
        index += 1;
        if !matches!(flag, "--offline" | "--rescan") {
            let value = args.get(index).filter(|value| !value.starts_with("--"));
            if value.is_none_or(|value| value.is_empty() && flag != "--memo") {
                return Err(format!("missing value for {flag}"));
            }
            index += 1;
        }
    }
    if command == "shielded-shield" && seen.contains("--asset") {
        if seen.contains("--amount") {
            return Err(
                "program assets Shield whole shares; use --input SHARE_ID instead of --amount"
                    .into(),
            );
        }
        if !seen.contains("--input") {
            return Err("missing --input SHARE_ID for program asset Shield".into());
        }
    } else if command == "shielded-shield" && seen.contains("--input") {
        return Err("--input selects program asset shares and requires --asset".into());
    } else if command == "shielded-shield" && !seen.contains("--amount") {
        return Err("missing --amount".into());
    }
    if matches!(command, "shielded-transfer" | "shielded-unshield") {
        for flag in ["--amount", "--to"] {
            if !seen.contains(flag) {
                return Err(format!("missing {flag}"));
            }
        }
    }
    Ok(())
}

fn argument(args: Option<&[String]>, flag: &str, label: &str) -> Result<String, String> {
    match args {
        Some(args) => option(args, flag)
            .map(str::to_string)
            .ok_or_else(|| format!("missing {flag}")),
        None => prompt(label),
    }
}

fn memo(args: Option<&[String]>) -> Result<Vec<u8>, String> {
    let memo = match args {
        Some(args) => option(args, "--memo").unwrap_or("").as_bytes().to_vec(),
        None => prompt_default("Memo (optional, max 512 bytes)", "")?.into_bytes(),
    };
    if memo.len() > kernel::shielded::SHIELDED_NOTE_MEMO_SIZE {
        return Err("memo exceeds 512 bytes".into());
    }
    Ok(memo)
}

fn submission_args(args: Option<&[String]>, path: String, rpc: String) -> Vec<String> {
    args.map(<[String]>::to_vec)
        .unwrap_or_else(|| vec!["--wallet".into(), path, "--rpc".into(), rpc])
}

pub(super) fn interactive() -> Result<(), String> {
    loop {
        println!("\nShielded XPQ");
        println!("1. Create receiving address");
        println!("2. Show shielded balance");
        println!("3. Shield XPQ");
        println!("4. Unshield XPQ");
        println!("5. Transfer shielded XPQ");
        println!("6. Shielded program asset");
        println!("7. Back");
        match prompt("Select")?.as_str() {
            "1" => receive_address(None)?,
            "2" => show_balance(None)?,
            "3" => shield_xpq(None)?,
            "4" => unshield_xpq(None)?,
            "5" => transfer_xpq(None)?,
            "6" => interactive_asset_shielded()?,
            "7" | "back" => return Ok(()),
            choice => println!("Unknown selection `{choice}`"),
        }
    }
}

fn interactive_asset_shielded() -> Result<(), String> {
    loop {
        println!("\nShielded Program Asset");
        println!("1. Shield selected asset shares");
        println!("2. Unshield asset to Program ID");
        println!("3. Transfer shielded asset");
        println!("4. Show shielded asset balance");
        println!("5. Back");
        match prompt("Select")?.as_str() {
            "1" => shield_asset(None)?,
            "2" => unshield_asset(None)?,
            "3" => transfer_asset(None)?,
            "4" => show_asset_balance(None)?,
            "5" | "back" => return Ok(()),
            choice => println!("Unknown selection `{choice}`"),
        }
    }
}

fn wallet_rpc(args: Option<&[String]>) -> Result<(String, String, LoadedWallet), String> {
    let (path, rpc) = if let Some(args) = args {
        (
            option(args, "--wallet")
                .unwrap_or(DEFAULT_WALLET_PATH)
                .to_string(),
            option(args, "--rpc")
                .unwrap_or(default_rpc_addr())
                .to_string(),
        )
    } else {
        (
            prompt_default("Wallet file", DEFAULT_WALLET_PATH)?,
            prompt_default("RPC", default_rpc_addr())?,
        )
    };
    let wallet = load_wallet(&path)?;
    Ok((path, rpc, wallet))
}

fn receive_address(args: Option<&[String]>) -> Result<(), String> {
    let (_, _, wallet) = wallet_rpc(args)?;
    let address = wallet.0.shielded_address()?;
    println!("Shielded XPQ address: {address}");
    Ok(())
}

fn show_balance(args: Option<&[String]>) -> Result<(), String> {
    let (path, rpc, wallet) = wallet_rpc(args)?;
    let (_, store) = sync_notes(
        &rpc,
        &path,
        &wallet.0,
        args.is_some_and(|args| has_flag(args, "--rescan")),
    )?;
    let account = wallet.0.shielded_account();
    let balance = store
        .balance(&account)
        .ok_or("failed to calculate shielded balance")?;
    println!("Shielded XPQ balance: {}", format_amount(balance));
    Ok(())
}

fn shield_xpq(args: Option<&[String]>) -> Result<(), String> {
    let (path, rpc, wallet) = wallet_rpc(args)?;
    let amount = parse_amount(&argument(args, "--amount", "XPQ amount to Shield")?)?.as_zeno();
    if amount == 0 {
        return Err("Shield amount must be positive".into());
    }
    let (pool, _store) = sync_notes(
        &rpc,
        &path,
        &wallet.0,
        args.is_some_and(|args| has_flag(args, "--rescan")),
    )?;
    let account = wallet.0.shielded_account();
    let proving_key = shielded_proving_key()?;
    let mut rng = rand_core_halo2::OsRng;
    let receive = account
        .address(&mut rng)
        .map_err(|error| error.to_string())?;
    let proof = account
        .build_payment(
            XPQ_SHIELDED_ASSET,
            pool.anchor().map_err(|error| format!("{error:?}"))?,
            i128::from(amount),
            &[],
            &[],
            &[(receive, amount, Vec::new())],
            &pool,
            proving_key,
            &mut rng,
        )
        .map_err(|error| error.to_string())?;
    let proof = proof.with_transparent_asset(wallet.0.program_id, Vec::new(), None);
    let candidates = available_coins(&rpc, wallet.0.program_id)?;
    let fee = 1u64;
    let burn = 1u64;
    let transaction = converge_quote(&rpc, fee, burn, |fee, burn| {
        let required = amount
            .checked_add(fee)
            .and_then(|value| value.checked_add(burn))
            .ok_or("Shield amount and charges overflow")?;
        let (inputs, total) = select_coin_inputs(&candidates, required)?;
        let change = total - required;
        let outputs = if change == 0 {
            Vec::new()
        } else {
            vec![CoinOutput::new(
                wallet.0.program_id,
                Zeno::from_zeno(change),
            )]
        };
        let payment = CoinTransition::coin_with_charges(
            wallet.0.program_id,
            inputs,
            outputs,
            CoinCharges::new(Zeno::from_zeno(fee)),
        )
        .map_err(|error| error.to_string())?;
        let call = kernel::program::system::monetary::shielded_call(&proof)
            .map_err(|error| format!("invalid shielded call: {error:?}"))?;
        wallet.0.sign_program_call(call, payment)
    })?;
    let submit = submission_args(args, path, rpc);
    transaction::submit_or_print_transaction(
        &submit,
        &AuthorizedProgramEnvelope::Program(Box::new(transaction)),
    )
}

fn unshield_xpq(args: Option<&[String]>) -> Result<(), String> {
    let (path, rpc, wallet) = wallet_rpc(args)?;
    let recipient = program_id_from_string(&argument(
        args,
        "--to",
        "Transparent XPQ recipient Program ID",
    )?)
    .map_err(|error| error.to_string())?;
    let amount = parse_amount(&argument(args, "--amount", "XPQ amount to Unshield")?)?.as_zeno();
    if amount == 0 {
        return Err("Unshield amount must be positive".into());
    }
    let (pool, store) = sync_notes(
        &rpc,
        &path,
        &wallet.0,
        args.is_some_and(|args| has_flag(args, "--rescan")),
    )?;
    let proving_key = shielded_proving_key()?;
    let fee = 1u64;
    let burn = 1u64;
    let transaction = converge_quote(&rpc, fee, burn, |fee, burn| {
        let funding = fee.checked_add(burn).ok_or("fee and burn overflow")?;
        let total = i128::from(amount)
            .checked_add(i128::from(funding))
            .ok_or("Unshield delta overflow")?;
        let delta = -total;
        let payment = empty_coin_payment(
            wallet.0.program_id,
            vec![CoinOutput::new(recipient, Zeno::from_zeno(amount))],
            fee,
        )?;
        wallet.0.build_shielded_invocation_from_store(
            XPQ_SHIELDED_ASSET,
            pool.anchor().map_err(|error| format!("{error:?}"))?,
            delta,
            &store,
            &[],
            &pool,
            proving_key,
            payment,
        )
    })?;
    let submit = submission_args(args, path, rpc);
    transaction::submit_or_print_transaction(
        &submit,
        &AuthorizedProgramEnvelope::Program(Box::new(transaction)),
    )
}

fn transfer_xpq(args: Option<&[String]>) -> Result<(), String> {
    let (path, rpc, wallet) = wallet_rpc(args)?;
    let recipient = argument(args, "--to", "Shielded XPQ address")?
        .parse::<ShieldedAddress>()
        .map_err(|error| error.to_string())?;
    let amount = parse_amount(&argument(args, "--amount", "XPQ amount to transfer")?)?.as_zeno();
    if amount == 0 {
        return Err("Transfer amount must be positive".into());
    }
    let memo = memo(args)?;
    if memo.len() > kernel::shielded::SHIELDED_NOTE_MEMO_SIZE {
        return Err("memo exceeds 512 bytes".into());
    }
    let (pool, store) = sync_notes(
        &rpc,
        &path,
        &wallet.0,
        args.is_some_and(|args| has_flag(args, "--rescan")),
    )?;
    let proving_key = shielded_proving_key()?;
    let fee = 1u64;
    let burn = 1u64;
    let transaction = converge_quote(&rpc, fee, burn, |fee, burn| {
        let funding = fee.checked_add(burn).ok_or("fee and burn overflow")?;
        let payment = empty_coin_payment(wallet.0.program_id, Vec::new(), fee)?;
        wallet.0.build_shielded_invocation_from_store(
            XPQ_SHIELDED_ASSET,
            pool.anchor().map_err(|error| format!("{error:?}"))?,
            -i128::from(funding),
            &store,
            &[(recipient, amount, memo.clone())],
            &pool,
            proving_key,
            payment,
        )
    })?;
    let submit = submission_args(args, path, rpc);
    transaction::submit_or_print_transaction(
        &submit,
        &AuthorizedProgramEnvelope::Program(Box::new(transaction)),
    )
}

fn shield_asset(args: Option<&[String]>) -> Result<(), String> {
    let (path, rpc, wallet) = wallet_rpc(args)?;
    let asset = argument(args, "--asset", "Asset contract ID")?
        .parse::<AssetContract>()
        .map_err(|_| "invalid asset contract ID")?;
    let shares = fetch_asset_shares(&rpc, wallet.0.program_id, asset)?;
    if shares.is_empty() {
        return Err("wallet has no transparent shares for this asset".into());
    }
    let selected = if let Some(args) = args {
        let inputs = repeated_options(args, "--input");
        if inputs.is_empty() {
            return Err("Shielding a program asset requires at least one --input SHARE_ID (whole shares are shielded)".into());
        }
        inputs
            .into_iter()
            .map(|value| {
                let share = value
                    .parse::<Share>()
                    .map_err(|_| "invalid --input asset share")?;
                shares
                    .iter()
                    .position(|(id, _)| *id == share)
                    .map(|index| index + 1)
                    .ok_or_else(|| {
                        "selected asset share is not available to this account".to_string()
                    })
            })
            .collect::<Result<Vec<_>, _>>()?
    } else {
        println!("Select share numbers to Shield:");
        for (index, (_, amount)) in shares.iter().enumerate() {
            println!("{}. {}", index + 1, format_amount(*amount));
        }
        prompt("Numbers, comma-separated")?
            .split(',')
            .map(|part| {
                part.trim()
                    .parse::<usize>()
                    .map_err(|_| "share selection must contain numbers".to_string())
            })
            .collect::<Result<Vec<_>, _>>()?
    };
    if selected.is_empty() || selected.len() > kernel::program::MAX_PROGRAM_ITEMS {
        return Err("select between 1 and 255 shares".into());
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut inputs = Vec::<Share>::new();
    let mut amount = 0u64;
    for number in selected {
        let index = number
            .checked_sub(1)
            .filter(|index| *index < shares.len())
            .ok_or("share number is out of range")?;
        if !seen.insert(index) {
            return Err("share number was selected more than once".into());
        }
        inputs.push(shares[index].0);
        amount = amount
            .checked_add(shares[index].1)
            .ok_or("selected asset amount overflow")?;
    }
    let (xpq_pool, xpq_store, asset_pool, _asset_store) = sync_asset_notes(
        &rpc,
        &path,
        &wallet.0,
        asset,
        args.is_some_and(|args| has_flag(args, "--rescan")),
    )?;
    let account = wallet.0.shielded_account();
    let proving_key = shielded_proving_key()?;
    let mut rng = rand_core_halo2::OsRng;
    let receiver = account
        .address(&mut rng)
        .map_err(|error| error.to_string())?;
    let main = account
        .build_payment(
            asset,
            asset_pool.anchor().map_err(|error| format!("{error:?}"))?,
            i128::from(amount),
            &[],
            &[],
            &[(receiver, amount, Vec::new())],
            &asset_pool,
            proving_key,
            &mut rng,
        )
        .map_err(|error| error.to_string())?
        .with_transparent_asset(wallet.0.program_id, inputs, None);
    let transaction = converge_quote(&rpc, 1, 1, |fee, burn| {
        let funding = fee.checked_add(burn).ok_or("fee and burn overflow")?;
        let mut rng = rand_core_halo2::OsRng;
        let fee_proof = account
            .build_payment(
                XPQ_SHIELDED_ASSET,
                xpq_pool.anchor().map_err(|error| format!("{error:?}"))?,
                -i128::from(funding),
                &xpq_store
                    .unspent_notes(&account)
                    .map_err(|error| error.to_string())?,
                &xpq_store.spent_nullifiers(),
                &[],
                &xpq_pool,
                &proving_key,
                &mut rng,
            )
            .map_err(|error| error.to_string())?;
        let payment = empty_coin_payment(wallet.0.program_id, Vec::new(), fee)?;
        wallet
            .0
            .sign_shielded_invocation_with_xpq_fee(main.clone(), fee_proof, payment)
    })?;
    let submit = submission_args(args, path, rpc);
    transaction::submit_or_print_transaction(
        &submit,
        &AuthorizedProgramEnvelope::Program(Box::new(transaction)),
    )
}

fn unshield_asset(args: Option<&[String]>) -> Result<(), String> {
    let (path, rpc, wallet) = wallet_rpc(args)?;
    let asset = argument(args, "--asset", "Asset contract ID")?
        .parse::<AssetContract>()
        .map_err(|_| "invalid asset contract ID")?;
    let recipient = program_id_from_string(&argument(
        args,
        "--to",
        "Transparent asset recipient Program ID",
    )?)
    .map_err(|error| error.to_string())?;
    let amount = parse_amount(&argument(args, "--amount", "Asset amount to Unshield")?)?.as_zeno();
    if amount == 0 {
        return Err("Unshield amount must be positive".into());
    }
    let (xpq_pool, xpq_store, asset_pool, asset_store) = sync_asset_notes(
        &rpc,
        &path,
        &wallet.0,
        asset,
        args.is_some_and(|args| has_flag(args, "--rescan")),
    )?;
    let account = wallet.0.shielded_account();
    let proving_key = shielded_proving_key()?;
    let mut rng = rand_core_halo2::OsRng;
    let main = account
        .build_payment(
            asset,
            asset_pool.anchor().map_err(|error| format!("{error:?}"))?,
            -i128::from(amount),
            &asset_store
                .unspent_notes(&account)
                .map_err(|error| error.to_string())?,
            &asset_store.spent_nullifiers(),
            &[],
            &asset_pool,
            &proving_key,
            &mut rng,
        )
        .map_err(|error| error.to_string())?
        .with_transparent_asset(
            wallet.0.program_id,
            Vec::new(),
            Some((Unit::from_units(amount), Owner::Program(recipient))),
        );
    let transaction = converge_quote(&rpc, 1, 1, |fee, burn| {
        let funding = fee.checked_add(burn).ok_or("fee and burn overflow")?;
        let mut rng = rand_core_halo2::OsRng;
        let fee_proof = build_xpq_fee_proof(
            &account,
            &xpq_pool,
            &xpq_store,
            funding,
            proving_key,
            &mut rng,
        )?;
        let payment = empty_coin_payment(wallet.0.program_id, Vec::new(), fee)?;
        wallet
            .0
            .sign_shielded_invocation_with_xpq_fee(main.clone(), fee_proof, payment)
    })?;
    let submit = submission_args(args, path, rpc);
    transaction::submit_or_print_transaction(
        &submit,
        &AuthorizedProgramEnvelope::Program(Box::new(transaction)),
    )
}

fn transfer_asset(args: Option<&[String]>) -> Result<(), String> {
    let (path, rpc, wallet) = wallet_rpc(args)?;
    let asset = argument(args, "--asset", "Asset contract ID")?
        .parse::<AssetContract>()
        .map_err(|_| "invalid asset contract ID")?;
    let recipient = argument(args, "--to", "Shielded asset address")?
        .parse::<ShieldedAddress>()
        .map_err(|error| error.to_string())?;
    let amount = parse_amount(&argument(args, "--amount", "Asset amount to transfer")?)?.as_zeno();
    if amount == 0 {
        return Err("Transfer amount must be positive".into());
    }
    let memo = memo(args)?;
    if memo.len() > kernel::shielded::SHIELDED_NOTE_MEMO_SIZE {
        return Err("memo exceeds 512 bytes".into());
    }
    let (xpq_pool, xpq_store, asset_pool, asset_store) = sync_asset_notes(
        &rpc,
        &path,
        &wallet.0,
        asset,
        args.is_some_and(|args| has_flag(args, "--rescan")),
    )?;
    let account = wallet.0.shielded_account();
    let proving_key = shielded_proving_key()?;
    let mut rng = rand_core_halo2::OsRng;
    let main = account
        .build_payment(
            asset,
            asset_pool.anchor().map_err(|error| format!("{error:?}"))?,
            0,
            &asset_store
                .unspent_notes(&account)
                .map_err(|error| error.to_string())?,
            &asset_store.spent_nullifiers(),
            &[(recipient, amount, memo.clone())],
            &asset_pool,
            &proving_key,
            &mut rng,
        )
        .map_err(|error| error.to_string())?
        .with_transparent_asset(wallet.0.program_id, Vec::new(), None);
    let transaction = converge_quote(&rpc, 1, 1, |fee, burn| {
        let funding = fee.checked_add(burn).ok_or("fee and burn overflow")?;
        let mut rng = rand_core_halo2::OsRng;
        let fee_proof = build_xpq_fee_proof(
            &account,
            &xpq_pool,
            &xpq_store,
            funding,
            proving_key,
            &mut rng,
        )?;
        let payment = empty_coin_payment(wallet.0.program_id, Vec::new(), fee)?;
        wallet
            .0
            .sign_shielded_invocation_with_xpq_fee(main.clone(), fee_proof, payment)
    })?;
    let submit = submission_args(args, path, rpc);
    transaction::submit_or_print_transaction(
        &submit,
        &AuthorizedProgramEnvelope::Program(Box::new(transaction)),
    )
}

fn show_asset_balance(args: Option<&[String]>) -> Result<(), String> {
    let (path, rpc, wallet) = wallet_rpc(args)?;
    let asset = argument(args, "--asset", "Asset contract ID")?
        .parse::<AssetContract>()
        .map_err(|_| "invalid asset contract ID")?;
    let (_, _, _, store) = sync_asset_notes(
        &rpc,
        &path,
        &wallet.0,
        asset,
        args.is_some_and(|args| has_flag(args, "--rescan")),
    )?;
    let account = wallet.0.shielded_account();
    let balance = store
        .balance(&account)
        .ok_or("failed to calculate shielded asset balance")?;
    println!("Shielded asset balance: {}", format_amount(balance));
    Ok(())
}

fn build_xpq_fee_proof(
    account: &wallet::ShieldedAccount,
    pool: &ShieldedPoolState,
    store: &wallet::ShieldedNoteStore,
    amount: u64,
    proving_key: &ShieldedProvingKey,
    rng: &mut rand_core_halo2::OsRng,
) -> Result<ShieldedTransaction, String> {
    account
        .build_payment(
            XPQ_SHIELDED_ASSET,
            pool.anchor().map_err(|error| format!("{error:?}"))?,
            -i128::from(amount),
            &store
                .unspent_notes(account)
                .map_err(|error| error.to_string())?,
            &store.spent_nullifiers(),
            &[],
            pool,
            proving_key,
            rng,
        )
        .map_err(|error| error.to_string())
}

fn fetch_asset_shares(
    rpc: &str,
    owner: ProgramId,
    asset: AssetContract,
) -> Result<Vec<(Share, u64)>, String> {
    let owner = kernel::crypto::program_id_to_string(&owner);
    let mut route = format!("/program/asset/{asset}/balance/{owner}?limit=256");
    let mut result = Vec::new();
    loop {
        let page: serde_json::Value = http_get_json(rpc, &route)?;
        for share in page["shares"]
            .as_array()
            .ok_or("node returned an invalid asset share page")?
        {
            let id = share["share_id"]
                .as_str()
                .ok_or("node asset share ID is missing")?
                .parse::<Share>()
                .map_err(|_| "node returned an invalid asset share ID")?;
            let amount = share["amount"]
                .as_str()
                .ok_or("node asset share amount is missing")?
                .parse::<u64>()
                .map_err(|_| "node returned an invalid asset share amount")?;
            result.push((id, amount));
        }
        match page["next_cursor"].as_str() {
            Some(cursor) => {
                route = format!("/program/asset/{asset}/balance/{owner}?limit=256&after={cursor}")
            }
            None => break,
        }
    }
    Ok(result)
}

fn sync_asset_notes(
    rpc: &str,
    path: &str,
    wallet: &wallet::AccountWallet,
    asset: AssetContract,
    rescan: bool,
) -> Result<
    (
        ShieldedPoolState,
        wallet::ShieldedNoteStore,
        ShieldedPoolState,
        wallet::ShieldedNoteStore,
    ),
    String,
> {
    if asset == XPQ_SHIELDED_ASSET {
        return Err("the reserved XPQ asset ID is not a program asset".into());
    }
    let mut pools = sync::pools(rpc, path, wallet, rescan)?;
    let (xpq_pool, xpq_store) = pools.remove(&XPQ_SHIELDED_ASSET).unwrap_or_default();
    let (asset_pool, asset_store) = pools.remove(&asset).unwrap_or_default();
    Ok((xpq_pool, xpq_store, asset_pool, asset_store))
}

fn empty_coin_payment(
    signer: ProgramId,
    outputs: Vec<CoinOutput>,
    fee: u64,
) -> Result<CoinTransition, String> {
    CoinTransition::shielded_payment(signer, outputs, CoinCharges::new(Zeno::from_zeno(fee)))
        .map_err(|error| error.to_string())
}

fn converge_quote(
    rpc: &str,
    mut fee: u64,
    mut burn: u64,
    mut build: impl FnMut(u64, u64) -> Result<kernel::program::AuthorizedProgramInvocation, String>,
) -> Result<kernel::program::AuthorizedProgramInvocation, String> {
    for _ in 0..MAX_FEE_CONVERGENCE_ROUNDS {
        let transaction = build(fee, burn)?;
        let envelope = AuthorizedProgramEnvelope::Program(Box::new(transaction.clone()));
        let bytes = canonical_bytes(&envelope).map_err(|error| error.to_string())?;
        let quote: ShieldedFeeQuote = http_post_bytes(rpc, "/program/shielded-quote", &bytes)?;
        if quote.minimum_fee == fee && quote.protocol_burn == burn {
            return Ok(transaction);
        }
        fee = quote.minimum_fee;
        burn = quote.protocol_burn;
    }
    Err("shielded fee and burn quote did not converge".into())
}

fn available_coins(rpc: &str, program_id: ProgramId) -> Result<Vec<AccountUtxo>, String> {
    let id = kernel::crypto::program_id_to_string(&program_id);
    let response = super::rpc::fetch_account(rpc, &id)?;
    let mut utxos = response
        .utxos
        .into_iter()
        .filter(|utxo| !utxo.reserved)
        .collect::<Vec<_>>();
    utxos.sort_by_key(|utxo| std::cmp::Reverse(utxo.amount));
    Ok(utxos)
}

fn select_coin_inputs(
    candidates: &[AccountUtxo],
    required: u64,
) -> Result<(Vec<CoinShare>, u64), String> {
    let mut selected = Vec::new();
    let mut total = 0u64;
    for utxo in candidates {
        if total >= required {
            break;
        }
        total = total
            .checked_add(utxo.amount)
            .ok_or("available XPQ amount overflow")?;
        selected
            .push(CoinShare::from_str(&utxo.id).map_err(|_| "node returned invalid CoinShare")?);
    }
    if total < required {
        return Err("insufficient transparent XPQ to Shield plus fee and burn".into());
    }
    Ok((selected, total))
}

fn sync_notes(
    rpc: &str,
    path: &str,
    wallet: &wallet::AccountWallet,
    rescan: bool,
) -> Result<(ShieldedPoolState, wallet::ShieldedNoteStore), String> {
    Ok(sync::pools(rpc, path, wallet, rescan)?
        .remove(&XPQ_SHIELDED_ASSET)
        .unwrap_or_default())
}

fn shielded_proving_key() -> Result<&'static ShieldedProvingKey, String> {
    SHIELDED_PROVING_KEY
        .get_or_init(|| ShieldedProvingKey::build().map_err(|error| error.to_string()))
        .as_ref()
        .map_err(Clone::clone)
}

fn shielded_sync_get_block(rpc: &str, height: u64) -> Result<serde_json::Value, String> {
    const RETRIES: usize = 5;
    for attempt in 0..RETRIES {
        match http_get_json(rpc, &format!("/block/{height}")) {
            Ok(block) => return Ok(block),
            Err(error) if error.contains("429 Too Many Requests") && attempt + 1 < RETRIES => {
                let delay_ms = 200u64.saturating_mul(1u64 << attempt);
                std::thread::sleep(std::time::Duration::from_millis(delay_ms));
            }
            Err(error) => return Err(error),
        }
    }
    Err("node RPC remained rate limited while syncing shielded history".into())
}

type ShieldedProvingKey = kernel::shielded::circuit::ProvingKey;

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).into()).collect()
    }

    #[test]
    fn shielded_cli_rejects_ambiguous_or_missing_parameters_before_loading_wallet() {
        for values in [
            args(&["--amount"]),
            args(&["--amount", "1", "--unknown", "2"]),
            args(&["--amount", "1", "--amount", "2"]),
            args(&["--asset", "asset", "--amount", "1"]),
            args(&["--input", "share", "--amount", "1"]),
            args(&["--amount", "--offline"]),
        ] {
            assert!(command("shielded-shield", &values).is_err());
        }
        assert!(validate_command_args("shielded-transfer", &args(&["--to", "receiver"])).is_err());
        assert!(validate_command_args("shielded-address", &args(&["--rpc", "host"])).is_err());
        assert!(
            validate_command_args(
                "shielded-shield",
                &args(&[
                    "--asset",
                    "asset",
                    "--input",
                    "a",
                    "--input",
                    "b",
                    "--offline"
                ])
            )
            .is_ok()
        );
        assert!(
            validate_command_args(
                "shielded-transfer",
                &args(&[
                    "--to", "receiver", "--amount", "1", "--memo", "", "--rescan"
                ])
            )
            .is_ok()
        );
    }

    #[test]
    fn shielded_address_command_needs_no_rpc_and_oversized_memos_are_rejected() {
        let mut random = [0; 16];
        getrandom::fill(&mut random).unwrap();
        let path = std::env::temp_dir().join(format!("shielded-cli-{}.dat", hex::encode(random)));
        let mnemonic = wallet::encode_bip39_mnemonic(&[37; 16]).unwrap();
        let mut wallet = account_wallet_from_bip39_mnemonic(&mnemonic, Signature::MlDsa44).unwrap();
        wallet.mnemonic = Some(mnemonic);
        wallet.initialize_shielded_address().unwrap();
        write_account_wallet(path.to_str().unwrap(), &wallet).unwrap();
        command(
            "shielded-address",
            &args(&["--wallet", path.to_str().unwrap()]),
        )
        .unwrap();
        assert!(memo(Some(&args(&["--memo", &"x".repeat(513)]))).is_err());
        assert_eq!(
            memo(Some(&args(&["--memo", &"x".repeat(512)])))
                .unwrap()
                .len(),
            512
        );
        fs::remove_file(path).unwrap();
    }
}
