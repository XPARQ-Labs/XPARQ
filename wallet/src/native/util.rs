use super::*;

pub(super) fn option<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|pair| pair[0] == name)
        .map(|pair| pair[1].as_str())
}

pub(super) fn repeated_options<'a>(args: &'a [String], name: &str) -> Vec<&'a str> {
    args.windows(2)
        .filter(|pair| pair[0] == name)
        .map(|pair| pair[1].as_str())
        .collect()
}

pub(super) fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|argument| argument == name)
}

pub(super) fn reject_removed_account_options(args: &[String]) -> Result<(), String> {
    if args
        .iter()
        .any(|argument| matches!(argument.split('=').next(), Some("--salt" | "--legacy-salt")))
    {
        return Err("--salt and --legacy-salt are no longer supported; signature accounts are derived from the public key without account salts".into());
    }
    Ok(())
}

pub(super) fn parse_amount(value: &str) -> Result<Zeno, String> {
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    if fraction.len() > DECIMALS as usize || whole.is_empty() {
        return Err(format!("invalid CoinShare amount `{value}`"));
    }
    let whole = whole
        .parse::<u64>()
        .map_err(|_| format!("invalid CoinShare amount `{value}`"))?;
    let mut fraction_text = fraction.to_string();
    fraction_text.extend(std::iter::repeat_n('0', DECIMALS as usize - fraction.len()));
    let fraction = fraction_text
        .parse::<u64>()
        .map_err(|_| format!("invalid CoinShare amount `{value}`"))?;
    let units = whole
        .checked_mul(CoinShare::ZENO_PER_COIN)
        .and_then(|units| units.checked_add(fraction))
        .ok_or_else(|| "CoinShare amount overflow".to_string())?;
    if units == 0 {
        return Err("CoinShare amount must be positive".to_string());
    }
    Ok(Zeno::from_zeno(units))
}

pub(super) fn format_amount(units: u64) -> String {
    let whole = units / CoinShare::ZENO_PER_COIN;
    let fraction = units % CoinShare::ZENO_PER_COIN;
    let width = DECIMALS as usize;
    format!("{whole}.{fraction:0width$} XPQ")
}

pub(super) fn print_help() {
    println!(
        "xparq new [--wallet PATH] [--words 12|24] [--account ACCOUNT]\nxparq restore --mnemonic PHRASE [--wallet PATH] [--account ACCOUNT]\nxparq program-id [--wallet PATH]\nxparq balance [--wallet PATH] [--rpc ADDRESS]\nxparq history [--wallet PATH] [--rpc ADDRESS] [--limit 1..=250] [--before CURSOR]\nxparq utxos [--wallet PATH] [--rpc ADDRESS]\nxparq send ([--input COIN_ID...] --to PROGRAM_ID --amount XPQ | --output PROGRAM_ID=AMOUNT...) [--change CoinShare --change-to PROGRAM_ID] [--rpc ADDRESS] [--wallet PATH] [--offline]\nxparq consolidate [--wallet PATH] [--rpc ADDRESS] [--offline]\nxparq scan addr <PROGRAM_ID> [--rpc ADDRESS] | xparq scan hash <TRANSACTION_HASH> [--rpc ADDRESS]\nxparq wallet <wallet-command> [wallet-options]\n\nRepeat --output PROGRAM_ID=AMOUNT up to 255 times to split one XPQ transfer. Do not combine --output with --to or --amount. Coin amounts have 8 decimals. Each mnemonic and signature scheme has one Program ID. New wallets default to 24 mnemonic words for every signature scheme; --words 12 remains an explicit option. Signed transactions are submitted to node RPC automatically. Use --offline to print canonical transaction hex instead. The wallet automatically calculates the miner fee from canonical transaction bytes; manual --miner fee input is not supported. Consolidation merges selected CoinShare UTXOs into one self-owned output and remains subject to archival burn and miner fee. History reports canonical program_id activity; UTXO tracker reads the wallet account endpoint and follows paginated UTXOs.\nWithout --input, send selects active CoinShare inputs and calculates change through node RPC."
    );
    println!(
        "\nProgram asset commands:\nxparq program-register --name NAME --max-supply AMOUNT --initial-mint AMOUNT [--decimals 0..19] [--fixed-supply] [--wallet PATH] [--rpc ADDRESS] [--offline]\nxparq program-mint --asset CONTRACT --to PROGRAM_ID --amount AMOUNT [--wallet PATH] [--rpc ADDRESS] [--offline]\nxparq program-transfer --asset CONTRACT (--to PROGRAM_ID --amount AMOUNT | --output PROGRAM_ID=AMOUNT ...) [--coin-output PROGRAM_ID=AMOUNT ...] [--wallet PATH] [--rpc ADDRESS] [--offline]\nxparq program-burn --asset CONTRACT --amount AMOUNT [--wallet PATH] [--rpc ADDRESS] [--offline]\nxparq program-consolidate --asset CONTRACT [--wallet PATH] [--rpc ADDRESS] [--offline]\nxparq program-info --asset CONTRACT [--rpc ADDRESS]\nxparq program-balance --asset CONTRACT [--program-id PROGRAM_ID | --wallet PATH] [--rpc ADDRESS]\n\nRepeat --output PROGRAM_ID=AMOUNT to split one asset transfer across up to 254 recipients. Do not combine --output with --to/--amount. Asset decimals default to 0 and can only be selected at registration with --decimals (0..19); they are permanent. Amounts follow each asset's precision and are stored as integer u64 base units. Repeat --coin-output PROGRAM_ID=AMOUNT to include XPQ outputs in the same asset transfer transaction (up to 255 recipients). XPQ inputs, change, miner fee and protocol burn are calculated automatically. --offline prints a signed transaction but still needs RPC for inputs and fee quote. Wait for confirmation before dependent operations."
    );
    println!(
        "\nBytecode deployment and execution:\nxparq program-deploy --code PROGRAM.xpvm --nonce NONCE [--wallet PATH] [--rpc ADDRESS] [--offline]\nxparq program-call --program-id HEX_ID [--data HEX_DATA] [--deposit XPQ_AMOUNT] [--wallet PATH] [--rpc ADDRESS] [--offline]\nxparq wallet program-account --program-id HEX_ID [--rpc ADDRESS]"
    );
    println!("\nRPC default: --rpc overrides XPARQ_RPC, then RPC_ADDR, then the network default.");
}

pub(super) fn parse_owner(value: &str) -> Result<kernel::common::Owner, String> {
    if let Some(id) = value.strip_prefix("program:") {
        let bytes: [u8; 32] = hex::decode(id)
            .map_err(|_| "invalid program recipient")?
            .try_into()
            .map_err(|_| "program recipient must contain 32 bytes")?;
        Ok(kernel::common::Owner::Program(
            kernel::program::ProgramId::from_bytes(bytes),
        ))
    } else {
        program_id_from_string(value)
            .map(kernel::common::Owner::Program)
            .map_err(|e| e.to_string())
    }
}
