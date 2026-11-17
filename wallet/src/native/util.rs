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
        "wallet [menu]\nwallet new [--wallet PATH] [--words 12|24] [--account account] [--salt HEX32]\nwallet restore --mnemonic PHRASE [--wallet PATH] [--account ACCOUNT] [--salt HEX32]\nwallet accounts [--wallet PATH]\nwallet account-add [--salt HEX32] [--wallet PATH]\nwallet account-use --salt HEX32 [--wallet PATH]\nwallet program-id [--wallet PATH]\nwallet balance [--wallet PATH] [--rpc ADDRESS]\nwallet history [--wallet PATH] [--rpc ADDRESS] [--limit 1..=250] [--before CURSOR]\nwallet utxos [--wallet PATH] [--rpc ADDRESS]\nwallet sign-spend ([--input COIN_ID...] --to PROGRAM_ID --amount CoinShare | --output PROGRAM_ID=AMOUNT...) [--change CoinShare --change-to PROGRAM_ID] [--rpc ADDRESS] [--wallet PATH] [--offline]\nwallet consolidate [--wallet PATH] [--rpc ADDRESS] [--offline]\nwallet version\n\nRepeat --output PROGRAM_ID=AMOUNT up to 255 times to split one XPQ transfer. Do not combine --output with --to or --amount. Coin amounts have 8 decimals. Account salts are exactly 16 bytes (32 hex characters). New wallets default to 24 mnemonic words for every signature scheme; --words 12 remains an explicit option. Registered signature accounts are active from genesis. Signed transactions are submitted to node RPC automatically. Use --offline to print canonical transaction hex instead. The wallet automatically calculates the miner fee from canonical transaction bytes; manual --miner fee input is not supported. Consolidation merges selected CoinShare UTXOs into one self-owned output and remains subject to archival burn and miner fee. History reports canonical program_id activity; UTXO tracker reads the wallet account endpoint and follows paginated UTXOs.\nRunning without a command opens the interactive menu.\nWithout --input, spend selects active CoinShare inputs and calculates change through node RPC."
    );
    println!(
        "\nProgram asset commands:\nwallet program-register --name NAME --max-supply AMOUNT --initial-mint AMOUNT [--fixed-supply] [--wallet PATH] [--rpc ADDRESS] [--offline]\nwallet program-mint --asset CONTRACT --to PROGRAM_ID --amount AMOUNT [--wallet PATH] [--rpc ADDRESS] [--offline]\nwallet program-transfer --asset CONTRACT (--to PROGRAM_ID --amount AMOUNT | --output PROGRAM_ID=AMOUNT ...) [--coin-output PROGRAM_ID=AMOUNT ...] [--wallet PATH] [--rpc ADDRESS] [--offline]\nwallet program-burn --asset CONTRACT --amount AMOUNT [--wallet PATH] [--rpc ADDRESS] [--offline]\nwallet program-consolidate --asset CONTRACT [--wallet PATH] [--rpc ADDRESS] [--offline]\nwallet program-info --asset CONTRACT [--rpc ADDRESS]\nwallet program-balance --asset CONTRACT [--program-id PROGRAM_ID | --wallet PATH] [--rpc ADDRESS]\n\nRepeat --output PROGRAM_ID=AMOUNT to split one asset transfer across up to 254 recipients. Do not combine --output with --to/--amount. Asset amounts have 8 decimals. Repeat --coin-output PROGRAM_ID=AMOUNT to include XPQ outputs in the same asset transfer transaction (up to 255 recipients). XPQ inputs, change, miner fee and protocol burn are calculated automatically. --offline prints a signed transaction but still needs RPC for inputs and fee quote. Wait for confirmation before dependent operations."
    );
    println!(
        "\nBytecode deployment and execution:\nwallet program-deploy --code PROGRAM.xpvm --nonce NONCE [--wallet PATH] [--rpc ADDRESS] [--offline]\nwallet program-call --program-id HEX_ID [--data HEX_DATA] [--deposit XPQ_AMOUNT] [--wallet PATH] [--rpc ADDRESS] [--offline]\nwallet program-account --program-id HEX_ID [--rpc ADDRESS]"
    );
    #[cfg(feature = "shielded")]
    println!(
        "\nShielded commands (XPQ by default; --asset CONTRACT selects a program asset):\nwallet shielded-address [--wallet PATH]\nwallet shielded-balance [--asset CONTRACT] [--wallet PATH] [--rpc ADDRESS] [--rescan]\nwallet shielded-shield --amount XPQ [--wallet PATH] [--rpc ADDRESS] [--offline]\nwallet shielded-shield --asset CONTRACT --input SHARE_ID... [--wallet PATH] [--rpc ADDRESS] [--offline]\nwallet shielded-unshield --to PROGRAM_ID --amount AMOUNT [--asset CONTRACT] [--wallet PATH] [--rpc ADDRESS] [--offline]\nwallet shielded-transfer --to SHIELDED_ADDRESS --amount AMOUNT [--memo TEXT] [--asset CONTRACT] [--wallet PATH] [--rpc ADDRESS] [--offline]\nShielded asset calls require shielded XPQ for fees. --rescan rebuilds the private scanner cache from genesis; otherwise scans resume at the last verified checkpoint. --offline still needs RPC for note sync and fee quotes."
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
