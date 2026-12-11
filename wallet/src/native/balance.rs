use super::cli::format_asset_amount;
use super::*;

pub(super) fn print_balance(args: &[String]) -> Result<(), String> {
    let path = option(args, "--wallet").unwrap_or(DEFAULT_WALLET_PATH);
    let rpc = option(args, "--rpc").unwrap_or(default_rpc_addr());
    let bytes =
        Zeroizing::new(fs::read(path).map_err(|error| format!("failed to read {path}: {error}"))?);
    let wallet = account_wallet_from_file_bytes(&bytes)?;
    println!("Program ID: {}", wallet.program_id);
    let balance = fetch_wallet_balance(rpc, &wallet);
    drop(wallet);
    match &balance {
        Ok(balance) => print_account_balance(balance)?,
        Err(error) => println!("Balance unavailable: {error}"),
    }
    println!();
    println!("Network totals:");
    match http_get_json::<NodeBurnResponse>(rpc, "/status") {
        Ok(burn) => {
            println!("Total Mined: {}", format_amount(burn.total_mined));
            println!("Total Burned: {}", format_amount(burn.total_burned));
            println!("Supply: {}", format_amount(burn.supply));
        }
        Err(error) => println!("Network totals unavailable: {error}"),
    }
    balance.map(|_| ())
}

fn fetch_wallet_balance(rpc: &str, wallet: &AccountWallet) -> Result<BalanceResponse, String> {
    http_get_json(rpc, &format!("/program/balance/{}", wallet.program_id))
}

fn print_account_balance(balance: &BalanceResponse) -> Result<(), String> {
    println!("Available: {}", format_amount(balance.total));
    println!("Reserved: {}", format_amount(balance.reserved));
    println!("UTXOs: {}", balance.utxo_count);
    println!("Program assets: {}", balance.program_assets.len());
    for asset in &balance.program_assets {
        let owned = if let Some(balance) = &asset.balance {
            balance.clone()
        } else {
            asset
                .shares
                .iter()
                .try_fold(0_u128, |sum, share| {
                    let amount = share
                        .amount
                        .parse::<u128>()
                        .map_err(|_| "invalid program amount")?;
                    sum.checked_add(amount).ok_or("program balance overflow")
                })?
                .to_string()
        };
        let share_count = asset.share_count.unwrap_or(asset.shares.len());
        println!(
            "  {} ({}) — {} ({} shares)",
            asset.name,
            asset.asset,
            format_asset_amount(&owned, asset.decimals)?,
            share_count,
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn balance_queries_the_wallets_single_identity_and_propagates_rpc_errors() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let wallet = account_wallet_from_bip39_mnemonic(phrase, Signature::MlDsa44).unwrap();
        let identity = wallet.program_id;
        for fail in [false, true] {
            let expected = identity.to_string();
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap().to_string();
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    request.push(byte[0]);
                    assert!(request.len() < 2048);
                }
                assert!(
                    String::from_utf8(request)
                        .unwrap()
                        .starts_with(&format!("GET /program/balance/{expected} HTTP/1.1\r\n"))
                );
                let (status, body) = if fail {
                    (
                        "500 Internal Server Error",
                        "{\"error\":\"account unavailable\"}".to_owned(),
                    )
                } else {
                    (
                        "200 OK",
                        serde_json::json!({
                            "total":0,"reserved":73,"utxo_count":2,"program_assets":[]
                        })
                        .to_string(),
                    )
                };
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            });
            let result = fetch_wallet_balance(&address, &wallet);
            server.join().unwrap();
            if fail {
                assert!(result.err().unwrap().contains("account unavailable"));
            } else {
                let balance = result.unwrap();
                assert_eq!(balance.total, 0);
                assert_eq!(balance.reserved, 73);
                assert_eq!(balance.utxo_count, 2);
            }
            assert_eq!(wallet.program_id, identity);
        }
    }
}
