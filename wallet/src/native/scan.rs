use super::*;

pub(super) fn scan(args: &[String]) -> Result<(), String> {
    let kind = args.first().ok_or(
        "usage: xparq scan addr <PROGRAM_ID> [--rpc ADDRESS] | xparq scan hash <HASH> [--rpc ADDRESS]",
    )?;
    let target = args.get(1).ok_or(
        "usage: xparq scan addr <PROGRAM_ID> [--rpc ADDRESS] | xparq scan hash <HASH> [--rpc ADDRESS]",
    )?;

    let mut rpc = default_rpc_addr();
    let mut index = 2;
    while index < args.len() {
        match args[index].as_str() {
            "--rpc" => {
                index += 1;
                rpc = args.get(index).ok_or("missing value for --rpc")?;
            }
            option => return Err(format!("unknown scan option `{option}`")),
        }
        index += 1;
    }

    let route = match kind.as_str() {
        "addr" | "address" => {
            if target.len() != 64 || !target.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err("address must be a 64-character hexadecimal Program ID".into());
            }
            let program_id = program_id_from_string(target).map_err(|_| "invalid Program ID")?;
            format!(
                "/explorer/program/{}",
                kernel::crypto::program_id_to_string(&program_id)
            )
        }
        "hash" => {
            if target.len() != 64 || !target.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err("transaction hash must be 64 hexadecimal characters".into());
            }
            format!("/explorer/transaction/{target}")
        }
        _ => return Err("scan type must be `addr` or `hash`".into()),
    };

    let response: serde_json::Value = http_get_json(rpc, &route)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&response).map_err(|error| error.to_string())?
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::scan;

    #[test]
    fn scan_rejects_unknown_kinds_and_malformed_identifiers_before_rpc() {
        assert!(scan(&[]).unwrap_err().contains("usage: xparq scan"));
        assert_eq!(
            scan(&["addr".into(), "bad".into()]).unwrap_err(),
            "address must be a 64-character hexadecimal Program ID"
        );
        assert_eq!(
            scan(&["hash".into(), "bad".into()]).unwrap_err(),
            "transaction hash must be 64 hexadecimal characters"
        );
        assert_eq!(
            scan(&["height".into(), "1".into()]).unwrap_err(),
            "scan type must be `addr` or `hash`"
        );
    }
}
