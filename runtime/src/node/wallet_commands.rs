pub(super) fn is_wallet_command(command: &str) -> bool {
    matches!(
        command,
        "new"
            | "restore"
            | "program-id"
            | "balance"
            | "history"
            | "utxos"
            | "utxo-tracker"
            | "sign-spend"
            | "send"
            | "consolidate"
    ) || (command.starts_with("program-") && command != "program-account")
}

pub(super) fn wallet(args: &[String]) -> Result<(), String> {
    run(args.to_vec())
}

pub(super) fn command(command: &str, args: &[String]) -> Result<(), String> {
    let mut forwarded = Vec::with_capacity(args.len() + 1);
    forwarded.push(command.to_owned());
    forwarded.extend_from_slice(args);
    run(forwarded)
}

fn run(args: Vec<String>) -> Result<(), String> {
    if let Err(error) = wallet::harden_process_memory() {
        eprintln!("node: warning: wallet process memory hardening failed: {error}");
    }
    wallet::native::run(args)
}
