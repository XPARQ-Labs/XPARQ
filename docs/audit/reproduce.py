#!/usr/bin/env python3
"""Check the current parser and pagination behavior behind historical A-02/A-03.

Run: python3 docs/audit/reproduce.py (requires rustc).
Extracts current production functions and limits, replacing dependencies with
stubs. The body checks are transport-only: no VM validation, deployment, RPC,
signing keys, or chain mutations. Success does not mean all findings are fixed.
"""
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def function(path, name, end):
    source = (ROOT / path).read_text()
    marker = f"pub(super) fn {name}("
    if source.count(marker) != 1 or source.count(end) != 1:
        raise RuntimeError(f"{path}: function boundaries changed; review this helper")
    start = source.index(marker)
    return source[start:source.index(end, start)].replace("pub(super) fn", "fn", 1)


def constant(path, name):
    source = (ROOT / path).read_text()
    matches = re.findall(rf"^(?:pub )?const {name}: [^;]+;", source, re.MULTILINE)
    if len(matches) != 1:
        raise RuntimeError(f"{path}: cannot locate unique {name}; review this helper")
    return matches[0]


parser = function("runtime/src/node/rpc.rs", "read_http_request", "pub(super) fn write_http_response")
fetch = function("wallet/src/native/rpc.rs", "fetch_account", "pub(super) fn http_get_json")
constants = "\n".join(constant("runtime/src/node/mod.rs", name) for name in (
    "MAX_RPC_HEADER_SIZE", "MAX_STORED_TRANSACTION_SIZE",
))
kernel_limits = "mod kernel { pub mod program {\n" + constant(
    "kernel/src/program/mod.rs", "MAX_PROGRAM_INVOCATION_SIZE",
) + "\n} pub mod block {\n" + "\n".join(
    constant("kernel/src/blockchain/block.rs", name)
    for name in ("MAX_BLOCK_SIZE", "MAX_OPERATION_SIZE")
) + "\n} }\n"

harness = r'''
use std::io::Read;
use std::sync::atomic::{AtomicUsize, Ordering};
struct HttpRequest { headers: String, body: Vec<u8> }
struct AccountResponse {
    utxos: Vec<u8>,
    next_utxo_offset: Option<usize>,
    next_utxo_cursor: Option<String>,
}
static CALLS: AtomicUsize = AtomicUsize::new(0);
fn http_get_json(_rpc: &str, _route: &str) -> Result<AccountResponse, String> {
    let call = CALLS.fetch_add(1, Ordering::SeqCst) + 1;
    // Bound the helper even if production accepts repeated cursors indefinitely.
    if call > 5 { return Err("mock stopped after five repeated pages".into()); }
    Ok(AccountResponse {
        utxos: vec![1], next_utxo_offset: Some(1),
        next_utxo_cursor: Some("unchanged-cursor".into()),
    })
}
'''
harness += kernel_limits + constants + "\n" + parser + fetch
harness += r'''
fn request(route: &str, length: usize, include_body: bool) -> std::io::Cursor<Vec<u8>> {
    let mut bytes = format!(
        "POST {route} HTTP/1.1\r\nContent-Length: {length}\r\n\r\n"
    ).into_bytes();
    if include_body {
        bytes.resize(bytes.len() + length, 0);
    }
    std::io::Cursor::new(bytes)
}

fn main() {
    // Historical A-02 sample size, with dummy bytes: only exercise transport.
    let length = 270_023;
    assert!(length > MAX_STORED_TRANSACTION_SIZE);
    assert!(length <= kernel::block::MAX_OPERATION_SIZE);
    for route in ["/program/deploy", "/program/deploy/quote"] {
        let parsed = read_http_request(&mut request(route, length, true))
            .unwrap_or_else(|error| panic!("A-02 regression at {route}: {error}"));
        assert_eq!(parsed.body.len(), length);
        let error = read_http_request(&mut request(
            route, kernel::block::MAX_OPERATION_SIZE + 1, false,
        )).err().expect("deployment requests above the operation limit must fail");
        assert!(error.contains("operation size limit"), "{error}");
    }
    let error = read_http_request(&mut request(
        "/transaction", MAX_STORED_TRANSACTION_SIZE + 1, false,
    )).err().expect("ordinary transaction requests must retain their limit");
    assert!(error.contains("transaction size limit"), "{error}");
    println!("A-02 transport check PASS: both deployment routes accept {length} bytes; \
        the transaction limit and deployment operation limit remain enforced.");
    println!("Scope: dummy request bodies; bytecode/envelopes and deployment handlers are not validated.");

    match fetch_account("mock", "synthetic-address") {
        Err(error) if error == "mock stopped after five repeated pages" => {
            assert_eq!(CALLS.load(Ordering::SeqCst), 6);
            println!("A-03 STILL OBSERVABLE: five mock pages with the same cursor \
                were accepted; only the bounded mock stopped further requests.");
        }
        Err(error) => println!("A-03 not reproduced: pagination rejected the mock \
            after {} requests: {error}", CALLS.load(Ordering::SeqCst)),
        Ok(_) => println!("A-03 not reproduced: pagination completed after {} mock requests.",
            CALLS.load(Ordering::SeqCst)),
    }
}
'''

with tempfile.TemporaryDirectory(prefix="xparq-audit-") as directory:
    source = Path(directory) / "reproduce.rs"
    binary = Path(directory) / "reproduce"
    source.write_text(harness)
    subprocess.run(["rustc", "--edition=2024", "-Awarnings", str(source), "-o", str(binary)],
                   check=True, timeout=120)
    subprocess.run([str(binary)], check=True, timeout=10)
