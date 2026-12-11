# ProgramCall integration

See [architecture](ARCHITECTURE.md), [XPVM](XPVM.md), and
[wallet commands](../wallet/README.md#extension-asset-program).

## Canonical operations and identities

Blocks contain `BlockOperation::ProgramCall` or `BlockOperation::DeployProgram`.
`AuthorizedProgramInvocation` signs a call and its `CoinTransition` together;
`AuthorizedProgramEnvelope` is the canonical transaction envelope used by RPC.
Deploy uses `AuthorizedDeployProgram` and its separate authorization path.
The unused standalone AuthorizedProgramCall API and legacy.rs were removed.
Active preparation helpers live in `kernel::program::preparation`.

| Identity | Meaning |
| --- | --- |
| SystemProgramId(u32) | Dispatcher route: MONETARY=0, VM=2; route 1 is a legacy asset decoder alias |
| ProgramId (32 bytes) | Owner instance: implicit signature policy or deployed bytecode |
| Asset contract ID | Canonical asset identity, separate from the owning program |

One monetary system program handles all monetary methods:

| Opcode | Operation | Payload |
| --- | --- | --- |
| 1 | Transfer | Currency byte: 0 coin, 1 asset; then currency-specific data |
| 2 | Create asset | Canonical Register payload |
| 3 | Mint asset | Canonical Mint payload including asset contract |
| 4 | Burn | Currency byte: 0 coin, 1 asset; then currency-specific data |

Coin transfer uses currency byte 0 with no additional data: its inputs, outputs
and miner fee come exclusively from the signed payment. The historical empty
coin-transfer payload remains accepted. Asset transfer/burn append their bounded
canonical payload after currency byte 1. Unknown currencies, malformed data and
voluntary coin burn are rejected. Create and mint retain their asset-specific
rules. Route 1 only decodes historical asset opcodes into the same implementation;
it is not another installed application. Wallets emit route 0.

Asset registration commits `decimals` to immutable metadata and the asset ID.
The canonical Register fields are `name` (Borsh string), `decimals` (`u8`,
`0..19`), `max_supply` and `initial_mint` (`u64` LE base units),
`mint_authority` (Owner), and `nonce` (`u64` LE). Omitted wallet precision
defaults to `0`; the serialized payload always includes the byte. Mint, transfer
and burn do not change precision. Amounts and supply counters remain integer
`u64` base units; formatting never changes canonical units.

VM route 2, opcode 0 receives a deployed instance hash as payload; opcode 1 appends
bounded application calldata. Monetary application execution lives in
`extension::monetary`; VM execution and checked monetary hosts remain in kernel.

## State ownership and authorization

Kernel owns coin UTXOs and counters, `LedgerState.extensions.assets`, and
`LedgerState.programs`. Asset shares are not coin UTXOs. Extension receives
restricted hosts rather than mutable LedgerState. Runtime installs
`extension::SystemApplications` for preview, commit, replay, mempool and quotes,
and reinstalls it on snapshot load. Executor capabilities are not serialized.

The coin host binds consumption, program-owned outputs, miner fee and burn to the signed
payment. AssetHost binds its one operation to the signed asset instruction.
Kernel checks ownership, mint nonce, conservation and supply. Coin supply obeys
`total_mined - total_burned = sum(live coin UTXOs)`; asset supply is reconciled
against live asset shares independently.

`validate_program_call_with_applications` authenticates the call and payment
against chain and height. Call and payment signer must agree. Protocol burn covers
canonical transaction archival weight and positive state growth; miner fee is
separate. Asset growth is the positive difference in canonical extension-state
bytes. Net created coin UTXOs include an optional miner-fee output. State shrinkage
provides no refund.

## Atomic execution and rollback

`LedgerState::apply_program_call_with_applications` and
`apply_deploy_with_applications` validate and apply on staged state. Payment,
application effects and supply checks must succeed before commit. Coin, asset
and program journals preserve prior values for rollback. Block rollback checks
the expected tip and parent state roots before committing the restored state.
Snapshots contain canonical state and rollback journals, not application executors.

## RPC and wallet

| Endpoint | Canonical request / purpose |
| --- | --- |
| POST /transaction | Signed Borsh AuthorizedProgramEnvelope; submits a ProgramCall |
| POST /program/quote | Signed Borsh AuthorizedProgramEnvelope; quotes asset state growth without admission |
| POST /program/deploy | Signed Borsh AuthorizedDeployProgram, without BlockOperation wrapper |
| POST /program/deploy/quote | Draft Borsh AuthorizedDeployProgram before signing; validates deploy structure and returns commitment/burn |
| GET /program/asset/{asset} | Metadata, supply and mint nonce |
| GET /program/asset/{asset}/balance/{program_id} | Aggregate balance and a bounded page of owned shares |

Program quote verifies authorization but does not validate exact payment burn.
VM quotes also check payment input ownership/conservation and program balances. It returns `created_state_weight`, `vm_fuel` (zero for non-VM calls), and
canonical `tip_hash`, plus `vm_return_value` as a decimal string for VM calls.
VM quotes preview the current registry, storage, and monetary state;
they reject missing programs, invalid code, overflow, and exhausted fuel. VM
payments must include one zeno of burn per fuel unit in addition to existing
state and archival burn.
Deployment quote returns `program_id`, `required_protocol_burn`,
`authorization_commitment`, next-block `height` and `tip_hash`. Quotes can become
stale; submission revalidates against current mempool state. A state-growth quote
is not a VM fuel quote. RPC monetary values use raw integer units. Asset records,
balances, account summaries and explorer operations expose the asset's permanent
`decimals`; wallets use it to parse and format amounts. `program-register`
accepts `--decimals 0..19`, defaulting to `0`. XPQ uses 8 decimals.

Asset CLI commands cover register/mint/transfer/burn/consolidate/info/balance.
`program-register` creates an asset; `program-deploy` deploys bytecode. Account
and balance responses expose `program_assets` summaries with aggregate balance
and share count. Asset balance responses return at most 256 shares and provide
`next_cursor`; account responses page shares separately with `asset_after` and
`next_asset_cursor`. Explorer indexes include asset recipients even when they
receive no XPQ. See [OpenAPI](openapi.json) for routes.

## Storage and compatibility

Current chain spec version is **13**, storage schema **2**, and newly written
snapshot version **4**. This is a reset: previous chain identities are rejected
without metadata migration. Use a fresh data directory. Snapshots must match
chain identity, checksum, canonical log and state invariants; otherwise startup
replays the compatible canonical history.

The per-asset `decimals` byte changes canonical metadata, asset IDs, registration
payloads and snapshots containing assets. All peers, wallets and bytecode builders
must use the same encoding. Previous asset state and transaction bytes require
an explicit migration or fresh storage; they are not assigned a new precision
implicitly.

## Verification status and remaining gates

The current chain identity, Phase 4 vectors, and genesis structure fixtures are
the protocol compatibility gates. Preserve accounting, replay, rollback and
snapshot behavior across consensus changes. Historical test reports from older
chain identities do not establish that current protocol fixtures pass.

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --offline
cargo check --workspace --all-targets --offline
cargo test --workspace --release --offline --locked
cargo build -p node --offline
cargo test -p node --test wallet_cli_e2e --offline -- --ignored --test-threads=1
cargo test -p node --test network_e2e --offline program_lifecycle_gossips_across_three_nodes_and_rolls_back_on_reorg -- --nocapture
```

Node integration checks bind local RPC/P2P sockets. GUI work remains deferred.

## Universal ownership

See [ownership design](OWNERSHIP.md). Coin-share owners, asset-share owners,
creators, mint authorities, signer, payment principal and deployer all use
ProgramId. Public keys and signatures appear in authorization proofs. Program IDs
have one display/CLI/RPC format: exactly 64 hexadecimal characters. Public RPC
owner objects have type `program` and a hex value. Legacy wallet-identity endpoints
are removed; balance/history queries operate on ProgramId.

Chain-spec version 13 and database schema 2 require an updated node and a new
compatible database. No existing-chain migration is provided.


## Signature account authorization

Every `AccountAuthorization` encodes only the public-key and signature fields,
without an account salt. Signature-policy v4 derives the signer from the scheme
and full canonical public key. The signed commitment binds the call, signer,
payment and chain; relabeling the signer cannot replay an authorization across
accounts. The same proof layout applies to deploy authorization and the
quote/submission APIs. The Owner layout is unchanged, but old salted proofs and
serialized transactions are incompatible. Wallet file version 3 stores one
ProgramId without salts; legacy files require explicit mnemonic restoration to
a new wallet path. This does not recover old account IDs or transfer old funds,
and no automatic wallet or database migration is provided.

## Sequential share identifiers

Chain-spec 13 uses two independent global `u64` sequences: `CoinShare` for XPQ
and `Share` for all native asset contracts. Both start at 1. Every created output
consumes the next number in its namespace, regardless of owner; spending never
recycles a number within a continuing chain. Coin ID 1 and asset share ID 1 are
distinct typed identifiers. IDs encode as 8-byte little-endian integers and use
canonical unsigned decimal strings in CLI, RPC and explorer responses. Program,
asset-contract, transaction and block hashes remain full-width.

The counters are committed into ledger state and block headers, survive snapshot
restoration, and return to their previous values on rollback. Allocation follows
execution order, including VM outputs, payment outputs, miner fees and finally
block emission. Overflow rejects the transition atomically.

Every coin payment includes a signed 32-byte `anchor` block hash. Admission
requires that anchor to remain on the active chain and that all explicitly named
coin and asset input IDs already existed at the anchor's counter boundary. An
anchor removed by reorg invalidates the transaction. Direct spending of pending
or same-block outputs is rejected; confirm an output before building a dependent
transaction. Wallet commands fetch an anchor before input selection and include
it in fee calculation and signing.

Canonical coin UTXO state weight is 49 bytes (8-byte ID, 8-byte amount, 1-byte
Owner tag and 32-byte ProgramId). Block counters and transaction anchors count
toward archival burn. Database schema 2 rejects incompatible old storage. Use a
fresh data directory; no historical ID/database migration is provided.

The runtime derives coin origins from execution creation receipts, including VM
outputs, and archives receipts before pruning rollback journals. Missing derived
receipts can be rebuilt by canonical replay. Index IDs are never guessed from
transaction output counts.
