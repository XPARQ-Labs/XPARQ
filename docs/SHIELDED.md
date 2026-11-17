# Shielded protocol v1

Chain-spec 7 enables shielded XPQ and program assets on a reset chain. Start the
updated node with a fresh data directory. Previous chain identities are rejected
without rewriting their metadata. The database schema remains 1 and snapshots
use version 3. Wallet files use the `wallet.dat` binary container, version 2.

## Operations and fees

The monetary dispatcher uses route 0, opcode 5. Its canonical Borsh payload is a
single version-1 `ShieldedTransaction`. A proof handles one asset, with the full
256-bit `AssetContract` split into two lossless 128-bit public field limbs. The
reserved all-zero asset ID denotes XPQ. Each asset has its own commitment tree,
nullifier set and pool balance. The signed actor remains public.

| Operation | Transparent side | Shielded side | XPQ charges |
| --- | --- | --- | --- |
| Shield XPQ | Consume XPQ inputs and return change | Add native notes | Paid by transparent XPQ inputs |
| Private XPQ transfer | No transparent inputs or outputs | Spend notes and create recipient/change notes | Native pool withdrawal equals fee plus burn |
| Unshield XPQ | Create XPQ outputs | Withdraw output value plus charges | Included in native pool withdrawal |
| Shield asset | Consume authorized asset shares | Add notes to that asset pool | Separate shielded XPQ fee proof |
| Private asset transfer | No transparent shares | Replace notes within the same pool | Separate shielded XPQ fee proof |
| Unshield asset | Create a transparent asset share | Withdraw exactly that share value | Separate shielded XPQ fee proof |

`transparent_delta` is positive for entry into a pool and negative for withdrawal.
Non-XPQ calls require a nested XPQ proof without further nesting. Consensus checks
both proofs and the exact fee/burn withdrawal, then applies both pools and any
transparent shares atomically. An asset never pays charges in its own units.
State burn measures the positive net canonical state change, including pool/map
creation and transparent asset share settlement. Archival burn also covers the
complete operation bytes. Quotes use the same ledger preview as validation.

## Wallet commands

Build optimized binaries before generating proofs:

```sh
cargo build --release --locked -p node -p wallet
wallet shielded-address --wallet wallet.dat
wallet shielded-balance --wallet wallet.dat --rpc 127.0.0.1:6666
wallet shielded-shield --amount 1 --wallet wallet.dat --rpc 127.0.0.1:6666
wallet shielded-transfer --to SHIELDED_ADDRESS --amount 0.25 --wallet wallet.dat --rpc 127.0.0.1:6666
wallet shielded-unshield --to PROGRAM_ID --amount 0.1 --wallet wallet.dat --rpc 127.0.0.1:6666
```

For program assets, pass `--asset ASSET_ID`. Shielding an asset selects its owned
transparent shares; transferring and withdrawing specify `--amount`. Fund the
wallet's shielded XPQ pool first to pay asset operation charges. `--offline`
prints the signed transaction; RPC remains necessary for inputs, witnesses and
quotes. `--rescan` rebuilds the local checkpoint from genesis. The same workflows
are available in the interactive shielded menu.

The wallet scans canonical blocks for all assets together and verifies height,
parent linkage, network genesis and final tip. A reorg retries the scan from a
valid checkpoint. Checkpoints beside the wallet are atomically replaced with
owner-only permissions and authenticated by a wallet-derived key. They contain
public encrypted transaction data; note openings and spending keys stay in
memory. Deleting a checkpoint is recoverable by rescan. Keep wallet recovery
material and recorded account salts backed up.

## Proof and privacy boundaries

The Halo2 IPA circuit uses Vesta commitments with Pallas arithmetic, Poseidon
P128Pow5T3, `k = 15` and a 48-level binary note tree. It constrains ownership,
membership or zero-valued dummy inputs, nullifiers, 64-bit amounts, asset
identity, aggregate conservation, and output encryption. The commitment and
encrypted opening share the same trapdoor cell. A frozen verifying-key
fingerprint is committed into the chain specification and checked by a test.
Builds without shielded verification have a different chain identity; all node
network features enable verification.

Anchors, nullifiers, commitments, asset ID, signed actor, transparent entry/exit
values, ciphertext/proof sizes and fee/burn are public. Transparent recipients
are public; shielded receivers and note contents are encrypted. Proofs do not
hide the transaction's outer signature account or network origin. This circuit
and encryption construction have not received an independent cryptographic
audit.

The seven note-opening fields use circuit-constrained Poseidon masking and an
authentication tag tied to the DH shared secret. The memo is separately encrypted
with ChaCha20-Poly1305. Explorer responses expose public metadata only, and encode
signed deltas as decimal strings to preserve the full `u64` amount range.
`POST /program/shielded-quote` accepts a signed placeholder envelope and returns
required fee funding, protocol burn, relay minimum, size, height and tip hash.
See [OpenAPI](openapi.json).

## Validation

Proof tests are computationally expensive; use the release profile. The lifecycle
test shares a proving key and executes native and asset operations through real
consensus, canonical blocks, rollback, replay and snapshot restoration. It also
checks malformed proofs, wrong assets, repeated spends and supply invariants.
The circuit test attempts independently authenticated encryption of a different
trapdoor and changes ownership, asset and conservation inputs.

```sh
cargo check --workspace --all-targets --offline --locked
cargo check -p node --no-default-features --features devnet --all-targets --offline --locked
cargo check -p node --no-default-features --features testnet --all-targets --offline --locked
cargo check -p wallet --no-default-features --features mainnet --offline --locked
cargo test -p kernel --release --offline --locked shielded_
cargo test -p kernel --release --offline --locked real_proofs_conserve_native_and_asset_pools
cargo test -p node --release --offline --locked shielded_
cargo test -p wallet --release --offline --locked
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --offline --locked
```

Wallet and node networking tests bind localhost sockets. Frozen assets are in
`kernel/tests/vectors/shielded_asset_id_v1.txt` and
`kernel/tests/vectors/shielded_wire_v1.txt`; chain identity and ordinary
consensus fixtures are in `kernel/tests/vectors/phase4_mainnet.txt`. Changing
constraints requires a new circuit fingerprint, chain identity and reviewed
fixtures. Only the current shielded wire version is accepted.

Validation on 17 November 2026 included the complete native/asset proof lifecycle
(10 proofs, 392 seconds), the strict proof/batch and runtime persistence lifecycle
(76 seconds), eight network integration tests, and 15 storage/snapshot tests.
Wallet tests passed 8 library and 19 CLI tests; crypto passed 36 library tests.
Circuit adversarial constraints and the frozen verifying-key fingerprint passed.
Manual benchmark and fixture-regeneration tests remain ignored by default. CI
uses the release profile so the active proof lifecycle runs with optimization.
