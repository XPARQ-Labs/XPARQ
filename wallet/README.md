# XPARQ Wallet

`wallet/` contains the reusable signing, wallet-file, and command library linked
into the `node` executable. Wallet commands communicate through HTTP RPC and
never open node storage.

```bash
cargo build --release --locked -p node
./target/release/node --help
```

Set `XPARQ_RPC` to configure the default node endpoint without passing `--rpc`
to every command. `RPC_ADDR` is also accepted for existing scripts. An explicit
`--rpc` argument takes precedence over both environment variables.

```bash
export XPARQ_RPC=127.0.0.1:26666
./target/release/node balance
```

The former interactive menu is removed. Use `node new`, `node restore`, `node send`, `node scan addr`, and `node scan hash` for wallet and explorer operations.

## Security

The wallet file contains recovery and private signing material. It is checked
for internal consistency when loaded, created atomically, and given owner-only
permissions on Unix. Back up the mnemonic offline and never commit, upload, or
share the wallet file. A miner needs only the public payout Program ID. Keep plain
HTTP RPC on loopback or a trusted private network.

## XPQ transactions

Signed transactions are submitted automatically to `/transaction`. Use
`--offline` to print signed canonical transaction bytes without submitting them.
RPC is still needed when selecting inputs or calculating fees from node state.

```bash
./target/release/node send --to PROGRAM_ID --amount 1 --rpc 127.0.0.1:6666
./target/release/node consolidate --wallet wallet.dat --rpc 127.0.0.1:6666
```

Without explicit inputs, a send checks available UTXOs for every account recorded
in the wallet and chooses one ProgramId that can cover the amount, miner fee and
protocol burn. It prefers the account that leaves the least change, then the one
with fewer inputs, with the active account breaking ties. Change returns to the
selected source account; the command prints the ProgramId it used. Each send still
spends from one ProgramId. If no single account can cover it, the wallet reports
available balances by account. Supplying `--input` keeps input selection manual
and uses the active account. Consolidation merges the active account's selected
XPQ UTXOs into one self-owned output. Consensus validates it as an ordinary
transaction, so its canonical bytes still incur archival burn and a miner fee.

The miner fee is node policy. The protocol burn separately covers canonical
transaction history and positive net state growth. Consumed Coin UTXOs offset
new Coin UTXOs for state growth but do not erase historical transaction bytes.
The current burn tariff is 1 zeno per byte; the wallet's automatic miner fee is
8 zeno per byte. These rates are calculated independently. Each net new Coin UTXO
adds 49 bytes of state burn. An empty block with emission has 213 archival bytes,
including four 32-byte header hashes and two allocation counters, and one new
49-byte emission UTXO. Coin and asset share IDs use separate global `u64`
sequences and decimal text. Signed payments include a 32-byte canonical block
anchor; explicitly selected outputs must already be confirmed at that anchor.

## Extension asset program

For integration details, see [ProgramCall documentation](../docs/PROGRAM_CALL.md).

The asset application runs in extension; canonical records and shares belong to
kernel `LedgerState.extensions.assets`. This is separate from the deployed-code
registry. Use `program-*` commands for assets. Each asset chooses its permanent
`decimals` value at creation, defaulting to `0` (whole units). Set
`--decimals N` on `program-register` to permit up to N fractional digits
(`0..19`). The wallet reads the asset's canonical precision for minting,
transfers, burns, balances and history. All stored amounts and supply limits are
integer `u64` base units, with checked integer arithmetic and `u128`
intermediates; for `decimals = 2`, 125 base units display as `1.25`.
XPQ retains 8 decimal places. XPQ fee inputs, change, miner fee and exact protocol
burn are selected automatically. Commands need a running node for balances and
quotes.

The examples below use the `node` executable. Build it with `cargo build -p node` if needed. Set `--wallet` and `--rpc` as needed on every command.

```sh
node program-register --name Gold --max-supply 100 --initial-mint 40 --wallet wallet.dat --rpc 127.0.0.1:6666
node program-mint --asset CONTRACT --to PROGRAM_ID --amount 20
node program-transfer --asset CONTRACT --to PROGRAM_ID --amount 15
node program-transfer --asset CONTRACT \
  --output PROGRAM_ID_A=10 --output PROGRAM_ID_B=5
node program-transfer --asset CONTRACT --output ASSET_RECIPIENT=2 \
  --coin-output XPQ_RECIPIENT=1
node send --output PROGRAM_ID_A=1 --output PROGRAM_ID_B=0.5
node program-burn --asset CONTRACT --amount 5
node program-consolidate --asset CONTRACT
node program-info --asset CONTRACT
node program-balance --asset CONTRACT --program-id PROGRAM_ID
```

For an asset that needs fractions, choose precision when registering:

```sh
node program-register --name Silver --decimals 2 --max-supply 1000 --initial-mint 12.50
node program-transfer --asset SILVER_CONTRACT --to PROGRAM_ID --amount 1.25
```

Precision is included in the asset ID and cannot be changed after creation.
An asset created without `--decimals` accepts only whole amounts.

`--fixed-supply` disables further minting at registration. Enter up to 255 XPQ recipients and 254 asset recipients
(the asset transfer may need one more output for change). From the command
line, `node send` accepts repeated `--output PROGRAM_ID=AMOUNT` options;
`program-transfer` accepts repeated `--output` options for asset outputs and
repeated `--coin-output PROGRAM_ID=AMOUNT` options for XPQ in the same signed
transaction. The wallet selects enough shares and returns any change to itself.
The coin outputs and asset transfer settle atomically in one ProgramCall.
Direct single-recipient forms remain available as
`node send --to PROGRAM_ID --amount AMOUNT` and
`program-transfer --to PROGRAM_ID --amount AMOUNT`.
`program-balance` prints the formatted total and share count without downloading
the share inventory. `--offline` prints canonical signed transaction hex without
submitting it; RPC is still needed to
select XPQ/share inputs and quote state growth. Transfer/burn consume at most
256 shares per call. Consolidation merges up to 256 shares per invocation and
requires at least two shares. Wait for pending asset operations to confirm
before submitting a dependent operation.

Normal balance and history show
extension holdings and operations; asset-only recipients also receive history
entries even when they receive no XPQ.

RPC reads: `/program/asset/{asset}` and
`/program/asset/{asset}/balance/{program_id}`. Asset balance responses include
the asset's `decimals`, aggregate balance and share count plus a page of at most
256 shares. Use
`?limit=100&after=<next_cursor>` to continue. `/program/account` returns a page
of asset shares (`asset_limit`, `asset_after`) and balance summaries;
`/program/balance` and `/explorer/program` return aggregate summaries without
share lists. The command needs a node that supports these paginated asset reads. `/explorer/transaction` decodes Program
asset instructions.
`POST /program/quote` reads a signed canonical Program transaction and returns
extension state growth in bytes without admitting or applying the transaction.
Its quote reflects canonical state; final submission revalidates against mempool
state and can reject a stale quote.

## Deployed programs

`program-register` creates an asset; `program-deploy` deploys validated XPVM
bytecode. Choose an unused nonce for the deploying owner.

```sh
./target/release/node program-deploy --code program.xpvm --nonce 1 --wallet wallet.dat --rpc 127.0.0.1:6666
```

The wallet obtains a deploy quote, selects XPQ funding, signs and submits to
`/program/deploy`. `--offline` prints signed bytes instead of submitting; RPC is
still required for funding and the quote. See [XPVM](../docs/XPVM.md) for the
bytecode format. To execute a deployed program after deployment is confirmed:

```sh
./target/release/node program-call --program-id PROGRAM_ID --wallet wallet.dat --rpc 127.0.0.1:6666
```

The ID must contain exactly 64 hexadecimal characters. The command signs a VM
call with opcode 0 and the program ID as payload, quotes state growth, selects
funding, and calculates burn and miner fees. `--offline` prints signed bytes
and still requires RPC. It returns a transaction hash on submission; wait for
confirmation before sending another call using the same wallet inputs.
See the [counter example](../examples/counter/README.md).

### Integration verification

```sh
cargo build -p node
cargo test -p node --test wallet_cli_e2e -- --ignored --test-threads=1
```

These ignored tests require an explicit run. They exercise the node CLI and temporary redb storage for register,
mint, transfer, burn, consolidation, balances, recipient history and restart.

## Contract balances and funding

`sign-spend`, `program-transfer`, and `program-mint` accept a deployed contract
recipient as `--to program:PROGRAM_ID`. All recipients use 64-character hex Program IDs.
`program-account --program-id PROGRAM_ID` displays the contract's coin balance
and live coin/asset shares. `program-call` executes its code and pays costs from
the calling wallet. See [the owner-controlled vault](../examples/vault/README.md)
for a v4 example that receives and sends both values.


XPVM v3 programs can also register and mint native assets with the deployed program
as mint authority. `program-call` quotes and pays the resulting state growth and
fuel from the caller's wallet. See the [asset issuer example](../examples/asset_issuer/README.md).


XPVM v4 supports authenticated caller checks, bounded key/value state, branches,
dynamic transfers and synchronous program calls. Use `program-call --program-id ID
--data HEX` for application input, and optionally `--deposit XPQ_AMOUNT` to fund
and execute a deposit atomically. Application code within the supported VM can be
deployed without rebuilding the node. See [the v4 instruction contract](../docs/XPVM.md#application-bytecode-v4).

## Program-owned accounts and unified monetary calls

Wallet balances belong to a stateless system signature-policy instance derived
from the signature-policy v4 domain, signature scheme and public key.
`node program-id` prints its 64-character hex representation (32 decoded
bytes). Public keys are included in spending
proofs, not ledger ownership. Coin and asset operations use monetary route 0.

`GET /program/coins/PROGRAM_ID` provides paginated coin UTXOs and reservation
flags without enumerating asset holdings. Wallet input selection, deployment
funding, and UTXO tracking use this endpoint, so a large asset inventory does
not enlarge their responses. It accepts `utxo_after` or `utxo_offset` and returns
at most 1,000 coin UTXOs per page. This wallet requires a node that supports
`/program/coins`; upgrade the node before the wallet.

`GET /program/account/PROGRAM_ID` returns both wallet and deployed-program
balances, paginated coin UTXOs and asset shares, and nullable scalar state.
Continue asset pages with `asset_after` and `next_asset_cursor`. `GET
/program/balance/PROGRAM_ID` returns coin totals and asset balance summaries.
History is
`GET /explorer/program/PROGRAM_ID`. Asset balances accept a Program ID as their
last path parameter. The old identity routes and `node address` command do not
exist; Program IDs do not accept the old Base56 encoding.

Wallet files use version 3 and store `program_id`, signature scheme, public key
and recovery material, without `account_salt` or `account_salts`. Older wallet
versions and salted authorization encodings are rejected. Chain-spec 13 with
database schema 2 and snapshot format 4 requires fresh compatible node storage;
there is no automatic wallet or database migration. Back up legacy files and
restore the mnemonic with its original signature scheme into a new wallet path.
The resulting ProgramId is new; recovery does not transfer old funds or recover
an old salted account ID. See [wallet recovery](../wallet_migration.md).

## One signature account per wallet

Each mnemonic and signature scheme derives one ProgramId. The balance menu and
`node balance --wallet wallet.dat --rpc 127.0.0.1:6666` display that account's
coin balance, reservations, UTXOs and asset holdings. XPQ input selection uses
that same ProgramId. No deployment transaction or fee is needed to derive it.

The `accounts`, `account-add` and `account-use` commands and the interactive
account-management menu are removed. `--salt` is rejected, including on restore.
To create an independent account, use a separate wallet file with a new mnemonic;
restoring the same mnemonic with the same scheme derives the same current ID.
**3. Show Program ID** prints the wallet's ID. Back up the wallet and mnemonic.
See [ownership](../docs/OWNERSHIP.md#one-signature-account-per-key) for derivation
and recovery. **11. Deploy Program** submits custom XPVM bytecode on-chain,
pays fees and burn, and creates a separate deployed ProgramId.

Account schemes include `mldsa44`, `mldsa65`, `mldsa87`, `slhdsa-shake128s`,
`slhdsa-shake192s`, `slhdsa-shake256s`. Wallet creation defaults to 24 mnemonic
words for every scheme; `--words 12` remains explicit. See [signature parameters and consensus policy](../docs/SIGNATURE_SCHEMES.md).
