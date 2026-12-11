# Program identity and ownership

Coin-share owners, asset-share owners, creators, mint authorities, signer,
payment principal, deployer and miner payout all use ProgramId. There is no
separate node address type, encoding or endpoint. The shared primitive lives
in `crypto::ProgramId` and is re-exported by `kernel::program`.

## Signature-policy instances

ProgramId is SHA3-256 with the framed domain `XPARQ_HASH_PROGRAM_ACCOUNT`, over:
`xparq:signature-policy:v4 || scheme_id_u8 || canonical_public_key_bytes`.
There is no account salt or padding in this preimage. Public-key length is
validated against the chosen scheme before hashing. Policy, scheme and the full
key are bound to the instance identity. Supported schemes remain
ML-DSA44/65/87 and Pure SLH-DSA SHAKE128s/192s/256s. Public keys appear in spending proofs, not in UTXO owners.

A witness contains only the public key and signature. The system policy
derives its ProgramId, checks it against
the transaction principal, and verifies the signature against the chain-bound
call/payment commitment. No account deployment or
persistent public-key record is needed. Deployed IDs bind the deploying ProgramId,
nonce and code hash under `xparq:program-id:v2` in the artifact hash domain.

## Resolution and execution

Registered IDs execute deployed code and cannot spend through a signature-policy
fallback. Unregistered IDs resolve to the stateless signature policy, which still
requires a witness deriving exactly that ID. Receiving funds does not prove that
anybody possesses the corresponding key. VM calls require deployed code.

Contract requests carry the actual executing ProgramId as monetary actor. Nested
calls carry the parent's ProgramId as caller. Kernel hosts consume only shares
owned by that authenticated actor; call data cannot replace it. Programs enforce
application permissions; kernel enforces conservation, authority, nonce, supply,
resource limits, exact protocol burn and atomic rollback.

The root envelope currently uses a signature-policy instance to pay fees. This
change does not add built-in multisig/timelock applications, arbitrary fee-payer
witnesses or a new authorization entry point. Custom application policies still
use deployed VM code and authenticated caller/state.

## CLI and RPC

Program IDs are exactly 64 hexadecimal characters, with lowercase canonical
output. `node program-id` replaces the old identity command. Transfers accept
Program IDs (optionally prefixed with `program:`); miners use `--miner PROGRAM_ID`.

- `/program/coins/{program_id}`: paginated coin UTXOs without asset inventory; used for wallet input selection and deployment funding.
- `/program/account/{program_id}`: paginated UTXOs, balances and program state.
- `/program/balance/{program_id}`: available/reserved coin balance.
- `/explorer/program/{program_id}`: paginated program activity.
- `/program/asset/{asset}/balance/{program_id}`: asset balance and shares.

## Compatibility

Owner remains tag 0 plus 32-byte ProgramId. Coin and asset share IDs use separate
global `u64` sequences, encoded in 8 bytes and displayed as decimal strings;
canonical coin UTXO weight is 49 bytes. Signed block anchors bind explicit input
references to their chain history. The current protocol uses chain-spec 13,
database schema 2, snapshot format 4 and wallet file
version 3. Wallet files store one `program_id`, signature scheme, public key and
recovery material, without an account salt or salt list.

The v4 identity domain and salt-free authorization layout are incompatible with
old account IDs and transaction/proof encodings, including old zero-salt accounts.
Older wallet files and incompatible database identities are rejected. Preserve
legacy wallet files and node data, restore the mnemonic with its original scheme
into a new wallet path, and use fresh compatible node storage. Signing keys are
unchanged, but restoration derives a new ID; it does not recreate legacy IDs or
move old funds. There is no automatic wallet or database migration. See
[wallet recovery](../wallet_migration.md).

## One signature account per key

Each mnemonic and signature scheme derives one ProgramId, without deploying an
account or registering it in state. UTXOs and asset shares belong to their exact
ProgramId. The authorization proof must derive that principal, and its signature
binds the chain, signer, call and payment.

```bash
node program-id --wallet wallet.dat
node restore --mnemonic "..." --account mldsa44 --wallet restored-wallet-v3.dat
```

All balance, history, transfer, asset and deploy commands use the wallet's one
ProgramId. The `accounts`, `account-add` and `account-use` commands and the
interactive account-management menu are removed; `--salt` is rejected. An
independent account requires a separate wallet with a new mnemonic. Restoring
the same mnemonic and scheme reproduces the same current ProgramId. Back up the
wallet and mnemonic; preserve legacy recovery material separately.

Deployed/custom program identity remains `H(deployer_program_id, nonce, code_hash)`
under its existing artifact framing. A signature account can deploy distinct
custom instances using separate nonces. Deploying still does not grant an automatic signature fallback
for spending a registered program's UTXOs; its VM policy remains authoritative.
