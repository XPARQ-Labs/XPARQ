# RandomX proof of work

Chain-spec version 10 replaces XPARQ's Argon2id PoW with standard RandomX v1.
The PoW algorithm identifier is `xparq-randomx-v1`; its fixed configuration is
`randomx-v1-standard-configuration`. The native implementation is bundled by
the pinned, vendored `randomx-rs` 1.6.0 dependency. Mining uses fast mode;
verification uses light mode. Both execute the same consensus algorithm, and
native CPU execution flags do not change its hash outputs.

## Header input and target

A block header includes a 32-byte `pow_key` field containing its required
historical key anchor. This field participates in canonical header encoding,
the header's block hash and its PoW input.

The input passed to RandomX is the 32-byte domain-separated PoW seed:

```text
input = domain(PoWSeed, canonical_header_bytes)
key   = domain(PoWSalt, b"xparq-randomx-key-v1" || header.pow_key)
work  = RandomX_v1(key, input)
```

`domain` is XPARQ's existing hash-domain framing. The historical `PoWSalt` domain
identifier is retained; the explicit RandomX label separates this key derivation
from the earlier Argon2id salt. Hash-domain numeric identifiers are unchanged.
The resulting 256-bit PoW hash must meet the header's expected compact target.

## Historical key schedule

For non-genesis block height `H`, the anchor height is:

```text
anchor_height = floor(saturating_sub(H, 65) / 2048) * 2048
```

When `anchor_height` is zero, the required header field is `Hash::ZERO`, the
bootstrap sentinel. Otherwise it is the block hash at `anchor_height` on the
candidate's own ancestry. The sentinel is still transformed by the key
calculation above; it is not passed directly as the native RandomX key.

| Candidate height | Required `pow_key` |
| --- | --- |
| 1 through 2,112 | Bootstrap sentinel, 32 zero bytes |
| 2,113 through 4,160 | Hash of block 2,048 |
| 4,161 through 6,208 | Hash of block 4,096 |

Epochs are 2,048 blocks with a 64-block lag. A nonce change or a new block within
an epoch does not rebuild the dataset. Canonical admission and header-only
synchronization derive the expected anchor from history and reject a mismatch
before computing RandomX. A reorganization derives the anchor from the
replacement branch, not the former canonical branch.

## Mining and verification memory

The runtime uses a fixed division between mining and verification:

| Operation | Main PoW memory | Execution |
| --- | --- | --- |
| Mining | Approximately 2,080 MiB shared dataset, 256 MiB initialization cache and about 2 MiB scratchpad per worker | Fast mode only |
| PoW verification, header synchronization and replay | Approximately 256 MiB shared cache and about 2 MiB scratchpad per verification context | Light mode automatically |

These figures are PoW allocations, not whole-node RAM requirements. The native
library, ledger, VM, mempool, synchronization and database have additional costs.
Mining workers share an initialized dataset and its retained cache, with separate
VMs for each worker. Verification contexts can retain another cache when
checking a different historical key. Dataset reuse is bounded to avoid retaining
an unbounded number of historical keys.

Mining always requires the full dataset. Allocation or initialization failure
returns an error; there is no light-mining option or automatic fallback.
Verification contexts initialize their light cache only when a proof needs
checking. Fast mining and light verification must produce identical hash bytes
for the same key and input. This execution policy does not change the PoW
algorithm, genesis or chain-spec identity.

Set the worker count with `XPARQ_MINING_THREADS`:

```bash
XPARQ_MINING_THREADS=4 ./target/release/xparq run \
  --data ./data/randomx-mainnet \
  --miner <PROGRAM_ID>
```

`XPARQ_MINING_THREADS` keeps its existing 1–8 bound. Mining initialization can
take time before the first proof is searched, particularly when an epoch key
changes. CMake and a C/C++ compiler are required to build the bundled native
RandomX code; see [tooling](TOOLING.md).

## Difficulty and security scope

[WBDA](../WBDA.md) is unchanged. It adjusts targets from block weight over a
2,500-block window; the RandomX epoch and WBDA window are separate rules. The
difficulty identifier is `xparq-wbda-v1`. This migration does not add timestamps
or a target block interval.

RandomX targets efficient mining on general-purpose CPUs and reduces the
advantage sought by specialized hardware. Choosing it does not establish a
minimum honest hashrate, prevent majority-hashpower attacks or make all parts
of consensus post-quantum secure. XPARQ's signature algorithms remain a separate
cryptographic choice.

## Protocol and storage compatibility

This is an incompatible protocol revision, not a live activation on an existing
Argon2id chain. The additional header field changes header encoding and genesis
hashes for mainnet, testnet and devnet. Chain-spec identity commits to the
RandomX version/configuration, key rule and epoch constants.

The RandomX key added 32 bytes to the earlier 112-byte Argon2id header. The current
chain-spec 13 also commits two `u64` UTXO allocation counters, making the header
160 bytes and the empty emitted block archival baseline 213 bytes. These bytes
are included in block weight and archival burn. Burn rates and formulas remain
unchanged; coin UTXOs now use 8-byte sequence IDs and weigh 49 canonical bytes.

A node built for this revision rejects a database with the earlier chain
identity. It does not reinterpret old Argon2id work as RandomX, migrate old
balances or automatically delete/reset the database. Keep earlier databases and
wallets intact, and select a separate fresh node data directory:

```bash
cargo build --release -p node
./target/release/xparq run --data ./data/randomx-mainnet
```

Peers must use the matching new genesis and chain-spec identity. A coordinated
upgrade of a running network that preserves its history would require a
separate activation and migration design; this revision supplies no such
activation height. Previously recorded Argon2id benchmark figures are historical
and must not be presented as RandomX performance measurements.

## Implementation references

- `crypto/src/randomx.rs`: native contexts and hash computation.
- `kernel/src/blockchain/block.rs`: header encoding and key anchor.
- `kernel/src/consensus/pow.rs`: input framing and historical key schedule.
- `kernel/src/consensus/block.rs`: canonical block admission.
- `kernel/src/consensus/header.rs`: header synchronization and extension checks.
- `kernel/src/genesis/mod.rs`: genesis and chain-spec identity.
- `runtime/src/miner.rs`: worker and cancellation handling.
