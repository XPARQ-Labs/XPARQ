# XPARQ Consensus Overview

This page summarizes the active rules that decide whether a block is valid,
which target miners must meet, how new XPQ is issued, and which valid chain tip
wins. It is an overview; the linked policy documents and implementation define
the detailed rules.

## Block validity

For a non-genesis block, a node checks that:

1. The block has a valid structure and commitments, including its declared
   weight and operation data.
2. Its height follows its parent and its previous-block hash names that parent.
3. Its RandomX key anchor matches the required historical header, its target
   matches the active difficulty rule, and its proof of work meets that target.
4. Its emission declares the exact subsidy required by the height schedule and,
   from height `1,200,001`, the block's valid miner fees.
5. Applying its operations produces valid authorization, ownership, value
   conservation, required protocol burns, and the committed canonical state.

Blocks are limited to 2 MiB. The header commits to block weight; canonical
execution checks the weight against the block. The genesis block is checked
against the chain's configured genesis and has no emission.

## Proof of work and difficulty adjustment

XPARQ uses standard RandomX v1 proof of work. The header commits to a key anchor
that changes every 2,048 blocks with a 64-block lag. Heights through 2,112 use
the bootstrap anchor; height 2,113 switches to the hash of block 2,048. Both full
block admission and header synchronization check that anchor against history
before hashing. A candidate must also use the expected target for its height.
See [RandomX](docs/RANDOMX.md) for the exact key derivation and the memory
requirements of fast mining and light verification.

This is chain-spec version 12, with new header encoding, genesis hashes, and the
extended emission schedule.
The 32-byte key anchor is included in block weight and archival-burn accounting;
burn rates and formulas are unchanged. Earlier Argon2id chains and their
databases are incompatible; the node does not perform an automatic migration
or reset.

The active difficulty adjustment is [WBDA](WBDA.md). At every 2,500-block
boundary, it measures the average block weight over the preceding
2,500 blocks against a 1 MiB target. If utilization is below 80%, the target
shrinks to 80% of its previous value, making mining harder. Above 120%, the
target grows to 120%, making mining easier, up to the proof-of-work limit. At
utilization from 80% through 120%, the target stays the same. Between boundaries
the parent target carries forward.

WBDA uses block weight, not elapsed time. Its detailed window arithmetic and
boundary examples are in [WBDA.md](WBDA.md).

## Emission and protocol burn

The [emission model](EMISSION.md) starts at 1.562500 XPQ, rises to 50 XPQ, then
halves through a 0.781250 XPQ phase to a permanent 0.390625 XPQ tail. Through
height `1,200,000`, every
non-genesis block declares the exact scheduled subsidy and miner fees are
credited separately. Starting at height `1,200,001`, the scheduled
[FOTE](FOTE.md) rule reduces net tail issuance by the block's valid miner fees,
down to zero. The protocol burn remains deducted from the gross subsidy.

Transactions must also satisfy the protocol's archival and net state-growth
burn rules. See [program-call validation](docs/PROGRAM_CALL.md) and the burn
policy in `kernel/src/consensus/policy/burn.rs` for details.

[FOTE](FOTE.md) activates at the fixed tail-emission height. Chain-spec identity
includes this consensus rule; nodes must upgrade as a coordinated network.

## Fork choice

Nodes compare valid chain tips in this order:

1. Greater locally computed cumulative proof-of-work wins.
2. If cumulative work is equal, greater cumulative block weight wins.
3. If both totals are equal, the tip with the numerically smaller block hash
   wins.

Block weight is therefore a tie-breaker; it cannot compensate for lower
cumulative work. The node validates the replacement branch and applies the
corresponding reorganization from its common ancestor. See
[architecture](docs/ARCHITECTURE.md#consensus-validation-and-fork-choice) for
the implementation split.

## Consensus rules and node policy

Consensus validity comes from the chain's expected genesis and the rules above.
Options such as `--minimum-chain-work` and `--minimum-chain-weight` are local
remote-chain admission floors for synchronization. They do not change whether a
block is valid, do not alter fork-choice ordering, and do not prevent a node
from starting with its local chain.

## Policy documents and implementation

- [RandomX](docs/RANDOMX.md): PoW construction, key schedule and migration.
- [WBDA](WBDA.md): active weight-based difficulty adjustment.
- [Emission model](EMISSION.md): active subsidy schedule and miner emission.
- [FOTE](FOTE.md): fee-offset tail emission, active from height `1,200,001`.
- [Architecture](docs/ARCHITECTURE.md): consensus module responsibilities.
- `kernel/src/consensus/block.rs`: canonical block admission.
- `kernel/src/consensus/pow.rs`: RandomX proof-of-work construction and key rules.
- `kernel/src/consensus/policy/`: difficulty, emission, and burn rules.
- `kernel/src/consensus/fork/`: cumulative-work calculation, fork choice, and
  reorganization planning.
