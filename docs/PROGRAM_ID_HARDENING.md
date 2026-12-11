# Program ID derivation and authorization

`ProgramId::signature_account(scheme, public_key)` validates the exact public-key
length before hashing. `program_id_from_public_key(&PublicKey)` returns the same
checked identity for that key and scheme. No salt-bearing derivation API remains.
Neither function proves key possession: spending additionally
requires a valid signature against the chain-bound transaction commitment.

The SHA3-256 preimage is the framed domain `XPARQ_HASH_PROGRAM_ACCOUNT`, the
little-endian u64 material length, then `xparq:signature-policy:v4`, the one-byte
scheme ID and full canonical public-key bytes. The material contains no salt or
padding. `AccountAuthorization` contains only public key and signature.
Scheme IDs remain 1/2/3 for ML-DSA44/65/87; Pure SLH-DSA SHAKE128s/192s/256s
use 5/6/7. See [signature schemes](SIGNATURE_SCHEMES.md).
The immutable policy domain distinguishes these instances from deployed code.

Program IDs use exactly 64 hexadecimal characters. Parsing checks length before
decoding; output is lowercase. No separate identity checksum, Base56 parser or
wallet address type remains. Receiving at an ID does not establish key possession.

The ledger has `Owner::Program(ProgramId)` only. Registered instances cannot fall
back to signature-policy spending. Kernel input ownership, supply, fees and burn
checks apply after authorization. See [ownership and APIs](OWNERSHIP.md).

Tests cover exact encoding bounds, independent derivation fixtures, scheme/key
binding, wrong-key and cross-chain proofs, contract ownership, monetary
conservation, rollback, wallet workflows and database restart. Chain-spec 9 with
database schema 1 and snapshot format 4 separates the v4 identities and proof
layout from earlier chains. Wallet-file version 3 stores a single ProgramId
without salts. Legacy wallet files and salted proof encodings are rejected.
Back up old files, restore the mnemonic and original scheme into a new wallet
path, and use fresh node storage. This derives the current ID, not a legacy ID,
and does not transfer old funds. There is no automatic wallet or database migration.
