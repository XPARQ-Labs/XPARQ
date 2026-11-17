# Workspace repair skill: shielded Cargo checks

Use this guide when a workspace build fails after changes to XPARQ's shielded
monetary program, transaction format, or Halo2 circuit.

## Workflow

1. Reproduce the failure from the repository root with `cargo check --workspace
   --offline` and record the first project-owned compiler errors. Dependency
   warnings are not build failures.
2. Follow the failing type or enum into its definition and update every affected
   call site. In particular, keep runtime decoding, explorer output, wallet
   construction, consensus validation, and serialization aligned with the
   current shielded transaction format.
3. Do not add compatibility handling for obsolete shielded formats. This chain
   is being reset and accepts only shielded protocol version 1.
4. Keep consensus decisions in kernel. Runtime code may decode and display a
   shielded operation, but must not infer private note contents from ciphertext.
5. Run `cargo fmt -p kernel -p wallet -p node`, then `cargo check --workspace
   --offline`. Also check `cargo check -p wallet --no-default-features
   --features mainnet --offline` when changes touch shielded feature gates.
6. Review `git diff --check` and search for stale shielded version markers before
   reporting the result. Do not run tests unless requested.

## Explorer behavior

Every `DecodedProgramCall` match must handle `Shielded`. Explorer responses may
identify the shielded operation and expose its public transaction fields
(anchor, nullifiers, output commitments, transparent delta, and proof/ciphertext
sizes). They must not attempt to decode encrypted note plaintext or display
wallet-private data.
