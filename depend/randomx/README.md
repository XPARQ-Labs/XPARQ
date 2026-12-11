# Pinned RandomX backend

XPARQ uses `randomx-rs` **1.6.0**, from Tari's `randomx-rs` project,
and the standard RandomX native source bundled in that package. The upstream
sources and their BSD-3-Clause license notices are retained. No native
RandomX consensus parameters or hashing instructions are changed.

- Wrapper repository: https://github.com/tari-project/randomx-rs
- Native repository: https://github.com/tevador/RandomX
- Package source commit recorded in `.cargo_vcs_info.json`:
  `6733ed4d2156254122c7d893a46e92f67b0e60b5`.
- Original `randomx-rs-1.6.0.crate` SHA-256:
  `34837f0cf043a56a66e7a07f835969714a27fc9b561d4743620c54a165a7fc8f`.
- Unmodified `RandomX/src/configuration.h` SHA-256:
  `637719f77c263cab40ca306ca0326ef37d6f6eb12564c7feb5c74c0426c74051`.

The packaged source does not record a separate native submodule commit. The
package archive digest and retained native source identify what is built.
The upstream known-answer vectors in `RandomX/src/tests/tests.cpp` are checked
by `crypto::randomx::tests` against the backend used by XPARQ.

## Local integration changes

- Pin dependency edges to the sibling path packages listed below. Standard
  `libc`, `syn`, `quote`, and `proc-macro2` resolve through XPARQ's existing
  workspace dependency boundary.
- Build only the bundled native source, ignoring upstream's `RANDOMX_DIR`
  environment override. Use CMake `ARCH=default` for runtime CPU dispatch and
  the optimized Release native profile in both Rust debug and release builds.
  CMake and a C/C++ compiler are build prerequisites.
- Reject a null VM allocation as an error before it can reach hashing/drop.
- Initialize output buffers as mutable arrays and pass their mutable pointers
  into native hashing. Accept all 256-bit hash values, including zero.
- Permit moving an exclusively owned VM to a worker thread. It remains
  `!Sync`. Permit sharing cache/dataset internals only after constructor
  initialization; both are immutable during VM execution and retained by Arc.
  These audited FFI declarations remain inside the vendored backend; XPARQ's
  first-party crypto wrapper remains free of unsafe Rust.
- Reject nonzero dataset start positions. A newly allocated dataset must be
  initialized completely before a VM can consume it.

## Path packages

| Package | Version |
| --- | --- |
| randomx-rs | 1.6.0 |
| bitflags | 1.3.2 |
| cmake | 0.1.54 |
| cc | 1.2.33 |
| shlex | 1.3.0 |
| thiserror | 1.0.69 |
| thiserror-impl | 1.0.69 |

Native standard parameters include a 256 MiB cache, a 2,181,038,016-byte
full dataset, and a 2 MiB scratchpad per VM. The full dataset retains its
construction cache in this backend. XPARQ retains at most one global cache
key and one global mining dataset key for reuse; active contexts may keep
old references alive while an epoch transition completes. Full-memory mining
therefore needs roughly 2.3 GiB of shared PoW memory plus each worker's VM,
in addition to the node's other memory. Light verification does not allocate
the full dataset.
