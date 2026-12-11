//! Standard RandomX proof of work, with bounded epoch-key resource reuse.
//!
//! Verification uses a shared 256 MiB cache and an exclusive VM per context.
//! Mining explicitly opts into a single shared full dataset. Neither execution
//! mode nor CPU acceleration flags change the resulting consensus hash.

use std::{
    cell::RefCell,
    sync::{Mutex, OnceLock},
};

use randomx_rs::{RandomXCache, RandomXDataset, RandomXFlag, RandomXVM};

use crate::{CryptoError, PoWHash};

pub const RANDOMX_CONFIGURATION_ID: &str = "randomx-v1-standard-configuration";
/// SHA-256 of the bundled upstream RandomX/src/configuration.h.
pub const RANDOMX_CONFIGURATION_SHA256: &str =
    "637719f77c263cab40ca306ca0326ef37d6f6eb12564c7feb5c74c0426c74051";
pub const RANDOMX_CACHE_KIB: u32 = 256 * 1024;
/// Rounded-up dataset allocation estimate; excludes its construction cache.
pub const RANDOMX_DATASET_KIB: u32 = 2080 * 1024;
pub const RANDOMX_DATASET_BYTES: u64 = 2_181_038_016;
pub const RANDOMX_SCRATCHPAD_KIB: u32 = 2 * 1024;

/// An exclusive RandomX VM. Creating a verification context is allocation-free;
/// its cache and VM are initialized lazily when its first hash is requested.
#[derive(Debug, Default)]
pub struct PoWMemory {
    vm: Option<RandomXVM>,
    key: Option<[u8; 32]>,
    full_memory: bool,
}

impl PoWMemory {
    pub const fn new() -> Self {
        Self {
            vm: None,
            key: None,
            full_memory: false,
        }
    }

    pub const fn is_full_memory(&self) -> bool {
        self.full_memory
    }

    fn hash(&mut self, input: &[u8], key: &[u8; 32]) -> Result<PoWHash, CryptoError> {
        if input.is_empty() {
            return Err(CryptoError::InvalidPoWParameters);
        }
        if self.key.as_ref() != Some(key) {
            // A full-memory worker belongs to one initialized dataset. Rekeying
            // must be explicit, rather than silently hashing against stale data.
            if self.full_memory {
                return Err(CryptoError::InvalidPoWParameters);
            }
            self.vm = None;
            self.key = None;
            let cache = shared_cache(key)?;
            self.vm = Some(light_vm(cache)?);
            self.key = Some(*key);
        }
        let bytes = self
            .vm
            .as_mut()
            .ok_or(CryptoError::PoWHashFailed)?
            .calculate_hash(input)
            .map_err(|_| CryptoError::PoWHashFailed)?;
        let hash = bytes
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::PoWHashFailed)?;
        Ok(PoWHash(hash))
    }
}

struct CachedCache {
    key: [u8; 32],
    cache: RandomXCache,
}

// A single strong cache slot keeps same-epoch calls cheap. Active contexts may
// retain the previous cache across an epoch boundary, but there is no key map
// that grows with chain history or with attacker-selected keys.
static CACHE: OnceLock<Mutex<Option<CachedCache>>> = OnceLock::new();

fn execution_flags() -> RandomXFlag {
    let flags = RandomXFlag::get_recommended_flags();
    if flags.contains(RandomXFlag::FLAG_JIT) {
        flags | RandomXFlag::FLAG_SECURE
    } else {
        flags
    }
}

fn allocate_cache(key: &[u8]) -> Result<RandomXCache, CryptoError> {
    // A restricted host may reject executable allocations. The portable
    // interpreter uses exactly the same consensus algorithm as the JIT.
    RandomXCache::new(RandomXFlag::get_recommended_flags(), key)
        .or_else(|_| RandomXCache::new(RandomXFlag::FLAG_DEFAULT, key))
        .map_err(|_| CryptoError::PoWHashFailed)
}

fn shared_cache(key: &[u8; 32]) -> Result<RandomXCache, CryptoError> {
    let mut slot = CACHE
        .get_or_init(|| Mutex::new(None))
        .lock()
        .map_err(|_| CryptoError::PoWHashFailed)?;
    if let Some(cached) = slot.as_ref().filter(|cached| &cached.key == key) {
        return Ok(cached.cache.clone());
    }
    // Release the global reference before allocating its replacement. Any
    // verifier already using the old immutable cache remains valid via Arc.
    *slot = None;
    let cache = allocate_cache(key)?;
    *slot = Some(CachedCache {
        key: *key,
        cache: cache.clone(),
    });
    Ok(cache)
}

fn light_vm(cache: RandomXCache) -> Result<RandomXVM, CryptoError> {
    RandomXVM::new(execution_flags(), Some(cache.clone()), None)
        .or_else(|_| RandomXVM::new(RandomXFlag::FLAG_DEFAULT, Some(cache), None))
        .map_err(|_| CryptoError::PoWHashFailed)
}

thread_local! {
    static THREAD_VERIFIER: RefCell<PoWMemory> = const { RefCell::new(PoWMemory::new()) };
}

/// Calculate a standard RandomX hash using one lazy verifier VM per OS thread.
pub fn randomx_pow_hash(input: &[u8], key: &[u8; 32]) -> Result<PoWHash, CryptoError> {
    THREAD_VERIFIER.with(|context| {
        context
            .try_borrow_mut()
            .map_err(|_| CryptoError::PoWHashFailed)?
            .hash(input, key)
    })
}

/// Calculate a standard RandomX hash with an explicitly owned VM.
pub fn randomx_pow_hash_with_memory(
    input: &[u8],
    key: &[u8; 32],
    memory: &mut PoWMemory,
) -> Result<PoWHash, CryptoError> {
    memory.hash(input, key)
}

/// A full-memory mining dataset shared by all CPU workers for one epoch key.
/// Each worker created from it has a separate VM and 2 MiB scratchpad.
#[derive(Debug, Clone)]
pub struct RandomXMiningContext {
    key: [u8; 32],
    dataset: RandomXDataset,
}

// Exactly one dataset is retained for reuse between templates. This allocation
// remains resident once full-memory mining starts, until its key is replaced or
// the process exits. Light-only nodes never initialize this slot.
static MINING_DATASET: OnceLock<Mutex<Option<RandomXMiningContext>>> = OnceLock::new();

impl RandomXMiningContext {
    pub fn new(key: [u8; 32]) -> Result<Self, CryptoError> {
        let mut slot = MINING_DATASET
            .get_or_init(|| Mutex::new(None))
            .lock()
            .map_err(|_| CryptoError::PoWHashFailed)?;
        if let Some(context) = slot.as_ref().filter(|context| context.key == key) {
            return Ok(context.clone());
        }
        *slot = None;
        let dataset = RandomXDataset::new(RandomXFlag::FLAG_DEFAULT, shared_cache(&key)?, 0)
            .map_err(|_| CryptoError::PoWHashFailed)?;
        let context = Self { key, dataset };
        *slot = Some(context.clone());
        Ok(context)
    }

    pub const fn key(&self) -> &[u8; 32] {
        &self.key
    }

    pub fn new_worker(&self) -> Result<PoWMemory, CryptoError> {
        let vm = RandomXVM::new(
            execution_flags() | RandomXFlag::FLAG_FULL_MEM,
            None,
            Some(self.dataset.clone()),
        )
        .or_else(|_| RandomXVM::new(RandomXFlag::FLAG_FULL_MEM, None, Some(self.dataset.clone())))
        .map_err(|_| CryptoError::PoWHashFailed)?;
        Ok(PoWMemory {
            vm: Some(vm),
            key: Some(self.key),
            full_memory: true,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Frozen upstream RandomX test vectors, also included in the vendored
    // RandomX/src/tests/tests.cpp. These use the original variable-length key;
    // XPARQ's production epoch-key interface deliberately requires 32 bytes.
    #[test]
    fn standard_randomx_matches_upstream_known_answers() {
        let cache = allocate_cache(b"test key 000").unwrap();
        let vm = light_vm(cache.clone()).unwrap();
        let interpreter = RandomXVM::new(RandomXFlag::FLAG_DEFAULT, Some(cache), None).unwrap();
        for (input, expected) in [
            (
                b"This is a test".as_slice(),
                "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f",
            ),
            (
                b"Lorem ipsum dolor sit amet".as_slice(),
                "300a0adb47603dedb42228ccb2b211104f4da45af709cd7547cd049e9489c969",
            ),
            (
                b"sed do eiusmod tempor incididunt ut labore et dolore magna aliqua".as_slice(),
                "c36d4ed4191e617309867ed66a443be4075014e2b061bcdaf9ce7b721d2b77a8",
            ),
        ] {
            assert_eq!(hex::encode(vm.calculate_hash(input).unwrap()), expected);
            assert_eq!(
                hex::encode(interpreter.calculate_hash(input).unwrap()),
                expected
            );
        }
    }

    #[test]
    fn reusable_context_rekeys_without_using_a_stale_cache() {
        let mut memory = PoWMemory::new();
        assert!(memory.vm.is_none());
        let input = b"XPARQ RandomX epoch-key transition";
        let a = [0x41; 32];
        let b = [0x42; 32];
        let first = randomx_pow_hash_with_memory(input, &a, &mut memory).unwrap();
        assert_eq!(
            first,
            randomx_pow_hash_with_memory(input, &a, &mut memory).unwrap()
        );
        let second = randomx_pow_hash_with_memory(input, &b, &mut memory).unwrap();
        assert_ne!(first, second);
        assert_eq!(second, randomx_pow_hash(input, &b).unwrap());
        assert_eq!(
            first,
            randomx_pow_hash_with_memory(input, &a, &mut memory).unwrap()
        );
        assert!(!memory.is_full_memory());
    }

    #[test]
    fn cryptographic_agility_rejects_retired_pow_identifier() {
        assert!(crate::canonical_decode::<crate::PoWScheme>(&[1]).is_err());
        assert_eq!(
            crate::canonical_bytes(&crate::PoWScheme::RandomX).unwrap(),
            [2]
        );
    }

    #[test]
    fn rejects_empty_input_without_allocating() {
        let mut memory = PoWMemory::new();
        assert_eq!(
            randomx_pow_hash_with_memory(&[], &[0; 32], &mut memory),
            Err(CryptoError::InvalidPoWParameters)
        );
        assert!(memory.vm.is_none());
    }

    #[test]
    #[ignore = "allocates the standard 2080 MiB dataset; run explicitly on a suitable host"]
    fn full_and_light_workers_match_and_share_a_dataset() {
        let key = [0x58; 32];
        let context = RandomXMiningContext::new(key).unwrap();
        let again = RandomXMiningContext::new(key).unwrap();
        let mut fast = context.new_worker().unwrap();
        let mut other = again.new_worker().unwrap();
        let input = b"XPARQ RandomX full/light equivalence";
        let expected = randomx_pow_hash(input, &key).unwrap();
        assert!(fast.is_full_memory());
        assert_eq!(
            expected,
            randomx_pow_hash_with_memory(input, &key, &mut fast).unwrap()
        );
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    assert_eq!(
                        expected,
                        randomx_pow_hash_with_memory(input, &key, &mut other).unwrap()
                    );
                })
                .join()
                .unwrap();
        });
        assert_eq!(
            randomx_pow_hash_with_memory(input, &[0x59; 32], &mut fast),
            Err(CryptoError::InvalidPoWParameters)
        );
    }
}
