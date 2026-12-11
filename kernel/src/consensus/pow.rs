//! XPARQ RandomX v1 proof-of-work construction and historical-key schedule.

use crate::{
    blockchain::{Chain, Header},
    codec::block_header_bytes,
    common::Height,
    consensus::{ConsensusError, PoWTarget},
};

use crypto::{
    BlockHash, CryptoError, Hash, HashDomain, PoWHash, PoWMemory, domain, randomx_pow_hash,
    randomx_pow_hash_with_memory,
};

pub const POW_ALGORITHM: &str = "xparq-randomx-v1";
pub const POW_RANDOMX_CONFIG_ID: &str = crypto::RANDOMX_CONFIGURATION_ID;
pub const POW_RANDOMX_CONFIG_SHA256: &str = crypto::RANDOMX_CONFIGURATION_SHA256;
pub const POW_RANDOMX_EPOCH_BLOCKS: u64 = 2_048;
pub const POW_RANDOMX_KEY_LAG: u64 = 64;
pub const POW_RANDOMX_KEY_RULE: &str =
    "anchor-floor-saturating-height-minus-65-div-2048-bootstrap-zero";
pub const POW_RANDOMX_KEY_DOMAIN: &[u8] = b"xparq-randomx-key-v1";

/// Lazy, light-mode verification context. Its execution mode is not consensus data.
pub fn new_pow_memory() -> PoWMemory {
    PoWMemory::new()
}

/// Historical block whose hash selects the epoch key, or zero for bootstrap.
///
/// The block at height 2,048 first becomes the anchor at height 2,113, after
/// 64 complete intervening blocks. A miner cannot choose a key in its own block.
pub const fn pow_key_anchor_height(height: u64) -> u64 {
    height.saturating_sub(POW_RANDOMX_KEY_LAG + 1) / POW_RANDOMX_EPOCH_BLOCKS
        * POW_RANDOMX_EPOCH_BLOCKS
}

/// Required header key commitment, derived from the candidate's own ancestry.
/// Anchor zero is an explicit fixed bootstrap key, not the genesis hash.
pub fn expected_pow_key(
    height: u64,
    mut historical_hash: impl FnMut(u64) -> Result<BlockHash, ConsensusError>,
) -> Result<Hash, ConsensusError> {
    let anchor = pow_key_anchor_height(height);
    if anchor == 0 {
        return Ok(Hash::ZERO);
    }
    Ok(historical_hash(anchor)?.as_hash())
}

/// Header key commitment to install on a block extending this chain.
pub fn expected_next_pow_key(chain: &Chain) -> Result<Hash, ConsensusError> {
    let next_height = match chain.tip_height() {
        Some(height) => height
            .0
            .checked_add(1)
            .ok_or(ConsensusError::InvalidHeight)?,
        None => 0,
    };
    expected_pow_key(next_height, |height| {
        chain
            .header(&Height(height))
            .ok_or(ConsensusError::InvalidPreviousHash)?
            .hash()
            .map_err(|_| ConsensusError::Serialization)
    })
}

pub fn validate_pow_key(header: &Header, expected: Hash) -> Result<(), ConsensusError> {
    if header.pow_key != expected {
        return Err(ConsensusError::UnexpectedPoWKey);
    }
    Ok(())
}

pub fn pow_seed(header: &Header) -> Result<Hash, ConsensusError> {
    let bytes = block_header_bytes(header).map_err(|_| ConsensusError::PoWHashFailed)?;
    Ok(domain(HashDomain::PoWSeed, &bytes))
}

/// Domain-separated backend key. `header.pow_key` must first be checked against
/// historical chain data at canonical admission and header synchronization.
pub fn pow_key(header: &Header) -> Hash {
    let mut bytes = Vec::with_capacity(POW_RANDOMX_KEY_DOMAIN.len() + crypto::HASH_SIZE);
    bytes.extend_from_slice(POW_RANDOMX_KEY_DOMAIN);
    bytes.extend_from_slice(header.pow_key.as_bytes());
    domain(HashDomain::PoWSalt, &bytes)
}

pub fn calculate_work(header: &Header) -> Result<PoWHash, ConsensusError> {
    randomx_pow_hash(pow_seed(header)?.as_bytes(), pow_key(header).as_bytes())
        .map_err(map_crypto_error)
}

pub fn calculate_work_with_memory(
    header: &Header,
    memory: &mut PoWMemory,
) -> Result<PoWHash, ConsensusError> {
    randomx_pow_hash_with_memory(
        pow_seed(header)?.as_bytes(),
        pow_key(header).as_bytes(),
        memory,
    )
    .map_err(map_crypto_error)
}

/// Verify the claimed work and target. Canonical callers additionally check the
/// historical key through `validate_pow_key` before invoking this function.
pub fn verify_pow(header: &Header, expected_difficulty: u32) -> Result<(), ConsensusError> {
    validate_pow_claim(header, expected_difficulty)?;
    verify_pow_hash(calculate_work(header)?, expected_difficulty)
}

pub fn verify_pow_with_memory(
    header: &Header,
    expected_difficulty: u32,
    memory: &mut PoWMemory,
) -> Result<(), ConsensusError> {
    validate_pow_claim(header, expected_difficulty)?;
    verify_pow_hash(
        calculate_work_with_memory(header, memory)?,
        expected_difficulty,
    )
}

fn validate_pow_claim(header: &Header, expected_target_bits: u32) -> Result<(), ConsensusError> {
    if PoWTarget::from_compact(expected_target_bits).is_none() {
        return Err(ConsensusError::InvalidDifficulty);
    }
    if header.target_bits != expected_target_bits {
        return Err(ConsensusError::UnexpectedDifficulty);
    }
    Ok(())
}

fn verify_pow_hash(hash: PoWHash, expected_target_bits: u32) -> Result<(), ConsensusError> {
    let target =
        PoWTarget::from_compact(expected_target_bits).ok_or(ConsensusError::InvalidDifficulty)?;
    if target.meets(&hash) {
        Ok(())
    } else {
        Err(ConsensusError::InsufficientPoW)
    }
}

fn map_crypto_error(error: CryptoError) -> ConsensusError {
    match error {
        CryptoError::InvalidPoWParameters => ConsensusError::InvalidPoWParameters,
        _ => ConsensusError::PoWHashFailed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn historical_key_schedule_has_exact_lagged_boundaries() {
        for (height, expected) in [
            (0, 0),
            (1, 0),
            (64, 0),
            (65, 0),
            (2_048, 0),
            (2_112, 0),
            (2_113, 2_048),
            (4_160, 2_048),
            (4_161, 4_096),
            (u64::MAX, ((u64::MAX - 65) / 2_048) * 2_048),
        ] {
            assert_eq!(pow_key_anchor_height(height), expected, "height {height}");
        }
    }

    #[test]
    fn bootstrap_does_not_fetch_history_and_later_keys_use_exact_anchor() {
        assert_eq!(
            expected_pow_key(2_112, |_| panic!("no history needed")).unwrap(),
            Hash::ZERO
        );
        let anchor_hash = BlockHash([37; 32]);
        assert_eq!(
            expected_pow_key(2_113, |height| {
                assert_eq!(height, 2_048);
                Ok(anchor_hash)
            })
            .unwrap(),
            anchor_hash.as_hash()
        );
        assert!(matches!(
            expected_pow_key(2_113, |_| Err(ConsensusError::InvalidPreviousHash)),
            Err(ConsensusError::InvalidPreviousHash)
        ));
    }

    #[test]
    fn header_key_is_committed_and_randomx_domain_is_distinct() {
        let mut header = crate::blockchain::Block::genesis().unwrap().header;
        let bootstrap = pow_key(&header);
        let original_seed = pow_seed(&header).unwrap();
        header.pow_key = Hash([1; 32]);
        assert_ne!(pow_key(&header), bootstrap);
        assert_ne!(pow_seed(&header).unwrap(), original_seed);
        assert!(matches!(
            validate_pow_key(&header, Hash::ZERO),
            Err(ConsensusError::UnexpectedPoWKey)
        ));
    }

    #[test]
    #[cfg(feature = "mainnet")]
    fn frozen_mainnet_genesis_header_randomx_work() {
        let header = crate::genesis::genesis_block().unwrap().header;
        assert_eq!(
            calculate_work(&header).unwrap().into_bytes(),
            [
                252, 48, 19, 224, 14, 1, 61, 67, 173, 8, 111, 127, 107, 93, 124, 174, 51, 143, 115,
                118, 185, 10, 140, 194, 218, 166, 164, 8, 245, 208, 10, 28,
            ]
        );
    }
}
