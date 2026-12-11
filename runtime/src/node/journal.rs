//! Runtime retention policy. This value has no effect on fork validity.
use super::state::canonical_block;
use super::*;

pub(super) const JOURNAL_BLOCKS: u64 = 256;

fn key(block: &Block) -> Result<String, String> {
    Ok(format!(
        "protocol-burns-v1/{}",
        hex::encode(block.hash().map_err(|e| e.to_string())?.0)
    ))
}

pub(super) fn protocol_burns(
    database: &Path,
    ledger: &Ledger,
    block: &Block,
) -> Result<Vec<Zeno>, String> {
    if ledger.chain.header(&block.height()) != Some(&block.header) {
        return Err("receipt body does not match canonical header".into());
    }
    if block.operations().is_empty() {
        return Ok(vec![]);
    }
    if let Some(burns) = ledger.program_call_protocol_burns_for_block(block) {
        return Ok(burns);
    }
    let bytes = crate::storage::auxiliary_get(database, &key(block)?)?
        .ok_or("historical execution receipts are missing")?;
    // Bound decoding before accepting this locally persisted, non-consensus cache.
    let expected_size = block
        .operations()
        .len()
        .checked_mul(8)
        .and_then(|size| size.checked_add(4))
        .ok_or("receipt size overflow")?;
    if bytes.len() != expected_size {
        return Err("historical receipt size is invalid".into());
    }
    let burns: Vec<Zeno> =
        canonical_decode(&bytes).map_err(|e| format!("decode historical receipts: {e}"))?;
    if burns.len() != block.operations().len() {
        return Err("historical receipt count is invalid".into());
    }
    Ok(burns)
}

pub(super) fn copy_receipt(
    source: &Path,
    target: &Path,
    ledger: &Ledger,
    block: &Block,
) -> Result<(), String> {
    let creations = coin_creations(source, ledger, block)?;
    crate::storage::auxiliary_put(
        target,
        &coin_creation_key(block)?,
        &canonical_bytes(&creations).map_err(|error| error.to_string())?,
    )?;
    if block.operations().is_empty() {
        return Ok(());
    }
    let burns = protocol_burns(source, ledger, block)?;
    crate::storage::auxiliary_put(
        target,
        &key(block)?,
        &canonical_bytes(&burns).map_err(|e| e.to_string())?,
    )
}

pub(super) fn prune_journals(database: &Path, ledger: &mut Ledger) -> Result<(), String> {
    prune_journals_with_window(database, ledger, JOURNAL_BLOCKS)
}

pub(super) fn prune_journals_with_window(
    database: &Path,
    ledger: &mut Ledger,
    retained_blocks: u64,
) -> Result<(), String> {
    let tip = ledger.tip_height().ok_or("cannot prune an empty ledger")?;
    let first = Height(tip.0.saturating_sub(retained_blocks.max(1) - 1));
    let expired = ledger
        .rollback_journal_heights()
        .take_while(|height| *height < first)
        .collect::<Vec<_>>();
    for height in expired {
        let archive = canonical_block(database, ledger, height)
            .and_then(|block| copy_receipt(database, database, ledger, &block));
        if let Err(error) = archive {
            crate::node::log_node(format!(
                "journal: pruning deferred, preserving undo data: {error}"
            ));
            return Ok(());
        }
    }
    // Archive failures leave all undo data available. Bodies are never pruned.
    ledger.prune_rollback_journals_before(first);
    Ok(())
}

fn coin_creation_key(block: &Block) -> Result<String, String> {
    Ok(format!(
        "coin-creations-v2/{}",
        hex::encode(block.hash().map_err(|e| e.to_string())?.0)
    ))
}

/// Rebuildable execution metadata, including VM-created outputs no longer live.
pub(super) fn coin_creations(
    database: &Path,
    ledger: &Ledger,
    block: &Block,
) -> Result<crate::storage::CoinCreations, String> {
    if ledger.chain.header(&block.height()) != Some(&block.header) {
        return Err("coin creation receipt body does not match canonical header".into());
    }
    if let Some(creations) = ledger.coin_creations_for_block(block) {
        return Ok(creations);
    }
    if let Some(bytes) = crate::storage::auxiliary_get(database, &coin_creation_key(block)?)? {
        return decode_coin_creations(block, &bytes);
    }
    // Recreate missing derived receipts from validated execution instead of guessing
    // output counts from transaction bytes: VM calls can create additional outputs.
    let mut replay = Ledger::new().with_applications(extension::SystemApplications);
    let mut memory = kernel::consensus::new_pow_memory();
    let mut requested = None;
    for (height, _) in ledger.chain.headers() {
        let body = canonical_block(database, ledger, *height)?;
        if body.is_genesis() {
            kernel::consensus::apply_genesis(&mut replay, body.clone(), EXPECTED_GENESIS_HASH)
                .map_err(|error| format!("replay genesis for coin receipts: {error}"))?;
        } else {
            kernel::consensus::apply_block_with_pow_memory(&mut replay, body.clone(), &mut memory)
                .map_err(|error| format!("replay coin creation receipts: {error}"))?;
        }
        let creations = replay
            .coin_creations_for_block(&body)
            .ok_or("replayed coin creation receipts are missing")?;
        crate::storage::auxiliary_put(
            database,
            &coin_creation_key(&body)?,
            &canonical_bytes(&creations).map_err(|error| error.to_string())?,
        )?;
        if !body.operations().is_empty() {
            let burns = replay
                .program_call_protocol_burns_for_block(&body)
                .ok_or("replayed protocol burn receipts are missing")?;
            crate::storage::auxiliary_put(
                database,
                &key(&body)?,
                &canonical_bytes(&burns).map_err(|error| error.to_string())?,
            )?;
        }
        if body.height() == block.height() {
            requested = Some(creations);
        }
        replay.prune_rollback_journals_before(*height);
        super::state::trim_body_cache(&mut replay)?;
    }
    requested.ok_or_else(|| "coin creation receipt block is missing".into())
}

/// Archive before entering storage's single write transaction.
pub(super) fn archive_coin_creations(
    database: &Path,
    ledger: &Ledger,
    block: &Block,
) -> Result<(), String> {
    let key = coin_creation_key(block)?;
    if crate::storage::auxiliary_get(database, &key)?.is_none() {
        let creations = coin_creations(database, ledger, block)?;
        crate::storage::auxiliary_put(
            database,
            &key,
            &canonical_bytes(&creations).map_err(|error| error.to_string())?,
        )?;
    }
    Ok(())
}

fn decode_coin_creations(
    block: &Block,
    bytes: &[u8],
) -> Result<crate::storage::CoinCreations, String> {
    use borsh::BorshDeserialize;
    const MAX_IDS_PER_OPERATION: usize =
        kernel::program::MAX_PROGRAM_ITEMS + 2 * kernel::program::vm_app::MAX_ACTIONS + 1;
    let max_groups = block
        .operations()
        .len()
        .checked_add(1)
        .ok_or("receipt group bound overflow")?;
    let max_bytes = MAX_IDS_PER_OPERATION
        .checked_mul(8)
        .and_then(|width| width.checked_add(13))
        .and_then(|width| width.checked_mul(max_groups))
        .and_then(|size| size.checked_add(4))
        .ok_or("receipt byte bound overflow")?;
    if bytes.len() > max_bytes {
        return Err("coin creation receipt exceeds execution bounds".into());
    }
    let mut input = bytes;
    let groups = u32::deserialize(&mut input)
        .map_err(|error| format!("decode receipt groups: {error}"))? as usize;
    if groups > max_groups {
        return Err("coin creation receipt has too many groups".into());
    }
    let mut creations = Vec::with_capacity(groups);
    for _ in 0..groups {
        let index = Option::<usize>::deserialize(&mut input)
            .map_err(|error| format!("decode receipt operation: {error}"))?;
        if index.is_some_and(|index| index >= block.operations().len()) {
            return Err("coin creation receipt operation is outside block".into());
        }
        let count = u32::deserialize(&mut input)
            .map_err(|error| format!("decode receipt ID count: {error}"))?
            as usize;
        let max_ids = if index.is_some() {
            MAX_IDS_PER_OPERATION
        } else {
            1
        };
        if count > max_ids || count.checked_mul(8).is_none_or(|size| size > input.len()) {
            return Err("coin creation receipt ID count exceeds execution bounds".into());
        }
        let mut ids = Vec::with_capacity(count);
        for _ in 0..count {
            ids.push(
                kernel::monetary::coin::CoinShare::deserialize(&mut input)
                    .map_err(|error| format!("decode receipt ID: {error}"))?,
            );
        }
        creations.push((index, ids));
    }
    if !input.is_empty() {
        return Err("coin creation receipt has trailing bytes".into());
    }
    Ok(creations)
}

#[cfg(test)]
mod coin_creation_decode_tests {
    use super::*;
    #[test]
    fn archive_lengths_are_bounded_before_allocation() {
        let block = genesis_block().unwrap();
        assert!(decode_coin_creations(&block, &u32::MAX.to_le_bytes()).is_err());
        let mut encoded = 1u32.to_le_bytes().to_vec();
        encoded.push(0); // emission group
        encoded.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_coin_creations(&block, &encoded).is_err());
        let empty: crate::storage::CoinCreations = vec![];
        let mut encoded = canonical_bytes(&empty).unwrap();
        assert_eq!(decode_coin_creations(&block, &encoded).unwrap(), empty);
        encoded.push(0);
        assert!(decode_coin_creations(&block, &encoded).is_err());
    }
}
