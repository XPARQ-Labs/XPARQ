//! Private, resumable shielded scanning. Only public encrypted transaction data
//! is persisted; decrypted note openings stay in process memory.
use super::*;
use borsh::{BorshDeserialize, BorshSerialize};
use std::{collections::BTreeMap, path::PathBuf};

const CACHE_MAGIC: &[u8; 8] = b"XPQSC001";
const MAX_SCAN_ATTEMPTS: usize = 3;
const SCAN_BATCH_SIZE: u64 = 3;
type PoolView = (ShieldedPoolState, wallet::ShieldedNoteStore);
static CACHE: OnceLock<Mutex<HashMap<PathBuf, ScanState>>> = OnceLock::new();

#[derive(Clone, BorshSerialize, BorshDeserialize)]
struct Checkpoint {
    protocol_version: u8,
    wallet: [u8; 32],
    genesis: String,
    next_height: u64,
    hash: String,
    transactions: BTreeMap<AssetContract, Vec<ShieldedTransaction>>,
}

impl Checkpoint {
    fn empty(wallet: [u8; 32], genesis: String) -> Self {
        Self {
            protocol_version: kernel::shielded::SHIELDED_TRANSACTION_VERSION,
            wallet,
            genesis,
            next_height: 0,
            hash: String::new(),
            transactions: BTreeMap::new(),
        }
    }
}

#[derive(Clone)]
struct ScanState {
    checkpoint: Checkpoint,
    pools: BTreeMap<AssetContract, PoolView>,
}

impl ScanState {
    fn restore(checkpoint: Checkpoint, account: &wallet::ShieldedAccount) -> Result<Self, String> {
        let mut pools = BTreeMap::new();
        for (asset, transactions) in &checkpoint.transactions {
            let mut view = PoolView::default();
            for transaction in transactions {
                if transaction.asset != *asset || transaction.xpq_fee_payment.is_some() {
                    return Err("invalid asset namespace in shielded cache".into());
                }
                apply_transaction(&mut view, account, transaction)?;
            }
            pools.insert(*asset, view);
        }
        Ok(Self { checkpoint, pools })
    }

    fn apply_block(
        &mut self,
        block: ScanBlock,
        account: &wallet::ShieldedAccount,
    ) -> Result<(), String> {
        if block.height != self.checkpoint.next_height
            || (block.height == 0 && block.hash != self.checkpoint.genesis)
            || (block.height > 0 && block.previous_hash != self.checkpoint.hash)
        {
            return Err("shielded scan observed a chain reorganization".into());
        }
        for mut transaction in block.transactions {
            let fee = transaction.xpq_fee_payment.take();
            self.apply(transaction, account)?;
            if let Some(fee) = fee {
                self.apply(*fee, account)?;
            }
        }
        self.checkpoint.next_height = block.height + 1;
        self.checkpoint.hash = block.hash;
        Ok(())
    }

    fn apply(
        &mut self,
        mut transaction: ShieldedTransaction,
        account: &wallet::ShieldedAccount,
    ) -> Result<(), String> {
        let view = self.pools.entry(transaction.asset).or_default();
        apply_transaction(view, account, &transaction)?;
        // Proofs are checked by the node, and are not needed to rescan notes.
        transaction.proof.clear();
        self.checkpoint
            .transactions
            .entry(transaction.asset)
            .or_default()
            .push(transaction);
        Ok(())
    }
}

fn apply_transaction(
    (pool, store): &mut PoolView,
    account: &wallet::ShieldedAccount,
    transaction: &ShieldedTransaction,
) -> Result<(), String> {
    pool.replay_unverified_public_transaction(transaction)
        .map_err(|error| format!("replay shielded pool: {error:?}"))?;
    store
        .apply_transaction(account, transaction)
        .map_err(|error| error.to_string())
}

#[derive(Deserialize)]
struct ScanTip {
    next_height: u64,
    tip_hash: String,
}

struct ScanBlock {
    height: u64,
    hash: String,
    previous_hash: String,
    transactions: Vec<ShieldedTransaction>,
}

trait ChainSource: Sync {
    fn tip(&self) -> Result<ScanTip, String>;
    fn block(&self, height: u64) -> Result<ScanBlock, String>;
}

struct RpcSource<'a>(&'a str);
impl ChainSource for RpcSource<'_> {
    fn tip(&self) -> Result<ScanTip, String> {
        http_get_json(self.0, "/status")
    }

    fn block(&self, height: u64) -> Result<ScanBlock, String> {
        let block: serde_json::Value = shielded_sync_get_block(self.0, height)?;
        let mut transactions = Vec::new();
        let details = block["transaction_details"]
            .as_array()
            .ok_or("node block response is missing transaction details")?;
        for detail in details {
            let program = &detail["transaction"];
            if program["type"].as_str() == Some("program")
                && program["asset_instruction"]["type"].as_str() == Some("shielded_transfer")
            {
                let payload = program["payload"]
                    .as_str()
                    .ok_or("node shielded transaction payload is missing")?;
                let payload =
                    hex::decode(payload).map_err(|_| "invalid shielded payload encoding")?;
                transactions.push(
                    ShieldedTransaction::try_from_slice(&payload)
                        .map_err(|error| format!("decode shielded transaction: {error}"))?,
                );
            }
        }
        Ok(ScanBlock {
            height: block["height"]
                .as_u64()
                .ok_or("node block height is missing")?,
            hash: block["hash"]
                .as_str()
                .ok_or("node block hash is missing")?
                .into(),
            previous_hash: block["previous_hash"]
                .as_str()
                .ok_or("node block previous hash is missing")?
                .into(),
            transactions,
        })
    }
}

/// Scan every asset in one pass, retaining a separate tree and note index for
/// each asset. A checkpoint is installed only after its canonical tip is checked.
pub(super) fn pools(
    rpc: &str,
    wallet_path: &str,
    wallet: &wallet::AccountWallet,
    rescan: bool,
) -> Result<BTreeMap<AssetContract, PoolView>, String> {
    let source = RpcSource(rpc);
    let genesis = source.block(0)?.hash;
    let expected_genesis = kernel::genesis::genesis_hash().map_err(|error| error.to_string())?;
    if genesis != hex::encode(expected_genesis.into_bytes()) {
        return Err("node genesis does not match this wallet's network; select the matching --rpc/network build".into());
    }
    let wallet_id = kernel::crypto::hash_bytes(&wallet.public_key.bytes).into_bytes();
    let cache_key = wallet.shielded_cache_key();
    let cache_path = cache_path(wallet_path, &wallet_id, &genesis)?;
    let account = wallet.shielded_account();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let snapshot = if rescan {
        None
    } else {
        cache
            .lock()
            .map_err(|_| "shielded sync cache is unavailable")?
            .get(&cache_path)
            .cloned()
            .or_else(|| {
                load_checkpoint(&cache_path, &cache_key)
                    .and_then(|checkpoint| ScanState::restore(checkpoint, &account).ok())
            })
    };
    let state = scan(&source, &account, wallet_id, &genesis, snapshot)?;
    save_checkpoint(&cache_path, &state.checkpoint, &cache_key)?;
    let result = state.pools.clone();
    cache
        .lock()
        .map_err(|_| "shielded sync cache is unavailable")?
        .insert(cache_path, state);
    Ok(result)
}

fn scan(
    source: &impl ChainSource,
    account: &wallet::ShieldedAccount,
    wallet_id: [u8; 32],
    genesis: &str,
    snapshot: Option<ScanState>,
) -> Result<ScanState, String> {
    let mut last_error = String::new();
    for attempt in 0..MAX_SCAN_ATTEMPTS {
        let result = scan_once(
            source,
            account,
            wallet_id,
            genesis,
            if attempt == 0 { snapshot.clone() } else { None },
        );
        match result {
            Ok(state) => return Ok(state),
            Err(error) => last_error = error,
        }
    }
    Err(format!(
        "shielded scan did not reach a consistent canonical snapshot after {MAX_SCAN_ATTEMPTS} attempts: {last_error}"
    ))
}

fn scan_once(
    source: &impl ChainSource,
    account: &wallet::ShieldedAccount,
    wallet_id: [u8; 32],
    genesis: &str,
    snapshot: Option<ScanState>,
) -> Result<ScanState, String> {
    let tip = source.tip()?;
    if tip.next_height == 0 || source.block(0)?.hash != genesis {
        return Err("node genesis changed while scanning shielded notes".into());
    }
    let mut state = match snapshot {
        Some(state)
            if state.checkpoint.wallet == wallet_id
                && state.checkpoint.genesis == genesis
                && state.checkpoint.protocol_version
                    == kernel::shielded::SHIELDED_TRANSACTION_VERSION
                && state.checkpoint.next_height > 0
                && state.checkpoint.next_height <= tip.next_height
                && source.block(state.checkpoint.next_height - 1)?.hash
                    == state.checkpoint.hash =>
        {
            state
        }
        _ => ScanState::restore(Checkpoint::empty(wallet_id, genesis.into()), account)?,
    };
    while state.checkpoint.next_height < tip.next_height {
        let start = state.checkpoint.next_height;
        let end = tip.next_height.min(start.saturating_add(SCAN_BATCH_SIZE));
        let blocks = std::thread::scope(|scope| {
            let handles = (start..end)
                .map(|height| scope.spawn(move || source.block(height)))
                .collect::<Vec<_>>();
            handles
                .into_iter()
                .map(|handle| {
                    handle
                        .join()
                        .map_err(|_| "shielded block sync worker failed")?
                })
                .collect::<Result<Vec<_>, String>>()
        })?;
        for block in blocks {
            state.apply_block(block, account)?;
        }
    }
    if state.checkpoint.hash != tip.tip_hash
        || source.block(tip.next_height - 1)?.hash != state.checkpoint.hash
        || source.block(0)?.hash != genesis
    {
        return Err("shielded scan tip changed during synchronization".into());
    }
    Ok(state)
}

fn cache_path(wallet_path: &str, wallet: &[u8; 32], genesis: &str) -> Result<PathBuf, String> {
    if genesis.len() != 64 || !genesis.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("node returned an invalid genesis hash".into());
    }
    let wallet_path = fs::canonicalize(wallet_path)
        .map_err(|error| format!("resolve shielded wallet path: {error}"))?;
    let name = wallet_path
        .file_name()
        .ok_or("wallet filename is missing")?
        .to_string_lossy();
    Ok(wallet_path.with_file_name(format!(
        ".{name}.shielded-{}-{genesis}.cache",
        hex::encode(wallet),
    )))
}

fn load_checkpoint(path: &Path, key: &[u8; 32]) -> Option<Checkpoint> {
    let bytes = fs::read(path).ok()?;
    if bytes.len() < 40 || &bytes[..8] != CACHE_MAGIC {
        return None;
    }
    let digest = cache_mac(key, &bytes[40..]);
    if digest.as_bytes().as_slice() != &bytes[8..40] {
        return None;
    }
    borsh::from_slice(&bytes[40..]).ok()
}

fn save_checkpoint(path: &Path, checkpoint: &Checkpoint, key: &[u8; 32]) -> Result<(), String> {
    let payload =
        borsh::to_vec(checkpoint).map_err(|error| format!("encode shielded cache: {error}"))?;
    let mut bytes = Vec::with_capacity(40 + payload.len());
    bytes.extend_from_slice(CACHE_MAGIC);
    bytes.extend_from_slice(cache_mac(key, &payload).as_bytes());
    bytes.extend_from_slice(&payload);
    super::super::wallet_file::replace_private_cache(path, &bytes)
}

fn cache_mac(key: &[u8; 32], payload: &[u8]) -> kernel::crypto::Hash {
    let mut preimage = zeroize::Zeroizing::new(Vec::with_capacity(24 + key.len() + payload.len()));
    preimage.extend_from_slice(b"xparq:shielded-cache:v1");
    preimage.extend_from_slice(key);
    preimage.extend_from_slice(payload);
    kernel::crypto::hash_bytes(&preimage)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeChain {
        branch: Mutex<(bool, Vec<u64>)>,
        reorg_at: Option<u64>,
        unstable: bool,
    }

    impl ChainSource for FakeChain {
        fn tip(&self) -> Result<ScanTip, String> {
            let branch = self.branch.lock().unwrap().0;
            Ok(ScanTip {
                next_height: 5,
                tip_hash: format!("{}4", if branch { 'b' } else { 'a' }),
            })
        }

        fn block(&self, height: u64) -> Result<ScanBlock, String> {
            let mut state = self.branch.lock().unwrap();
            state.1.push(height);
            if self.reorg_at == Some(height) {
                if self.unstable {
                    state.0 = !state.0;
                } else {
                    state.0 = true;
                }
            }
            let prefix = if state.0 { 'b' } else { 'a' };
            Ok(ScanBlock {
                height,
                hash: if height == 0 {
                    "genesis".into()
                } else {
                    format!("{prefix}{height}")
                },
                previous_hash: if height == 1 {
                    "genesis".into()
                } else {
                    format!("{prefix}{}", height.saturating_sub(1))
                },
                transactions: vec![],
            })
        }
    }

    #[test]
    fn scan_retries_reorg_and_reuses_confirmed_checkpoint() {
        let chain = FakeChain {
            branch: Mutex::new((false, vec![])),
            reorg_at: Some(2),
            unstable: false,
        };
        let account = wallet::ShieldedAccount::from_seed(&[1; 32]);
        let state = scan(&chain, &account, [2; 32], "genesis", None).unwrap();
        assert_eq!(state.checkpoint.hash, "b4");
        chain.branch.lock().unwrap().1.clear();
        let state = scan(&chain, &account, [2; 32], "genesis", Some(state)).unwrap();
        assert_eq!(state.checkpoint.next_height, 5);
        assert!(!chain.branch.lock().unwrap().1.contains(&2));
    }

    #[test]
    fn perpetual_reorg_is_bounded_and_old_checkpoint_is_discarded() {
        let chain = FakeChain {
            branch: Mutex::new((false, vec![])),
            reorg_at: Some(2),
            unstable: true,
        };
        let account = wallet::ShieldedAccount::from_seed(&[1; 32]);
        assert!(scan(&chain, &account, [2; 32], "genesis", None).is_err());
        assert!(chain.branch.lock().unwrap().1.len() <= 30);
        let stable = FakeChain {
            branch: Mutex::new((true, vec![])),
            reorg_at: None,
            unstable: false,
        };
        let mut old = Checkpoint::empty([2; 32], "genesis".into());
        old.next_height = 3;
        old.hash = "a2".into();
        let old = ScanState::restore(old, &account).unwrap();
        assert_eq!(
            scan(&stable, &account, [2; 32], "genesis", Some(old))
                .unwrap()
                .checkpoint
                .hash,
            "b4"
        );
        assert!(stable.branch.lock().unwrap().1.contains(&1));
    }

    #[test]
    fn checkpoint_for_another_wallet_network_or_protocol_is_never_resumed() {
        let account = wallet::ShieldedAccount::from_seed(&[1; 32]);
        for mismatch in 0..3 {
            let chain = FakeChain {
                branch: Mutex::new((true, vec![])),
                reorg_at: None,
                unstable: false,
            };
            let mut checkpoint = Checkpoint::empty([2; 32], "genesis".into());
            checkpoint.next_height = 4;
            checkpoint.hash = "b3".into();
            match mismatch {
                0 => checkpoint.wallet = [3; 32],
                1 => checkpoint.genesis = "other genesis".into(),
                _ => checkpoint.protocol_version += 1,
            }
            let snapshot = ScanState::restore(checkpoint, &account).unwrap();
            scan(&chain, &account, [2; 32], "genesis", Some(snapshot)).unwrap();
            assert!(chain.branch.lock().unwrap().1.contains(&1));
        }
    }

    #[test]
    fn checkpoint_roundtrips_privately_and_detects_corruption() {
        let mut random = [0; 16];
        getrandom::fill(&mut random).unwrap();
        let path = std::env::temp_dir().join(format!("shielded-cache-{}", hex::encode(random)));
        let checkpoint = Checkpoint::empty([4; 32], "00".repeat(32));
        let key = [7; 32];
        save_checkpoint(&path, &checkpoint, &key).unwrap();
        assert_eq!(load_checkpoint(&path, &key).unwrap().wallet, [4; 32]);
        assert!(load_checkpoint(&path, &[8; 32]).is_none());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let mut bytes = fs::read(&path).unwrap();
        bytes[45] ^= 1;
        fs::write(&path, bytes).unwrap();
        assert!(load_checkpoint(&path, &key).is_none());
        fs::remove_file(path).unwrap();
    }
}
