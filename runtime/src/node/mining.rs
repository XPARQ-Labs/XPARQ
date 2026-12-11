use std::{
    collections::VecDeque,
    io::IsTerminal,
    sync::atomic::{AtomicBool, Ordering},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use super::*;
use super::{config::*, gossip::*, mempool::*, state::*, util::*};

#[cfg(test)]
mod display_tests;

pub(super) fn mining_loop(database: PathBuf, miner: ProgramId) {
    let workers = configured_mining_workers();
    log_mining_configuration(workers);
    log_info(format!("mining_state: ready workers={workers}"));
    loop {
        match mine_next_block_database(&database, miner, workers) {
            Ok(()) => {}
            Err(error) => {
                log_node(format!("node: mining attempt failed: {error}"));
                mark_mining_retry();
                thread::sleep(Duration::from_secs(1));
            }
        }
    }
}

fn log_mining_configuration(workers: usize) {
    log_node(format!(
        "mining: algorithm={} workers={workers} randomx_mode={} estimated_pow_memory_mib={}",
        kernel::consensus::POW_ALGORITHM,
        crate::miner::MINING_MODE,
        crate::miner::estimated_mining_memory_mib(workers),
    ));
}

const MAX_MINING_WORKERS: usize = 8;

fn configured_mining_workers() -> usize {
    let default = thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .saturating_sub(1)
        .clamp(1, 4);
    match std::env::var("XPARQ_MINING_THREADS") {
        Ok(value) => match value.parse::<usize>() {
            Ok(workers) if (1..=MAX_MINING_WORKERS).contains(&workers) => workers,
            _ => {
                log_node(format!(
                    "mining: ignoring invalid XPARQ_MINING_THREADS={value:?}; using {default}"
                ));
                default
            }
        },
        Err(std::env::VarError::NotPresent) => default,
        Err(error) => {
            log_node(format!(
                "mining: cannot read XPARQ_MINING_THREADS: {error}; using {default}"
            ));
            default
        }
    }
}

#[cfg(test)]
pub(super) enum MiningAttempt {
    Mined,
    Exhausted { next: u64 },
}

#[cfg(test)]
pub(super) fn mine_block_database(
    database: &Path,
    miner: ProgramId,
    start_nonce: u64,
    attempts: u64,
    memory: &mut PoWMemory,
) -> Result<MiningAttempt, String> {
    let (operations, mut block) = build_mining_candidate(database, miner)?;
    let found = crate::miner::mine_range(
        &mut block,
        crate::miner::MiningRange {
            start_nonce,
            attempts,
        },
        memory,
    )
    .map_err(|error| error.to_string())?;
    if found.is_none() {
        return Ok(MiningAttempt::Exhausted {
            next: start_nonce.wrapping_add(attempts),
        });
    }
    persist_mined_block(database, &operations, &block)?;
    Ok(MiningAttempt::Mined)
}

fn build_mining_candidate(
    database: &Path,
    miner: ProgramId,
) -> Result<(Vec<kernel::operation::BlockOperation>, Block), String> {
    let ledger = load_or_initialize(database)?;
    let mempool = read_pending_operations(database)?;
    let operations = select_block_operations(&ledger, miner, &mempool)?;
    // `candidate_operation_block` previews the complete ledger transition,
    // including program-call structure, signatures, and accounting.
    let block = candidate_operation_block(&ledger, miner, operations.clone())?;
    block
        .validate_structure()
        .map_err(|error| format!("mining candidate is invalid: {error}"))?;
    Ok((operations, block))
}

fn persist_mined_block(
    database: &Path,
    operations: &[kernel::operation::BlockOperation],
    block: &Block,
) -> Result<(), String> {
    let created_at = format_timestamp(SystemTime::now());
    let _mutation = state_mutation_lock()?
        .lock()
        .map_err(|_| "state mutation lock is poisoned")?;
    let mut ledger = load_or_initialize_owned(database)?;
    if ledger.tip_hash().map(|hash| hash.0) != Some(block.previous_hash().0) {
        return Err("mined candidate became stale while mining".into());
    }
    let burned_before = ledger.state().coin().total_burned;
    apply_block(&mut ledger, block.clone()).map_err(|error| error.to_string())?;
    let state_burn = ledger
        .state()
        .coin()
        .total_burned
        .checked_sub(burned_before)
        .ok_or("block burn accounting decreased unexpectedly")?
        .as_zeno();
    let included = operations
        .iter()
        .map(|operation| {
            operation
                .id()
                .map(|id| id.into_bytes())
                .map_err(|error| error.to_string())
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
    let remaining =
        reconcile_pending_operations(&ledger, read_pending_operations(database)?, &included);
    persist_block_and_pending(database, &ledger, &block, &remaining)?;
    let _ = update_ledger_cache(database, ledger)?;
    notify_gossip();
    print_mined_block(&block, state_burn, &created_at);
    Ok(())
}

fn mine_next_block_database(
    database: &Path,
    miner: ProgramId,
    workers: usize,
) -> Result<(), String> {
    let mut stale_templates = 0_u64;
    loop {
        let generation = gossip_generation()?;
        let prepared_at = Instant::now();
        let (operations, mut block) = build_mining_candidate(database, miner)?;
        let preparation_time = prepared_at.elapsed();
        let preparation_generation = gossip_generation()?;
        if preparation_generation != generation {
            stale_templates = stale_templates.saturating_add(1);
            continue;
        }

        let height = block.height().0;
        let operation_count = operations.len();
        let weight = block.block_weight();
        let mut last_report = Instant::now();
        let mut last_sample = Instant::now();
        let mut last_hashes = 0_u64;
        let search_started = Instant::now();
        let progress = |hashes, hash_rate, phase: &str| MiningProgress {
            phase: phase.to_owned(),
            height,
            workers,
            hashes,
            hash_rate,
            elapsed_secs: search_started.elapsed().as_secs_f64(),
            template_ms: preparation_time.as_secs_f64() * 1_000.0,
            operations: operation_count,
            weight,
            target: block.target_bits(),
            stale_templates,
        };
        update_mining_progress(progress(0, 0.0, "MINING"));
        let nonce = crate::miner::mine_until_cancelled(
            &block,
            workers,
            || gossip_generation().map_or(true, |current| current != generation),
            |hashes| {
                let sample_interval = last_sample.elapsed();
                let rate = hashes.saturating_sub(last_hashes) as f64
                    / sample_interval.as_secs_f64().max(0.001);
                last_hashes = hashes;
                last_sample = Instant::now();
                update_mining_progress(progress(hashes, rate, "MINING"));

                if last_report.elapsed() >= Duration::from_secs(10) {
                    log_node(format!(
                        "mining_progress: height={height} workers={workers} hash_rate={} hashes={hashes} elapsed_secs={:.1} template_ms={:.3} operations={operation_count} weight={weight} target_bits={} stale_templates={stale_templates}",
                        format_hash_rate(rate),
                        search_started.elapsed().as_secs_f64(),
                        preparation_time.as_secs_f64() * 1_000.0,
                        block.target_bits(),
                    ));
                    last_report = Instant::now();
                }
            },
        )
        .map_err(|error| error.to_string())?;

        if let Some(nonce) = nonce {
            block.header.nonce = nonce;
            match persist_mined_block(database, &operations, &block) {
                Ok(()) => return Ok(()),
                Err(error) if error == "mined candidate became stale while mining" => {
                    stale_templates = stale_templates.saturating_add(1);
                    continue;
                }
                Err(error) => return Err(error),
            }
        }

        stale_templates = stale_templates.saturating_add(1);
        update_mining_progress(MiningProgress {
            phase: "REFRESHING TEMPLATE".into(),
            height,
            workers,
            elapsed_secs: search_started.elapsed().as_secs_f64(),
            template_ms: preparation_time.as_secs_f64() * 1_000.0,
            operations: operation_count,
            weight,
            target: block.target_bits(),
            stale_templates,
            ..MiningProgress::default()
        });
        log_node(format!(
            "mining_template_refresh: height={height} elapsed_secs={:.1} stale_templates={stale_templates}",
            search_started.elapsed().as_secs_f64(),
        ));
    }
}

// Display accounting is separate from consensus and only records persisted blocks.
#[derive(Clone, Default)]
struct MiningDashboard {
    blocks: u64,
    subsidy: u128,
    recent: std::collections::VecDeque<String>,
    progress: MiningProgress,
    latest: Option<LatestMinedBlock>,
}

#[derive(Clone, Default)]
struct MiningProgress {
    phase: String,
    height: u64,
    workers: usize,
    hashes: u64,
    hash_rate: f64,
    elapsed_secs: f64,
    template_ms: f64,
    operations: usize,
    weight: u32,
    target: u32,
    stale_templates: u64,
}

#[derive(Clone)]
struct LatestMinedBlock {
    height: u64,
    created_at: String,
    nonce: u64,
    hash: String,
    subsidy: u64,
    state_burn: u64,
}

static RECENT_NODE_LOGS: OnceLock<Mutex<VecDeque<String>>> = OnceLock::new();
static MINING_DASHBOARD: OnceLock<Mutex<MiningDashboard>> = OnceLock::new();
static INTERACTIVE_MINING: AtomicBool = AtomicBool::new(false);
static DASHBOARD_OUTPUT: Mutex<DashboardOutput> = Mutex::new(DashboardOutput {
    initialized: false,
    last_render: None,
});

struct DashboardOutput {
    initialized: bool,
    last_render: Option<Instant>,
}

fn mining_dashboard_is_interactive() -> bool {
    std::io::stdout().is_terminal() && std::env::var("TERM").is_ok_and(|term| term != "dumb")
}

pub(super) fn start_mining_dashboard() {
    INTERACTIVE_MINING.store(mining_dashboard_is_interactive(), Ordering::Relaxed);
    render_mining_dashboard_now(true);
}

pub(crate) fn log_info(message: impl AsRef<str>) {
    if INTERACTIVE_MINING.load(Ordering::Relaxed) {
        record_node_activity(message.as_ref());
        render_mining_dashboard();
    } else {
        println!("{}", message.as_ref());
    }
}

pub(crate) fn log_node(message: impl AsRef<str>) {
    let message = message.as_ref();
    record_node_activity(message);
    let interactive = INTERACTIVE_MINING.load(Ordering::Relaxed);
    if !interactive || !std::io::stderr().is_terminal() {
        eprintln!("{message}");
    }
    if interactive {
        render_mining_dashboard();
    }
}

fn record_node_activity(message: &str) {
    if let Ok(mut logs) = RECENT_NODE_LOGS
        .get_or_init(|| Mutex::new(VecDeque::new()))
        .lock()
    {
        logs.push_back(message.to_owned());
        while logs.len() > 5 {
            logs.pop_front();
        }
    }
}

fn mark_mining_retry() {
    if let Ok(mut dashboard) = MINING_DASHBOARD
        .get_or_init(|| Mutex::new(MiningDashboard::default()))
        .lock()
    {
        dashboard.progress.phase = "MINING RETRY".into();
    }
    render_mining_dashboard();
}

fn update_mining_progress(progress: MiningProgress) {
    if let Ok(mut dashboard) = MINING_DASHBOARD
        .get_or_init(|| Mutex::new(MiningDashboard::default()))
        .lock()
    {
        dashboard.progress = progress;
    }
    if INTERACTIVE_MINING.load(Ordering::Relaxed) {
        render_mining_dashboard();
    }
}

fn format_hash_rate(rate: f64) -> String {
    if rate >= 1_000_000.0 {
        format!("{:.2} MH/s", rate / 1_000_000.0)
    } else if rate >= 1_000.0 {
        format!("{:.2} kH/s", rate / 1_000.0)
    } else {
        format!("{rate:.2} H/s")
    }
}

// Fixed rows keep status, block history and node activity in the same positions.
// Keep the frame shorter than a standard 80x24 terminal.
fn dashboard_lines(dashboard: &MiningDashboard, recent_logs: &[String]) -> Vec<String> {
    let progress = &dashboard.progress;
    let border = format!("+{}+", "-".repeat(76));
    let mut lines = vec![
        border.clone(),
        format!("|{:^76}|", "XPARQ  /  MINING STATUS"),
        border.clone(),
        format!(
            "  Status {:<20}  Candidate height {}",
            if progress.phase.is_empty() {
                "STARTING"
            } else {
                &progress.phase
            },
            progress.height,
        ),
        format!(
            "  Workers {:<19}  Hash rate {}",
            progress.workers,
            format_hash_rate(progress.hash_rate),
        ),
        format!(
            "  Template {} ops / {} weight / {:.2} ms",
            progress.operations, progress.weight, progress.template_ms,
        ),
        format!(
            "  Search {} hashes / {:.1} s / target bits {}",
            progress.hashes, progress.elapsed_secs, progress.target,
        ),
        format!(
            "  Refreshes {}  /  RandomX {} ~{} MiB",
            progress.stale_templates,
            crate::miner::MINING_MODE,
            crate::miner::estimated_mining_memory_mib(progress.workers),
        ),
        border.clone(),
    ];
    if let Some(latest) = &dashboard.latest {
        lines.push(format!(
            "  Last block #{} / {}",
            latest.height, latest.created_at,
        ));
        lines.push(format!(
            "  Nonce {} / Reward {} XPQ / Burn {} zeno",
            latest.nonce,
            format_xpq(u128::from(latest.subsidy)),
            latest.state_burn,
        ));
        lines.push(format!("  Hash {}", latest.hash));
    } else {
        lines.extend([
            "  Waiting for first local block...".into(),
            String::new(),
            String::new(),
        ]);
    }
    lines.extend([
        format!(
            "  Session blocks {} / Gross subsidy {} XPQ",
            dashboard.blocks,
            format_xpq(dashboard.subsidy),
        ),
        border,
        "  RECENT LOCAL BLOCKS (UTC)             HEIGHT      WEIGHT    OPS".into(),
    ]);
    for index in 0..3 {
        lines.push(
            dashboard
                .recent
                .get(index)
                .map_or_else(String::new, |block| format!("  {block}")),
        );
    }
    lines.push("  RECENT NODE ACTIVITY".into());
    for index in 0..2 {
        lines.push(
            recent_logs
                .get(index)
                .map_or_else(String::new, |log| format!("  {log}")),
        );
    }
    lines.push("  Hash rate is local PoW throughput. Ctrl+C to stop.".into());
    lines
        .into_iter()
        .map(|line| dashboard_text(&line))
        .collect()
}

fn dashboard_text(text: &str) -> String {
    // Peer/error messages must not inject terminal controls, extra rows or wide glyphs.
    let mut chars = text.chars();
    let mut line: String = chars
        .by_ref()
        .take(78)
        .map(|ch| {
            if ch.is_ascii_graphic() || ch == ' ' {
                ch
            } else {
                ' '
            }
        })
        .collect();
    if chars.next().is_some() {
        line.truncate(75);
        line.push_str("...");
    }
    line
}

fn write_dashboard_frame(
    output: &mut impl Write,
    lines: &[String],
    color: bool,
) -> std::io::Result<()> {
    // No line feeds: even a short terminal must never scroll. Autowrap is disabled
    // only for this write and restored before flushing, so narrow windows clip rows.
    write!(output, "\x1b[?7l")?;
    // CUP clamps rows below the viewport. Draw upwards so optional lower sections
    // cannot overwrite the core status rows when the window is short.
    for (index, line) in lines.iter().enumerate().rev() {
        let style = if !color {
            ""
        } else {
            match index {
                0..=2 | 8 | 13 => "\x1b[1;36m",
                3 => "\x1b[1;32m",
                9 => "\x1b[1;33m",
                _ => "",
            }
        };
        let reset = if color { "\x1b[0m" } else { "" };
        write!(output, "\x1b[{};1H\x1b[2K{style}{line}{reset}", index + 1)?;
    }
    // Leave the cursor below the panel for Ctrl+C or a completed mine-block command.
    write!(output, "\x1b[?7h\x1b[{};1H", lines.len() + 1)?;
    output.flush()
}

fn render_mining_dashboard() {
    render_mining_dashboard_now(false);
}

fn render_mining_dashboard_now(force: bool) {
    if !INTERACTIVE_MINING.load(Ordering::Relaxed) {
        return;
    }
    // Serialize snapshots and output together so concurrent logs cannot redraw an
    // older frame after a newer one. Limit redraws when low difficulty mines fast.
    let Ok(mut terminal) = DASHBOARD_OUTPUT.lock() else {
        return;
    };
    if !force
        && terminal
            .last_render
            .is_some_and(|last| last.elapsed() < Duration::from_millis(100))
    {
        return;
    }
    let dashboard = MINING_DASHBOARD
        .get_or_init(|| Mutex::new(MiningDashboard::default()))
        .lock()
        .map(|dashboard| dashboard.clone());
    let Ok(dashboard) = dashboard else {
        return;
    };
    let recent_logs = RECENT_NODE_LOGS
        .get_or_init(|| Mutex::new(VecDeque::new()))
        .lock()
        .map(|logs| logs.iter().rev().take(2).cloned().collect::<Vec<_>>())
        .unwrap_or_default();
    let lines = dashboard_lines(&dashboard, &recent_logs);
    let color = std::env::var_os("NO_COLOR").is_none();
    let mut output = std::io::stdout().lock();
    if !terminal.initialized {
        let _ = write!(output, "\x1b[2J");
        terminal.initialized = true;
    }
    let _ = write_dashboard_frame(&mut output, &lines, color);
    terminal.last_render = Some(Instant::now());
}

fn format_xpq(zeno: u128) -> String {
    let scale = 10_u128.pow(kernel::monetary::coin::DECIMALS.into());
    let amount = format!("{}.{:08}", zeno / scale, zeno % scale);
    amount
        .trim_end_matches('0')
        .trim_end_matches('.')
        .to_owned()
}

fn format_timestamp(time: SystemTime) -> String {
    let Ok(duration) = time.duration_since(UNIX_EPOCH) else {
        return "unknown time".into();
    };
    let seconds = duration.as_secs();
    let days = (seconds / 86_400) as i64;
    let day_seconds = seconds % 86_400;

    // Convert Unix days to a Gregorian date without a platform-specific timezone dependency.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);

    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        day_seconds / 3_600,
        (day_seconds % 3_600) / 60,
        day_seconds % 60
    )
}

// Refresh on each persisted block. Redirected logs remain append-only.
fn print_mined_block(block: &Block, state_burn: u64, created_at: &str) {
    let stdout = std::io::stdout();
    let height = block.height().0;
    let hash = block
        .hash()
        .map(|hash| hex::encode(hash.0))
        .unwrap_or_default();
    let subsidy = block
        .emission()
        .map_or(0, |emission| emission.subsidy.as_zeno());
    let operations = block.operations().len();
    let weight = block.block_weight();
    let interactive = INTERACTIVE_MINING.load(Ordering::Relaxed);
    if !interactive {
        let mut output = stdout.lock();
        let _ = writeln!(
            output,
            "mined height={height} created_at={created_at} nonce={} hash={hash} operations={operations} weight={weight} target_bits={} subsidy_zeno={subsidy} state_burn_zeno={state_burn}",
            block.header.nonce.0,
            block.target_bits(),
        );
        return;
    }

    let Ok(mut dashboard) = MINING_DASHBOARD
        .get_or_init(|| Mutex::new(MiningDashboard::default()))
        .lock()
    else {
        return;
    };
    dashboard.blocks = dashboard.blocks.saturating_add(1);
    dashboard.subsidy = dashboard.subsidy.saturating_add(u128::from(subsidy));
    dashboard.recent.push_front(format!(
        "{created_at:<24}  {height:>12}  {:>10}  {:>5}",
        weight, operations
    ));
    dashboard.recent.truncate(5);
    dashboard.progress.phase = "BLOCK PERSISTED".into();
    dashboard.progress.height = height;
    dashboard.progress.weight = weight;
    dashboard.progress.operations = operations;
    dashboard.progress.target = block.target_bits();
    dashboard.latest = Some(LatestMinedBlock {
        height,
        created_at: created_at.to_owned(),
        nonce: block.header.nonce.0,
        hash,
        subsidy,
        state_burn,
    });
    drop(dashboard);
    render_mining_dashboard();
}

pub(super) fn mine_one_block(path: Option<&str>, miner: &str) -> Result<(), String> {
    let database = database_path(path);
    let miner = parse_program_id(miner)?;
    start_mining_dashboard();
    let workers = configured_mining_workers();
    log_mining_configuration(workers);
    let result = mine_next_block_database(&database, miner, workers);
    render_mining_dashboard_now(true);
    result
}

pub(super) fn select_block_operations(
    ledger: &Ledger,
    miner: ProgramId,
    mempool: &[kernel::operation::BlockOperation],
) -> Result<Vec<kernel::operation::BlockOperation>, String> {
    let mut selected = Vec::new();
    let empty_block = candidate_operation_block(ledger, miner, Vec::new())?;
    let mut block_weight = u64::from(empty_block.block_weight());
    for operation in mempool {
        let operation_weight =
            kernel::crypto::canonical_length(operation).map_err(|error| error.to_string())?;
        let Some(candidate_weight) = block_weight.checked_add(operation_weight) else {
            break;
        };
        if candidate_weight > kernel::block::MAX_BLOCK_SIZE as u64 {
            break;
        }
        block_weight = candidate_weight;
        selected.push(operation.clone());
    }
    Ok(selected)
}

pub(super) fn candidate_operation_block(
    ledger: &Ledger,
    miner: ProgramId,
    operations: Vec<kernel::operation::BlockOperation>,
) -> Result<Block, String> {
    let height = Height(
        ledger
            .tip_height()
            .map_or(0, |height| height.0.saturating_add(1)),
    );
    let previous = ledger.tip_hash().ok_or("canonical genesis is missing")?;
    let difficulty = expected_next_difficulty(&ledger.chain).map_err(|error| error.to_string())?;
    let subsidy = expected_next_emission(ledger, miner, &operations)?;
    let mut block = Block::from_protocol_operations(
        height,
        previous,
        difficulty,
        Nonce(0),
        Some(Emission::new(miner, subsidy)),
        operations,
    )
    .map_err(|error| error.to_string())?;
    block.header.pow_key = kernel::consensus::expected_next_pow_key(&ledger.chain)
        .map_err(|error| error.to_string())?;
    ledger
        .prepare_block_commitments(&mut block)
        .map_err(|error| error.to_string())?;
    Ok(block)
}

pub(super) fn expected_next_emission(
    ledger: &Ledger,
    miner: ProgramId,
    operations: &[kernel::operation::BlockOperation],
) -> Result<Zeno, String> {
    ledger
        .expected_next_emission(miner, operations)
        .map_err(|error| error.to_string())
}
