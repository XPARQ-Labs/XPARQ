//! Exercise the real CLI and persistent consensus identity after the PoW change.
use std::{
    fs,
    path::Path,
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};

use redb::{ReadableDatabase, TableDefinition};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xparq"))
        .args(args)
        .env_remove("XPARQ_RANDOMX_MODE")
        .env("XPARQ_MINING_THREADS", "2")
        .output()
        .unwrap()
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[ignore = "exercises fast-only CLI mining with the standard shared dataset (about 2.3 GiB)"]
fn randomx_cli_mines_restarts_and_preserves_a_rejected_legacy_database() {
    let directory = std::env::temp_dir().join(format!(
        "xparq-randomx-migration-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let database = directory.to_str().unwrap();
    let info = run(&["info"]);
    assert_success(&info);
    assert!(String::from_utf8_lossy(&info.stdout).contains("pow: xparq-randomx-v1"));

    let miner = "03".repeat(32);
    // A stale setting from older releases cannot enable light-mode mining.
    let mined = Command::new(env!("CARGO_BIN_EXE_xparq"))
        .args(["mine-block", database, &miner])
        .env("XPARQ_RANDOMX_MODE", "light")
        .env("XPARQ_MINING_THREADS", "2")
        .output()
        .unwrap();
    assert_success(&mined);
    assert!(String::from_utf8_lossy(&mined.stdout).contains("mined height=1"));
    assert!(String::from_utf8_lossy(&mined.stderr).contains("randomx_mode=fast"));
    assert_success(&run(&["check", database, "--full"]));
    let default_mined = run(&["mine-block", database, &miner]);
    assert_success(&default_mined);
    assert!(String::from_utf8_lossy(&default_mined.stderr).contains("randomx_mode=fast"));
    assert_success(&run(&["check", database, "--full"]));

    const METADATA: TableDefinition<&str, &[u8]> = TableDefinition::new("metadata");
    // Frozen chain-spec 9 identity before the RandomX migration. An operator's
    // existing directory must be rejected, never relabeled as the new network.
    const LEGACY_ID: [u8; 32] = [
        246, 14, 8, 104, 109, 185, 209, 71, 165, 84, 243, 57, 16, 175, 10, 16, 73, 12, 169, 34,
        255, 98, 6, 214, 219, 7, 154, 79, 129, 235, 209, 75,
    ];
    {
        let db = redb::Database::open(directory.join("xparq.redb")).unwrap();
        let write = db.begin_write().unwrap();
        write
            .open_table(METADATA)
            .unwrap()
            .insert("chain_spec_hash", LEGACY_ID.as_slice())
            .unwrap();
        write.commit().unwrap();
    }
    let rejected = run(&["check", database, "--full"]);
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("chain specification does not match")
    );
    {
        let db = redb::Database::open(directory.join("xparq.redb")).unwrap();
        let read = db.begin_read().unwrap();
        let metadata = read.open_table(METADATA).unwrap();
        assert_eq!(
            metadata.get("chain_spec_hash").unwrap().unwrap().value(),
            LEGACY_ID
        );
    }
    assert!(Path::new(database).join("xparq.redb").is_file());
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn legacy_mining_mode_setting_cannot_change_fast_mining_or_light_verification() {
    for obsolete_value in ["light", "fast", "invalid"] {
        let output = Command::new(env!("CARGO_BIN_EXE_xparq"))
            .arg("info")
            .env("XPARQ_RANDOMX_MODE", obsolete_value)
            .output()
            .unwrap();
        assert_success(&output);
        let info = String::from_utf8_lossy(&output.stdout);
        assert!(info.contains("mining_mode: fast"));
        assert!(info.contains("verification_mode: light"));
    }
}
