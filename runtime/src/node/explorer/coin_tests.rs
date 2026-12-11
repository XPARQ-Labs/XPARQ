use super::*;
use kernel::{
    ledger::{CoinRecord, LedgerState, utxo::CoinUtxo},
    monetary::{
        asset::{AssetContract, AssetRecord, AssetShare, Metadata, Share, Unit},
        coin::CoinShare,
    },
    program::ProgramRegistry,
};
use std::collections::BTreeMap;

#[test]
fn asset_account_cursor_round_trips_decimal_share_boundaries_and_rejects_invalid_text() {
    for asset in [
        AssetContract::from_bytes([0; 32]),
        AssetContract::from_bytes([0xff; 32]),
    ] {
        for sequence in [0, 1, 9, 10, u64::MAX] {
            let share = Share::from_sequence(sequence);
            let cursor = format!("{asset}{share}");
            assert_eq!(parse_asset_account_cursor(&cursor).unwrap(), (asset, share));
        }
    }
    let asset = AssetContract::from_bytes([0xab; 32]);
    assert_eq!(
        parse_asset_account_cursor(&format!("{}1", asset.to_string().to_uppercase())).unwrap(),
        (asset, Share::new(1))
    );
    for suffix in [
        "",
        "00",
        "01",
        "+1",
        "-1",
        " 1",
        "1 ",
        "0x1",
        "a",
        "١",
        "18446744073709551616",
        "999999999999999999999",
    ] {
        assert!(
            parse_asset_account_cursor(&format!("{asset}{suffix}")).is_err(),
            "accepted suffix {suffix:?}"
        );
    }
    for prefix in ["ab".repeat(31), "gg".repeat(32), "é".repeat(32)] {
        assert!(parse_asset_account_cursor(&format!("{prefix}1")).is_err());
    }
    assert!(parse_asset_account_cursor(&"ab".repeat(64)).is_err());
}

#[test]
fn asset_account_cursors_resume_pages_across_assets_and_large_numeric_share_ids() {
    let owner = Owner::Program(ProgramId([19; 32]));
    let foreign_owner = Owner::Program(ProgramId([20; 32]));
    let mut records = BTreeMap::new();
    for nonce in [1, 2] {
        let metadata = Metadata::new(
            format!("Cursor {nonce}"),
            Unit::from_units(10),
            owner,
            owner,
        )
        .unwrap();
        let asset = AssetContract::derive(&metadata, nonce).unwrap();
        records.insert(
            asset,
            AssetRecord {
                metadata,
                supply: Unit::from_units(2),
                total_minted: Unit::from_units(2),
                total_burned: Unit::ZERO,
                mint_nonce: 0,
            },
        );
    }
    let assets: Vec<_> = records.keys().copied().collect();
    let shares = BTreeMap::from([
        (
            Share::new(2),
            AssetShare::new(assets[0], Unit::from_units(1), owner),
        ),
        (
            Share::new(u64::MAX - 1),
            AssetShare::new(assets[0], Unit::from_units(1), owner),
        ),
        (
            Share::new(1),
            AssetShare::new(assets[1], Unit::from_units(1), owner),
        ),
        (
            Share::new(3),
            AssetShare::new(assets[1], Unit::from_units(1), foreign_owner),
        ),
    ]);
    // Detached read-only fixture; the counter still covers every allocated ID.
    let state: kernel::ledger::utxo::AssetState =
        borsh::from_slice(&borsh::to_vec(&(records, shares, u64::MAX)).unwrap()).unwrap();
    let mut after = None;
    let mut actual = Vec::new();
    loop {
        let (page, cursor) = state.asset_share_page_by_owner(owner, after, 1);
        assert_eq!(page.len(), 1);
        actual.push((page[0].0, page[0].1));
        let Some((asset, share)) = cursor else { break };
        // Match the account endpoint's asset-hash + decimal-share cursor format.
        let parsed = parse_asset_account_cursor(&format!("{asset}{share}")).unwrap();
        assert_eq!(Some(parsed), actual.last().copied());
        assert_ne!(Some(parsed), after);
        after = Some(parsed);
        assert!(actual.len() < 3);
    }
    assert_eq!(
        actual,
        vec![
            (assets[0], Share::new(2)),
            (assets[0], Share::new(u64::MAX - 1)),
            (assets[1], Share::new(1))
        ]
    );
}

#[test]
fn registration_explorer_records_preserve_precision_and_canonical_asset_identity() {
    use kernel::program::system::asset_program::{opcode::AssetOpcode, type_::Register};

    let mnemonic = wallet::encode_bip39_mnemonic(&[24; 16]).unwrap();
    let signer =
        wallet::account_wallet_from_bip39_mnemonic(&mnemonic, kernel::crypto::Signature::MlDsa44)
            .unwrap();
    let owner = Owner::Program(signer.program_id);
    let ledger = Ledger::new();
    let mut asset_ids = BTreeSet::new();
    for decimals in [0, 2, 19] {
        let register = Register {
            name: "PRECISION".into(),
            decimals,
            max_supply: Unit::from_units(u64::MAX),
            initial_mint: Unit::from_units(12345),
            mint_authority: owner,
            nonce: 7,
        };
        let metadata = Metadata::with_decimals(
            register.name.clone(),
            register.max_supply,
            owner,
            owner,
            decimals,
        )
        .unwrap();
        let asset = AssetContract::derive(&metadata, register.nonce).unwrap();
        let call = kernel::program::system::monetary::asset_call(AssetOpcode::Register, &register)
            .unwrap();
        let payment = kernel::program::CoinTransition::coin(
            signer.program_id,
            vec![CoinShare::from_sequence(25)],
            vec![CoinOutput::new(signer.program_id, Zeno::ONE)],
        )
        .unwrap();
        let transaction = signer.sign_program_call(call, payment).unwrap();
        let activity = program_activity_response(&ledger, &transaction, signer.program_id);
        assert_eq!(activity["asset"], asset.to_string());
        assert_eq!(activity["decimals"], decimals);
        assert_eq!(activity["amount"], "12345");
        let transaction = program_transaction_response(&ledger, &transaction, None);
        assert_eq!(transaction["asset_instruction"]["decimals"], decimals);
        assert_eq!(transaction["asset_instruction"]["initial_mint"], "12345");
        assert!(asset_ids.insert(asset));
    }
}

#[test]
fn coin_pages_are_independent_of_large_asset_inventories() {
    let program = ProgramId([17; 32]);
    let owner = Owner::Program(program);
    let coins: BTreeMap<_, _> = (0..1001u64)
        .map(|i| {
            (
                CoinShare::from_sequence(i + 1),
                CoinUtxo {
                    amount: Zeno::ONE,
                    owner,
                },
            )
        })
        .collect();
    let mut records = BTreeMap::new();
    let mut shares = BTreeMap::new();
    for i in 0..7000u64 {
        let metadata =
            Metadata::new(format!("Asset {i}"), Unit::from_units(1), owner, owner).unwrap();
        let asset = AssetContract::derive(&metadata, i).unwrap();
        records.insert(
            asset,
            AssetRecord {
                metadata,
                supply: Unit::from_units(1),
                total_minted: Unit::from_units(1),
                total_burned: Unit::ZERO,
                mint_nonce: 0,
            },
        );
        shares.insert(
            Share::from_sequence(i + 1),
            AssetShare::new(asset, Unit::from_units(1), owner),
        );
    }
    // Decode detached state for a read-only response fixture; never install it
    // in a live ledger or bypass block admission.
    let decode = |records: &BTreeMap<AssetContract, AssetRecord>,
                  shares: &BTreeMap<Share, AssetShare>| {
        LedgerState::try_from_slice(
            &borsh::to_vec(&(
                (&coins, Zeno::from_zeno(1001), 1002u64),
                CoinRecord {
                    total_mined: Zeno::from_zeno(1001),
                    total_burned: Zeno::ZERO,
                },
                ProgramRegistry::default(),
                (
                    records,
                    shares,
                    if shares.is_empty() { 1u64 } else { 7001u64 },
                ),
            ))
            .unwrap(),
        )
        .unwrap()
    };
    let state = decode(&records, &shares);
    let empty_assets = decode(&BTreeMap::new(), &BTreeMap::new());
    let inventory: Vec<_> = state.extensions().assets.shares_by_owner(owner)
        .map(|(id, share)| serde_json::json!({
            "id": id.to_string(), "asset": share.asset.to_string(), "amount": share.amount.to_string()
        })).collect();
    assert_eq!(inventory.len(), 7000);
    assert!(serde_json::to_vec(&inventory).unwrap().len() > 700_000);

    let page = coin_account_response(&state, Some(Height(10)), &[], program, 0, None).unwrap();
    assert_eq!(
        page,
        coin_account_response(&empty_assets, Some(Height(10)), &[], program, 0, None).unwrap()
    );
    assert!(page.get("asset_shares").is_none());
    assert!(page.get("program_assets").is_none());
    assert!(serde_json::to_vec(&page).unwrap().len() < 1024 * 1024 - 1024);
    assert_eq!(page["total"], 1001);
    assert_eq!(page["next_height"], 11);
    assert_eq!(page["utxos"].as_array().unwrap().len(), 1000);
    let cursor = page["next_utxo_cursor"].as_str().unwrap().parse().unwrap();
    let last =
        coin_account_response(&state, Some(Height(10)), &[], program, 0, Some(cursor)).unwrap();
    assert_eq!(last["utxos"].as_array().unwrap().len(), 1);
    assert_eq!(
        last["utxos"][0]["id"],
        coins.last_key_value().unwrap().0.to_string()
    );
    assert_eq!(last["utxo_snapshot"], page["utxo_snapshot"]);
    assert!(last["next_utxo_cursor"].is_null());
    assert_eq!(
        last,
        coin_account_response(&state, Some(Height(10)), &[], program, 1000, None).unwrap()
    );
}

#[test]
fn coin_rpc_routes_preserve_legacy_account_fields_and_validate_queries() {
    use super::super::rpc::handle_rpc_connection;
    let database = std::env::temp_dir().join(format!(
        "xparq-coin-rpc-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let program = ProgramId([17; 32]).to_string();
    let get = |route: String| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        write!(client, "GET {route} HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let result = handle_rpc_connection(&database, &mut server);
        drop(server);
        result?;
        let mut bytes = Vec::new();
        client.read_to_end(&mut bytes).unwrap();
        let start = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        Ok::<serde_json::Value, String>(serde_json::from_slice(&bytes[start..]).unwrap())
    };
    let coin = get(format!("/program/coins/{program}")).unwrap();
    let status = get("/status".to_string()).unwrap();
    assert_eq!(status["max_live_supply"], 10_000_000_000_000_000_u64);
    assert_eq!(status["total_mined"], 0);
    assert_eq!(status["total_burned"], 0);
    assert_eq!(status["supply"], 0);
    let mut legacy = get(format!("/program/account/{program}")).unwrap();
    assert!(
        legacy
            .as_object_mut()
            .unwrap()
            .remove("asset_shares")
            .unwrap()
            .is_array()
    );
    assert!(
        legacy
            .as_object_mut()
            .unwrap()
            .remove("program_assets")
            .unwrap()
            .is_array()
    );
    assert!(
        legacy
            .as_object_mut()
            .unwrap()
            .remove("next_asset_cursor")
            .unwrap()
            .is_null()
    );
    assert_eq!(coin, legacy);
    for query in [
        "utxo_offset=0".to_string(),
        format!("utxo_after={}", "0".to_string()),
    ] {
        assert_eq!(
            coin,
            get(format!("/program/coins/{program}?{query}")).unwrap()
        );
    }
    for route in [
        "/program/coins/bad".to_string(),
        format!("/program/coins/{program}?utxo_after=bad"),
        format!("/program/coins/{program}?utxo_offset=-1"),
        format!(
            "/program/coins/{program}?utxo_offset=0&utxo_after={}",
            "0".to_string()
        ),
    ] {
        assert!(get(route).is_err());
    }
    fs::remove_dir_all(database).unwrap();
}
