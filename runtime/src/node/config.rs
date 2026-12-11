use std::net::ToSocketAddrs;

use super::util::*;
use super::*;

impl RunConfig {
    pub(super) fn parse(args: &[String]) -> Result<Self, String> {
        let mut database = PathBuf::from(default_database());
        let mut p2p_listen = default_p2p_listen().to_string();
        let mut rpc_listen = default_rpc_listen().to_string();
        let mut peers = Vec::new();
        let mut miner = None;
        let mut public_addr = None;
        let mut nat_traversal = false;
        let mut chain_minimums = super::chain_minimums::ChainMinimums::default();
        let mut index = 0;
        while index < args.len() {
            match args[index].as_str() {
                "--data" => {
                    index += 1;
                    database = PathBuf::from(args.get(index).ok_or("missing value for --data")?);
                }
                "--p2p" => {
                    index += 1;
                    p2p_listen = args.get(index).ok_or("missing value for --p2p")?.clone();
                }
                "--rpc" => {
                    index += 1;
                    rpc_listen = args.get(index).ok_or("missing value for --rpc")?.clone();
                }
                "--peer" => {
                    index += 1;
                    peers.push(args.get(index).ok_or("missing value for --peer")?.clone());
                }
                "--miner" => {
                    index += 1;
                    miner = Some(parse_program_id(
                        args.get(index).ok_or("missing value for --miner")?,
                    )?);
                }
                "--public-addr" => {
                    index += 1;
                    public_addr = Some(
                        args.get(index)
                            .ok_or("missing value for --public-addr")?
                            .parse()
                            .map_err(|_| "invalid --public-addr endpoint")?,
                    );
                }
                "--minimum-chain-work" => {
                    index += 1;
                    chain_minimums.work = super::chain_minimums::parse_work(
                        args.get(index)
                            .ok_or("missing value for --minimum-chain-work")?,
                    )?;
                }
                "--minimum-chain-weight" => {
                    index += 1;
                    let value = args
                        .get(index)
                        .ok_or("missing value for --minimum-chain-weight")?;
                    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                        return Err("--minimum-chain-weight must be an unsigned decimal u64".into());
                    }
                    chain_minimums.weight = value
                        .parse::<u64>()
                        .map_err(|_| "--minimum-chain-weight exceeds u64")?;
                }
                "--nat-traversal" => nat_traversal = true,
                option => return Err(format!("unknown xparq run option `{option}`")),
            }
            index += 1;
        }
        Ok(Self {
            database,
            p2p_listen,
            rpc_listen,
            peers,
            miner,
            public_addr,
            nat_traversal,
            chain_minimums,
        })
    }
}

pub(super) fn configure_public_address(config: &RunConfig) -> Result<(), String> {
    if config.public_addr.is_some() && config.nat_traversal {
        return Err("use either --public-addr or --nat-traversal, not both".into());
    }
    if let Some(address) = config.public_addr.clone() {
        if !address.is_admissible() {
            return Err(
                "--public-addr must be a public IP or DNS hostname with a non-zero port".into(),
            );
        }
        set_advertised_peer(Some(address.clone()))?;
        if matches!(address, PeerAddress::Dns { .. }) {
            thread::spawn(move || {
                loop {
                    match address.to_string().to_socket_addrs() {
                        Ok(addresses) => {
                            let public: Vec<_> = addresses
                                .filter(is_admissible_discovered_peer)
                                .take(MAX_DISCOVERED_PEERS)
                                .collect();
                            if let Err(error) = replace_advertised_dns_ips(&address, &public) {
                                crate::node::log_node(format!(
                                    "node: refresh DDNS advertisement: {error}"
                                ));
                            }
                        }
                        Err(error) => {
                            // Do not continue announcing potentially obsolete IP fallbacks.
                            let _ = replace_advertised_dns_ips(&address, &[]);
                            crate::node::log_node(format!(
                                "node: resolve advertised DDNS endpoint: {error}"
                            ));
                        }
                    }
                    thread::sleep(Duration::from_secs(60));
                }
            });
        }
    }
    if !config.nat_traversal {
        return Ok(());
    }
    let listener: SocketAddr = config
        .p2p_listen
        .parse()
        .map_err(|_| "--nat-traversal requires a numeric P2P listen address")?;
    let mapping = crate::nat::map_tcp_listener(listener, DEFAULT_NAT_LEASE)?;
    if !is_admissible_discovered_peer(&mapping.public_addr) {
        return Err("NAT gateway returned a non-public address".into());
    }
    set_advertised_peer(Some(mapping.public_addr.into()))?;
    crate::node::log_info(format!(
        "nat: mapped public_addr={} lease_secs={}",
        mapping.public_addr,
        mapping.lease.as_secs()
    ));
    thread::spawn(move || {
        loop {
            thread::sleep(mapping.lease / 2);
            match crate::nat::map_tcp_listener(listener, DEFAULT_NAT_LEASE) {
                Ok(refreshed) if is_admissible_discovered_peer(&refreshed.public_addr) => {
                    if let Err(error) = set_advertised_peer(Some(refreshed.public_addr.into())) {
                        crate::node::log_node(format!("node: update NAT public address: {error}"));
                    }
                }
                Ok(_) => crate::node::log_node("node: NAT refresh returned a non-public address"),
                Err(error) => {
                    crate::node::log_node(format!("node: NAT mapping refresh failed: {error}"))
                }
            }
        }
    });
    Ok(())
}

pub(super) struct PublicAdvertisement {
    endpoint: PeerAddress,
    resolved: Vec<SocketAddr>,
}

impl PublicAdvertisement {
    fn replace_resolved(&mut self, addresses: &[SocketAddr]) {
        self.resolved = addresses
            .iter()
            .copied()
            .filter(is_admissible_discovered_peer)
            .take(MAX_DISCOVERED_PEERS - 1)
            .collect();
        self.resolved.sort();
        self.resolved.dedup();
    }

    fn addresses(&self) -> Vec<String> {
        let mut addresses = vec![self.endpoint.to_string()];
        if matches!(self.endpoint, PeerAddress::Dns { .. }) {
            addresses.extend(self.resolved.iter().map(ToString::to_string));
        }
        addresses
    }
}

pub(super) fn set_advertised_peer(address: Option<PeerAddress>) -> Result<(), String> {
    *ADVERTISED_PEER
        .get_or_init(|| RwLock::new(None))
        .write()
        .map_err(|_| "advertised peer lock is poisoned")? =
        address.map(|endpoint| PublicAdvertisement {
            endpoint,
            resolved: Vec::new(),
        });
    Ok(())
}

fn replace_advertised_dns_ips(
    endpoint: &PeerAddress,
    addresses: &[SocketAddr],
) -> Result<(), String> {
    let mut advertisement = ADVERTISED_PEER
        .get_or_init(|| RwLock::new(None))
        .write()
        .map_err(|_| "advertised peer lock is poisoned")?;
    if let Some(current) = advertisement.as_mut() {
        if current.endpoint == *endpoint {
            current.replace_resolved(addresses);
        }
    }
    Ok(())
}

pub(super) fn advertised_peer_addresses() -> Result<Vec<String>, String> {
    let advertisement = ADVERTISED_PEER
        .get_or_init(|| RwLock::new(None))
        .read()
        .map_err(|_| "advertised peer lock is poisoned")?;
    Ok(advertisement
        .as_ref()
        .map_or_else(Vec::new, PublicAdvertisement::addresses))
}

pub(super) fn print_network_info() -> Result<(), String> {
    println!("genesis: {}", hex::encode(EXPECTED_GENESIS_HASH.0));
    println!(
        "chain_spec: {}",
        hex::encode(chain_spec_hash().map_err(|error| error.to_string())?.0)
    );
    println!("p2p_protocol: {P2P_PROTOCOL_VERSION}");
    println!("pow: {}", kernel::consensus::POW_ALGORITHM);
    println!("mining_mode: {}", crate::miner::MINING_MODE);
    println!("verification_mode: light");
    println!("difficulty: {}", kernel::consensus::DIFFICULTY_ALGORITHM);
    Ok(())
}

pub(super) fn print_help() {
    println!(
        "xparq run [--data PATH] [--p2p ADDRESS] [--rpc ADDRESS] [--peer ADDRESS]... [--miner PROGRAM_ID] [--minimum-chain-work HEX] [--minimum-chain-weight DECIMAL] [--public-addr ADDRESS | --nat-traversal]\nxparq network [data-dir] [listen-address] [peer-address...]\nxparq rpc [data-dir] [listen-address]\nxparq p2p-listen [data-dir] [listen-address]\nxparq peer [data-dir] <peer-address>\nxparq info\nxparq peers [data-dir]\nxparq check [data-dir]\nxparq program-account [data-dir] <program-id>\nxparq mempool [data-dir]\nxparq mine-block [data-dir] <miner-program-id>\nxparq submit-transaction [data-dir] <transaction-hex>\nxparq submit-deploy [data-dir] <authorized-deploy-hex>\nxparq submit-block [data-dir] <block-hex>\nxparq send --to PROGRAM_ID --amount XPQ [--wallet PATH] [--rpc ADDRESS] [--offline]\nxparq scan addr <PROGRAM_ID> [--rpc ADDRESS]\nxparq scan hash <TRANSACTION_HASH> [--rpc ADDRESS]\nxparq wallet <wallet-command> [wallet-options]\nxparq new | restore | program-id | balance | history | utxos | consolidate | program-*\nxparq version\n\nSet XPARQ_RPC_LISTEN to override the default RPC listener; --rpc takes precedence. Set XPARQ_RPC to override the default wallet RPC. Set XPARQ_MINING_THREADS to choose 1-8 CPU mining workers. Mining always uses RandomX fast mode with a shared 2080 MiB dataset plus a 256 MiB cache. Each mining worker adds a 2 MiB scratchpad; node memory is additional. Block verification, synchronization and replay automatically use light mode with a shared 256 MiB cache. There is no mining mode setting or fallback to light mining."
    );
}

pub(super) fn database_path(path: Option<&str>) -> PathBuf {
    PathBuf::from(path.unwrap_or(default_database()))
}

#[cfg(feature = "mainnet")]
pub(super) fn default_p2p_listen() -> &'static str {
    "0.0.0.0:6677"
}

pub(super) fn default_rpc_listen() -> &'static str {
    static RPC_LISTEN: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    RPC_LISTEN
        .get_or_init(|| {
            std::env::var("XPARQ_RPC_LISTEN")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| {
                    if cfg!(feature = "devnet") {
                        "127.0.0.1:26666".into()
                    } else if cfg!(feature = "testnet") {
                        "127.0.0.1:16666".into()
                    } else {
                        "127.0.0.1:6666".into()
                    }
                })
        })
        .as_str()
}
#[cfg(feature = "testnet")]
pub(super) fn default_p2p_listen() -> &'static str {
    "0.0.0.0:16677"
}
#[cfg(feature = "devnet")]
pub(super) fn default_p2p_listen() -> &'static str {
    "0.0.0.0:26677"
}

#[cfg(feature = "mainnet")]
pub(super) fn default_database() -> &'static str {
    "./data/mainnet"
}
#[cfg(feature = "testnet")]
pub(super) fn default_database() -> &'static str {
    "./data/testnet"
}
#[cfg(feature = "devnet")]
pub(super) fn default_database() -> &'static str {
    "./data/devnet"
}

#[cfg(test)]
mod ddns_tests {
    use super::*;

    #[test]
    fn public_addr_accepts_ddns_and_preserves_ipv6_literals() {
        for endpoint in ["xparqnode.duckdns.org:6677", "[2606:4700::1111]:6677"] {
            let config = RunConfig::parse(&["--public-addr".into(), endpoint.into()]).unwrap();
            let address = config.public_addr.unwrap();
            assert_eq!(address.to_string(), endpoint);
            assert!(address.is_admissible());
        }
    }

    #[test]
    fn refresh_replaces_old_ipv6_and_keeps_hostname() {
        let mut advertisement = PublicAdvertisement {
            endpoint: "xparqnode.duckdns.org:6677".parse().unwrap(),
            resolved: Vec::new(),
        };
        advertisement.replace_resolved(&["[2606:4700::1111]:6677".parse().unwrap()]);
        advertisement.replace_resolved(&[
            "[2606:4700::1001]:6677".parse().unwrap(),
            "[::1]:6677".parse().unwrap(),
            "[2606:4700::1001]:6677".parse().unwrap(),
        ]);
        assert_eq!(
            advertisement.addresses(),
            ["xparqnode.duckdns.org:6677", "[2606:4700::1001]:6677"]
        );
        advertisement.replace_resolved(&[]);
        assert_eq!(advertisement.addresses(), ["xparqnode.duckdns.org:6677"]);
    }
}

#[cfg(test)]
mod chain_minimums_tests {
    use super::*;

    #[test]
    fn command_line_parses_floors_and_rejects_missing_invalid_and_overflow_values() {
        let config = RunConfig::parse(&[]).unwrap();
        assert_eq!(
            config.chain_minimums,
            super::super::chain_minimums::ChainMinimums::default()
        );
        let config = RunConfig::parse(&[
            "--minimum-chain-work".into(),
            "0x10000000000000000".into(),
            "--minimum-chain-weight".into(),
            "18446744073709551615".into(),
        ])
        .unwrap();
        assert_eq!(config.chain_minimums.work, Work::pow2(64));
        assert_eq!(config.chain_minimums.weight, u64::MAX);
        for flag in ["--minimum-chain-work", "--minimum-chain-weight"] {
            assert!(RunConfig::parse(&[flag.into()]).is_err());
        }
        for value in ["-1", "+1", "bad", "18446744073709551616", ""] {
            assert!(RunConfig::parse(&["--minimum-chain-weight".into(), value.into()]).is_err());
        }
        assert!(RunConfig::parse(&["--minimum-chain-work".into(), "f".repeat(129)]).is_err());
    }
}
