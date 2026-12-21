use clap::Parser;
use num_bigint::BigUint;
use std::collections::BTreeMap;
use std::sync::Arc;

use dvpn_node::{Config, Server, TokenRate};
use dvpn_pqc::NodeIdentity;
use dvpn_voucher::{NATIVE_DVPN_ADDRESS, format_address, parse_address_hex};
use dvpn_wireguard::{Backend, CliExecBackend, MockBackend};

#[derive(Parser, Debug)]
#[command(name = "dvpn-node", about = "Avalanche L1 dVPN Node Daemon")]
struct Args {
    /// Control-plane HTTP listen address
    #[arg(long, default_value = ":8443")]
    listen: String,
    /// Avalanche L1 chain ID
    #[arg(long, default_value_t = 42661)]
    chain_id: u64,
    /// Settlement.sol address
    #[arg(long, default_value = "0x0000000000000000000000000000000000000001")]
    settlement: String,
    /// Provider operator EVM address
    #[arg(long, default_value = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8")]
    operator: String,
    /// ICTT USDC ERC-20 address on L1
    #[arg(long, default_value = "0x5FbDB2315678afecb367f032d93F642f64180aa3")]
    usdc: String,
    /// Node role: ENTRY, MIDDLE, EXIT, ALL
    #[arg(long, default_value = "EXIT")]
    role: String,
    /// ISO-3166 alpha-2 country code
    #[arg(long, default_value = "SG")]
    country: String,
    /// Autonomous System Number
    #[arg(long, default_value_t = 13335)]
    asn: u32,
    /// WireGuard network interface
    #[arg(long, default_value = "wg0")]
    wg_iface: String,
    /// Public WireGuard UDP endpoint
    #[arg(long, default_value = "127.0.0.1:51820")]
    wg_endpoint: String,
    /// Egress network interface used in generated nftables ruleset
    #[arg(long, default_value = "eth0")]
    egress_iface: String,
    /// VPN client subnet used in generated nftables ruleset
    #[arg(long, default_value = "10.66.0.0/16")]
    wg_subnet: String,
    /// Optional comma-separated destination CIDR allowlist for restricted exit nodes
    #[arg(long, value_delimiter = ',')]
    egress_allow_cidr: Vec<String>,
    /// Optional comma-separated destination CIDR blocklist for exit nodes
    #[arg(long, value_delimiter = ',')]
    egress_block_cidr: Vec<String>,
    /// Optional file with allowed exit domains (one per line) for signed Merkle policy attestation
    #[arg(long)]
    policy_domains_file: Option<String>,
    /// Directory for persisted ML-DSA-65 identity & WireGuard keys
    #[arg(long, default_value = "dvpn-node-data")]
    keys_dir: String,
    /// Kernel WireGuard UDP listen port (used with --mock-wg=false)
    #[arg(long, default_value_t = 51820)]
    wg_listen_port: u16,
    /// Kernel WireGuard interface gateway address/prefix (used with --mock-wg=false)
    #[arg(long, default_value = "10.66.0.1/16")]
    wg_address: String,
    /// Use in-memory WireGuard backend (set false on Linux root VPS)
    #[arg(long, num_args = 0..=1, default_missing_value = "true", default_value_t = true, action = clap::ArgAction::Set)]
    mock_wg: bool,
    /// Reject voucher usage when PSK has not been rekeyed within this many seconds (0 = off)
    #[arg(long, default_value_t = 300)]
    max_psk_age: u64,
    /// Bearer token protecting GET /v1/batches (or env DVPN_BATCHES_TOKEN); endpoint locked if unset
    #[arg(long)]
    batches_token: Option<String>,
    /// Print egress anti-abuse nftables rules and exit
    #[arg(long, num_args = 0..=1, default_missing_value = "true", default_value_t = false, action = clap::ArgAction::Set)]
    print_nftables: bool,
    /// UDP port for discard/chaff sink (0 = disabled; chaff is still metered)
    #[arg(long, default_value_t = 0)]
    chaff_port: u16,
    /// Initialize/reload persisted node keys, print identity JSON and exit
    #[arg(long, num_args = 0..=1, default_missing_value = "true", default_value_t = false, action = clap::ArgAction::Set)]
    init_keys: bool,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();

    if args.print_nftables {
        match dvpn_firewall::render_exit_nftables_policy(
            &args.wg_iface,
            &args.egress_iface,
            &args.wg_subnet,
            &args.egress_allow_cidr,
            &args.egress_block_cidr,
        ) {
            Ok(rules) => print!("{rules}"),
            Err(e) => {
                eprintln!("invalid egress policy: {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    if args.init_keys {
        match dvpn_node::keys::load_or_create_node_keys(&args.keys_dir) {
            Ok(keys) => {
                let out = serde_json::json!({
                    "keys_dir": args.keys_dir,
                    "pq_identity_hash": format!("0x{}", hex::encode(keys.identity.identity_hash())),
                    "wg_public_key": keys.wg_public_key,
                });
                println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
            }
            Err(e) => {
                eprintln!("load/create node keys in {}: {e}", args.keys_dir);
                std::process::exit(1);
            }
        }
        return;
    }

    let settlement_addr = match parse_address_hex(&args.settlement) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("invalid --settlement: {e}");
            std::process::exit(1);
        }
    };
    let operator_addr = match parse_address_hex(&args.operator) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("invalid --operator: {e}");
            std::process::exit(1);
        }
    };
    let usdc_addr = match parse_address_hex(&args.usdc) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("invalid --usdc: {e}");
            std::process::exit(1);
        }
    };

    let keys = match dvpn_node::keys::load_or_create_node_keys(&args.keys_dir) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("load/create node keys in {}: {e}", args.keys_dir);
            std::process::exit(1);
        }
    };
    let id: NodeIdentity = keys.identity.clone();
    let wg_pub = keys.wg_public_key.clone();

    let backend: Arc<dyn Backend> = if args.mock_wg {
        Arc::new(MockBackend::new())
    } else {
        let cli_backend = CliExecBackend::new();
        if let Err(e) = cli_backend.configure_interface(
            &args.wg_iface,
            &keys.wg_private_key,
            args.wg_listen_port,
            &args.wg_address,
        ) {
            eprintln!(
                "configure WireGuard interface {} failed: {e}",
                args.wg_iface
            );
            std::process::exit(1);
        }
        Arc::new(cli_backend)
    };

    let mut rates = BTreeMap::new();
    rates.insert(
        NATIVE_DVPN_ADDRESS,
        TokenRate {
            symbol: "DVPN".to_string(),
            token_address: format_address(&NATIVE_DVPN_ADDRESS),
            decimals: 18,
            price_per_gb: BigUint::from(50_000_000_000_000_000u64), // 0.05 DVPN / GiB
            min_escrow: BigUint::from(100_000_000_000_000_000u64),
        },
    );
    rates.insert(
        usdc_addr,
        TokenRate {
            symbol: "USDC".to_string(),
            token_address: format_address(&usdc_addr),
            decimals: 6,
            price_per_gb: BigUint::from(100_000u64), // $0.10 USDC / GiB
            min_escrow: BigUint::from(250_000u64),   // $0.25 USDC min
        },
    );

    let mut srv = Server::new(
        Config {
            chain_id: args.chain_id,
            settlement_addr,
            operator_addr,
            role: args.role.clone(),
            country_code: args.country.clone(),
            asn: args.asn,
            wg_iface: args.wg_iface.clone(),
            wg_endpoint: args.wg_endpoint.clone(),
            wg_pub_key: wg_pub,
            dns: String::new(),
            rates,
            allow_tolerance_b: 0,
            max_psk_age_sec: args.max_psk_age,
            batches_token: args
                .batches_token
                .clone()
                .or_else(|| std::env::var("DVPN_BATCHES_TOKEN").ok()),
        },
        id,
        backend,
    );

    if let Some(path) = &args.policy_domains_file {
        let content = match std::fs::read_to_string(path) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("read --policy-domains-file {path}: {e}");
                std::process::exit(1);
            }
        };
        let domains: Vec<String> = content
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(str::to_string)
            .collect();
        if let Err(e) = srv.set_policy_domains(Some(&domains)) {
            eprintln!("invalid policy domains file {path}: {e}");
            std::process::exit(1);
        }
    }

    let id_hash = srv.identity().identity_hash();
    eprintln!(
        "avax-l1-dvpn node starting on {} (role={} country={} asn={} mockWG={} keysDir={})",
        args.listen, args.role, args.country, args.asn, args.mock_wg, args.keys_dir
    );
    eprintln!(
        "operator={} pqSuite={} pqIdentityHash=0x{}",
        format_address(&operator_addr),
        dvpn_pqc::SUITE_HYBRID_X25519_MLKEM768,
        hex::encode(id_hash)
    );
    eprintln!(
        "payment rails enabled: DVPN (native) + USDC ({})",
        format_address(&usdc_addr)
    );

    let listen = if let Some(port) = args.listen.strip_prefix(':') {
        format!("0.0.0.0:{port}")
    } else {
        args.listen.clone()
    };
    let listener = match tokio::net::TcpListener::bind(&listen).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("server error: {e}");
            std::process::exit(1);
        }
    };
    if args.chaff_port > 0 {
        let bind = if args.mock_wg {
            format!("127.0.0.1:{}", args.chaff_port)
        } else {
            let ip = args.wg_address.split('/').next().unwrap_or("10.66.0.1");
            if ip.contains(':') {
                format!("[{ip}]:{}", args.chaff_port)
            } else {
                format!("{ip}:{}", args.chaff_port)
            }
        };
        match tokio::net::UdpSocket::bind(&bind).await {
            Ok(sock) => {
                eprintln!("chaff sink listening on udp://{bind}");
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    loop {
                        let _ = sock.recv_from(&mut buf).await;
                    }
                });
            }
            Err(e) => {
                eprintln!("bind chaff sink {bind} failed: {e}");
                std::process::exit(1);
            }
        }
    }
    let srv = Arc::new(srv);
    let app = srv.handler();
    let service = app.into_make_service_with_connect_info::<std::net::SocketAddr>();
    if let Err(e) = axum::serve(listener, service).await {
        eprintln!("server error: {e}");
        std::process::exit(1);
    }
}
