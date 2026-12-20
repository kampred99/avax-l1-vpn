use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use num_bigint::BigUint;

use dvpn_chain::{RpcClient, WalletTier};
use dvpn_client::{HopTarget, connect_circuit, fetch_node_info};
use dvpn_voucher::{
    NATIVE_DVPN_ADDRESS, format_address, generate_signer_key, keccak256, parse_address_hex,
    signing_key_bytes,
};

#[derive(Parser)]
#[command(
    name = "dvpn-client",
    about = "avax-l1-dvpn client CLI (Rust · Dual-Rail DVPN/USDC · Hybrid ML-KEM-768 + WireGuard)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Fetch node capabilities, PQ hashes & DVPN/USDC rates
    Discover {
        /// Comma-separated node control URLs
        #[arg(long, default_value = "http://127.0.0.1:8443")]
        nodes: String,
    },
    /// Inspect honest wallet security tier (EOA vs ERC-1271)
    WalletTier {
        /// Avalanche L1 JSON-RPC URL
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        /// EVM address to inspect
        #[arg(long)]
        address: String,
    },
    /// Run hybrid PQ handshake & output WireGuard config(s)
    Connect {
        /// Ordered comma-separated hop URLs (1, 2, or 3 hops)
        #[arg(long, default_value = "http://127.0.0.1:8443")]
        nodes: String,
        /// Avalanche L1 chain ID
        #[arg(long, default_value_t = 42661)]
        chain_id: u64,
        /// Settlement.sol address
        #[arg(long, default_value = "0x0000000000000000000000000000000000000001")]
        settlement: String,
        /// Payment rail: dvpn or usdc
        #[arg(long, default_value = "usdc")]
        currency: String,
        /// ICTT USDC ERC-20 address on L1
        #[arg(long, default_value = "0x5FbDB2315678afecb367f032d93F642f64180aa3")]
        usdc: String,
        /// Max escrow cap per hop in base units (wei for DVPN, 1e-6 for USDC)
        #[arg(long, default_value = "500000")]
        hop_cap: String,
        /// Reject classical-only fallback (Hybrid X25519+ML-KEM-768 required)
        #[arg(long, num_args = 0..=1, default_missing_value = "true", default_value_t = true, action = clap::ArgAction::Set)]
        pq_required: bool,
    },
    /// Generate a fresh ephemeral sessionSigner keypair
    GenSigner,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::Discover { nodes } => cmd_discover(&nodes).await,
        Commands::WalletTier { rpc, address } => cmd_wallet_tier(&rpc, &address).await,
        Commands::Connect {
            nodes,
            chain_id,
            settlement,
            currency,
            usdc,
            hop_cap,
            pq_required,
        } => {
            cmd_connect(
                &nodes,
                chain_id,
                &settlement,
                &currency,
                &usdc,
                &hop_cap,
                pq_required,
            )
            .await
        }
        Commands::GenSigner => cmd_gen_signer(),
    }
}

async fn cmd_discover(nodes_csv: &str) {
    let http_client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .expect("http client");
    for raw in nodes_csv.split(',') {
        let u = raw.trim();
        if u.is_empty() {
            continue;
        }
        match fetch_node_info(&http_client, u).await {
            Ok(info) => {
                let pretty = serde_json::to_string_pretty(&info).unwrap_or_default();
                println!("Node {u}:\n{pretty}");
            }
            Err(e) => eprintln!("[ERROR] {u}: {e}"),
        }
    }
}

async fn cmd_wallet_tier(rpc_url: &str, addr: &str) {
    if addr.is_empty() {
        eprintln!("--address is required");
        std::process::exit(1);
    }
    let rpc = RpcClient::new(rpc_url);
    let cid = match rpc.chain_id().await {
        Ok(v) => v,
        Err(e) => {
            eprintln!("rpc chainId error: {e}");
            std::process::exit(1);
        }
    };
    let tier = match rpc.inspect_wallet_tier(addr).await {
        Ok(v) => v,
        Err(e) => {
            eprintln!("inspect wallet tier error: {e}");
            std::process::exit(1);
        }
    };
    println!("Chain ID : {cid}\nAddress  : {addr}\nTier     : {tier}");
}

#[allow(clippy::too_many_arguments)]
async fn cmd_connect(
    nodes_csv: &str,
    chain_id: u64,
    settlement_hex: &str,
    currency: &str,
    usdc_hex: &str,
    hop_cap_str: &str,
    pq_required: bool,
) {
    let settlement_addr = match parse_address_hex(settlement_hex) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("invalid --settlement: {e}");
            std::process::exit(1);
        }
    };
    let mut token_addr = NATIVE_DVPN_ADDRESS;
    if currency.eq_ignore_ascii_case("usdc") {
        token_addr = match parse_address_hex(usdc_hex) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("invalid --usdc: {e}");
                std::process::exit(1);
            }
        };
    }
    let hop_cap = match hop_cap_str.parse::<BigUint>() {
        Ok(v) if v != BigUint::default() => v,
        _ => {
            eprintln!("invalid --hop-cap");
            std::process::exit(1);
        }
    };

    let (priv_key, signer_addr) = match generate_signer_key() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("generate ephemeral signer: {e}");
            std::process::exit(1);
        }
    };

    let mut targets = Vec::new();
    for raw in nodes_csv.split(',') {
        let u = raw.trim();
        if u.is_empty() {
            continue;
        }
        targets.push(HopTarget {
            control_url: u.to_string(),
            expected_identity_hash: None,
            hop_max_amount: hop_cap.clone(),
        });
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let session_id =
        keccak256(&[format!("session-{nanos}-{}", hex::encode(signer_addr)).as_bytes()]);

    let sess = match connect_circuit(
        chain_id,
        settlement_addr,
        session_id,
        token_addr,
        &priv_key,
        targets,
        pq_required,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            eprintln!("connect circuit failed: {e}");
            std::process::exit(1);
        }
    };

    println!("Connected {}-hop circuit!", sess.hops.len());
    println!("  SessionID      : {}", sess.session_id_hex);
    println!(
        "  EphemeralSigner: {} ({})",
        format_address(&signer_addr),
        WalletTier::CLASSICAL_EOA
    );
    println!(
        "  Currency       : {} ({})",
        currency.to_uppercase(),
        format_address(&token_addr)
    );
    println!(
        "  PQ Suite       : {} (downgrade protection={})",
        dvpn_pqc::SUITE_HYBRID_X25519_MLKEM768,
        pq_required
    );
    println!();
    for (i, h) in sess.hops.iter().enumerate() {
        println!(
            "=== Hop {} ({} · {} · ASN {}) ===\n{}",
            i + 1,
            h.info.role,
            h.info.country_code,
            h.info.asn,
            h.wg_config_text
        );
    }
}

fn cmd_gen_signer() {
    match generate_signer_key() {
        Ok((priv_key, addr)) => {
            println!("Ephemeral sessionSigner address: {}", format_address(&addr));
            println!(
                "Private key (keep secret, RAM-only in prod): 0x{}",
                hex::encode(signing_key_bytes(&priv_key))
            );
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}
