use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use num_bigint::BigUint;

use dvpn_chain::{RpcClient, WalletTier};
use dvpn_client::{HopTarget, connect_circuit, fetch_node_info};
use dvpn_voucher::{
    NATIVE_DVPN_ADDRESS, format_address, generate_signer_key, keccak256, parse_address_hex,
    parse_private_key_hex, signing_key_bytes,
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
        /// L1 JSON-RPC URL used for escrow locking
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        /// EscrowVault.sol address (required with --payer-private-key / DVPN_PAYER_KEY)
        #[arg(long)]
        escrow_vault: Option<String>,
        /// Payer wallet private key (or env DVPN_PAYER_KEY); enables on-chain lockEscrow
        #[arg(long)]
        payer_private_key: Option<String>,
        /// Escrow duration in seconds (contract range: 300..2592000)
        #[arg(long, default_value_t = 3600)]
        lock_duration: u64,
        /// Directory to write generated WireGuard hop profile files
        #[arg(long)]
        out_dir: Option<String>,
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
            rpc,
            escrow_vault,
            payer_private_key,
            lock_duration,
            out_dir,
        } => {
            cmd_connect(
                &nodes,
                chain_id,
                &settlement,
                &currency,
                &usdc,
                &hop_cap,
                pq_required,
                &rpc,
                escrow_vault.as_deref(),
                payer_private_key.as_deref(),
                lock_duration,
                out_dir.as_deref(),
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
    rpc_url: &str,
    escrow_vault_hex: Option<&str>,
    payer_private_key: Option<&str>,
    lock_duration: u64,
    out_dir: Option<&str>,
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
    let mut session_id =
        keccak256(&[format!("session-{nanos}-{}", hex::encode(signer_addr)).as_bytes()]);

    let payer_key = payer_private_key
        .map(|s| s.to_string())
        .or_else(|| std::env::var("DVPN_PAYER_KEY").ok());
    if let Some(key_hex) = payer_key {
        let Some(escrow_hex) = escrow_vault_hex else {
            eprintln!("--escrow-vault is required when locking escrow");
            std::process::exit(1);
        };
        let escrow_addr = match parse_address_hex(escrow_hex) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("invalid --escrow-vault: {e}");
                std::process::exit(1);
            }
        };
        let (payer_key_obj, _) = match parse_private_key_hex(&key_hex) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("invalid payer private key: {e}");
                std::process::exit(1);
            }
        };
        if targets.is_empty() || targets.len() > 3 {
            eprintln!("client: hop count must be 1, 2, or 3");
            std::process::exit(1);
        }
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("http client");
        let mut providers = Vec::new();
        for t in &targets {
            let info = match fetch_node_info(&http_client, &t.control_url).await {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("escrow preflight {} failed: {e}", t.control_url);
                    std::process::exit(1);
                }
            };
            match parse_address_hex(&info.operator) {
                Ok(a) => providers.push(a),
                Err(e) => {
                    eprintln!("invalid node operator address {}: {e}", info.operator);
                    std::process::exit(1);
                }
            }
        }
        let caps: Vec<BigUint> = targets.iter().map(|t| t.hop_max_amount.clone()).collect();
        let mut quote_buf = Vec::new();
        quote_buf.extend_from_slice(&token_addr);
        for p in &providers {
            quote_buf.extend_from_slice(p);
        }
        for c in &caps {
            quote_buf.extend_from_slice(&c.to_bytes_be());
        }
        let quote_hash = keccak256(&[&quote_buf]);
        session_id =
            keccak256(&[format!("circuit-{nanos}-{}", hex::encode(signer_addr)).as_bytes()]);

        let rpc_client = RpcClient::new(rpc_url);
        eprintln!(
            "Locking escrow on {rpc_url} (token={}, duration={}s)...",
            format_address(&token_addr),
            lock_duration
        );
        match rpc_client
            .lock_escrow(
                &payer_key_obj,
                escrow_addr,
                token_addr,
                signer_addr,
                session_id,
                quote_hash,
                &providers,
                &caps,
                lock_duration,
            )
            .await
        {
            Ok((tx_hash, escrow_id)) => {
                println!("Escrow locked: escrowId={escrow_id} tx={tx_hash}");
            }
            Err(e) => {
                eprintln!("lockEscrow failed: {e}");
                std::process::exit(1);
            }
        }
    } else {
        eprintln!(
            "Note: --payer-private-key / DVPN_PAYER_KEY not set; skipping EscrowVault.lockEscrow (handshake only)."
        );
    }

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

    if let Some(dir) = out_dir {
        if let Err(e) = std::fs::create_dir_all(dir) {
            eprintln!("failed to create --out-dir {dir}: {e}");
            std::process::exit(1);
        }
        for (i, h) in sess.hops.iter().enumerate() {
            let path = Path::new(dir).join(format!("dvpn-hop-{}.conf", i + 1));
            if let Err(e) = std::fs::write(&path, &h.wg_config_text) {
                eprintln!("failed to write {}: {e}", path.display());
                std::process::exit(1);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            }
            println!("Saved WireGuard profile: {}", path.display());
        }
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
