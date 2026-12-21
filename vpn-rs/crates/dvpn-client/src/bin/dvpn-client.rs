use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use num_bigint::BigUint;

use dvpn_chain::{RpcClient, WalletTier};
use dvpn_client::{HopTarget, connect_circuit, fetch_node_info, probe_node, run_cover_traffic};
use dvpn_node::{VoucherJson, decode_voucher_json, parse_bytes32_hex};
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
    /// Probe node liveness (signed ML-DSA-65 challenge) + latency/scores
    Probe {
        /// Comma-separated node control URLs
        #[arg(long, default_value = "http://127.0.0.1:8443")]
        nodes: String,
        /// Number of signed probe rounds per node
        #[arg(long, default_value_t = 3)]
        rounds: usize,
        /// Output JSON
        #[arg(long, num_args = 0..=1, default_missing_value = "true", default_value_t = false, action = clap::ArgAction::Set)]
        json: bool,
    },
    /// Verify signed exit-policy Merkle attestation and optional domain proofs
    Policy {
        /// Comma-separated node control URLs
        #[arg(long, default_value = "http://127.0.0.1:8443")]
        nodes: String,
        /// Comma-separated domains to verify membership proofs for
        #[arg(long)]
        domains: Option<String>,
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
    /// Probe node(s) and submit signed-probe reputation reports on-chain (attestor)
    Report {
        /// Comma-separated node control URLs
        #[arg(long, default_value = "http://127.0.0.1:8443")]
        nodes: String,
        /// L1 JSON-RPC URL
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        /// ProviderReputation contract address
        #[arg(long)]
        reputation: String,
        /// Attestor private key (or env DVPN_ATTESTOR_KEY)
        #[arg(long)]
        attestor_private_key: Option<String>,
        /// Reputation epoch (must be strictly increasing per provider)
        #[arg(long)]
        epoch: u64,
        /// Probe rounds per node
        #[arg(long, default_value_t = 3)]
        rounds: usize,
    },
    /// Query aggregate provider reputation from ProviderReputation contract
    Reputation {
        /// L1 JSON-RPC URL
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        /// ProviderReputation contract address
        #[arg(long)]
        reputation: String,
        /// Provider operator EVM address
        #[arg(long)]
        provider: String,
    },
    /// Send fixed-size cover-traffic UDP chaff through an active tunnel (opt-in privacy mode)
    Cover {
        /// Destination inside the tunnel (e.g. node chaff sink gateway:port)
        #[arg(long, default_value = "10.66.0.1:9")]
        target: String,
        /// Packets per second
        #[arg(long, default_value_t = 20)]
        pps: u32,
        /// UDP payload size in bytes (64..=65507)
        #[arg(long, default_value_t = 1100)]
        size: usize,
        /// Run duration in seconds (0 = until Ctrl-C)
        #[arg(long, default_value_t = 0)]
        duration_secs: u64,
    },
    /// Submit queued voucher batches to Settlement.sol and/or finalize after dispute window
    Settle {
        /// Node /v1/batches URL
        #[arg(long, default_value = "http://127.0.0.1:8443/v1/batches")]
        batches_url: String,
        /// Bearer token for /v1/batches (or env DVPN_BATCHES_TOKEN)
        #[arg(long)]
        batches_token: Option<String>,
        /// L1 JSON-RPC URL
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        /// Settlement.sol address
        #[arg(long, default_value = "0x0000000000000000000000000000000000000001")]
        settlement: String,
        /// Provider/operator private key (or env DVPN_PROVIDER_KEY)
        #[arg(long)]
        provider_private_key: Option<String>,
        /// receiptsRoot (32-byte hex) attached to submitted batches
        #[arg(
            long,
            default_value = "0x0000000000000000000000000000000000000000000000000000000000000000"
        )]
        receipts_root: String,
        /// Only finalize this existing batchId instead of submitting queued batches
        #[arg(long)]
        finalize_batch: Option<String>,
        /// Random delay 0..N ms before each submission (timing-correlation reduction)
        #[arg(long, default_value_t = 0)]
        jitter_ms: u64,
    },
    /// Generate a fresh ephemeral sessionSigner keypair
    GenSigner,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::Discover { nodes } => cmd_discover(&nodes).await,
        Commands::Probe {
            nodes,
            rounds,
            json,
        } => cmd_probe(&nodes, rounds, json).await,
        Commands::Policy { nodes, domains } => cmd_policy(&nodes, domains.as_deref()).await,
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
        Commands::Report {
            nodes,
            rpc,
            reputation,
            attestor_private_key,
            epoch,
            rounds,
        } => {
            cmd_report(
                &nodes,
                &rpc,
                &reputation,
                attestor_private_key.as_deref(),
                epoch,
                rounds,
            )
            .await
        }
        Commands::Reputation {
            rpc,
            reputation,
            provider,
        } => cmd_reputation(&rpc, &reputation, &provider).await,
        Commands::Cover {
            target,
            pps,
            size,
            duration_secs,
        } => cmd_cover(&target, pps, size, duration_secs).await,
        Commands::Settle {
            batches_url,
            batches_token,
            rpc,
            settlement,
            provider_private_key,
            receipts_root,
            finalize_batch,
            jitter_ms,
        } => {
            cmd_settle(
                &batches_url,
                batches_token.as_deref(),
                &rpc,
                &settlement,
                provider_private_key.as_deref(),
                &receipts_root,
                finalize_batch.as_deref(),
                jitter_ms,
            )
            .await
        }
        Commands::GenSigner => cmd_gen_signer(),
    }
}

async fn cmd_report(
    nodes_csv: &str,
    rpc_url: &str,
    reputation_hex: &str,
    attestor_key: Option<&str>,
    epoch: u64,
    rounds: usize,
) {
    let contract_addr = match parse_address_hex(reputation_hex) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("invalid --reputation: {e}");
            std::process::exit(1);
        }
    };
    let key_hex = attestor_key
        .map(|s| s.to_string())
        .or_else(|| std::env::var("DVPN_ATTESTOR_KEY").ok());
    let Some(key_hex) = key_hex else {
        eprintln!("--attestor-private-key or DVPN_ATTESTOR_KEY is required");
        std::process::exit(1);
    };
    let (attestor_key, _) = match parse_private_key_hex(&key_hex) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("invalid attestor private key: {e}");
            std::process::exit(1);
        }
    };
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("http client");
    let rpc = RpcClient::new(rpc_url);
    let mut had_error = false;
    for raw in nodes_csv.split(',') {
        let u = raw.trim();
        if u.is_empty() {
            continue;
        }
        let report = match probe_node(&http, u, None, rounds).await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[ERROR] {u}: {e}");
                had_error = true;
                continue;
            }
        };
        let provider = match parse_address_hex(&report.operator) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[ERROR] {u}: invalid operator address: {e}");
                had_error = true;
                continue;
            }
        };
        let latency_ms = ((report.latency_ms_avg).ceil() as u32).max(1);
        let success_bps =
            (((report.successes as f64) / (report.rounds as f64)) * 10_000.0).round() as u32;
        match rpc
            .submit_reputation_report(
                &attestor_key,
                contract_addr,
                provider,
                epoch,
                latency_ms,
                success_bps,
                report.rounds as u32,
            )
            .await
        {
            Ok(tx) => println!(
                "Reported provider {} epoch={} latency={}ms success={}bps probes={} tx={tx}",
                report.operator, epoch, latency_ms, success_bps, report.rounds
            ),
            Err(e) => {
                eprintln!("[ERROR] report {}: {e}", report.operator);
                had_error = true;
            }
        }
    }
    if had_error {
        std::process::exit(1);
    }
}

async fn cmd_reputation(rpc_url: &str, reputation_hex: &str, provider_hex: &str) {
    let contract_addr = match parse_address_hex(reputation_hex) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("invalid --reputation: {e}");
            std::process::exit(1);
        }
    };
    let provider = match parse_address_hex(provider_hex) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("invalid --provider: {e}");
            std::process::exit(1);
        }
    };
    let rpc = RpcClient::new(rpc_url);
    match rpc.get_reputation(contract_addr, provider).await {
        Ok(rec) => println!(
            "provider={} scoreBps={} avgLatencyMs={} successBps={} epoch={} updatedAt={}",
            format_address(&provider),
            rec.score_bps,
            rec.avg_latency_ms,
            rec.success_bps,
            rec.epoch,
            rec.updated_at
        ),
        Err(e) => {
            eprintln!("getReputation failed: {e}");
            std::process::exit(1);
        }
    }
}

async fn cmd_cover(target: &str, pps: u32, size: usize, duration_secs: u64) {
    let target_addr: std::net::SocketAddr = match target.parse() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("invalid --target {target:?}: {e}");
            std::process::exit(1);
        }
    };
    let max_packets = if duration_secs == 0 {
        None
    } else {
        Some(pps as u64 * duration_secs)
    };
    eprintln!(
        "Sending cover traffic to {target_addr} at {pps} pps, {size} bytes/packet{}",
        if duration_secs > 0 {
            format!(" for {duration_secs}s")
        } else {
            String::new()
        }
    );
    match run_cover_traffic(target_addr, pps, size, max_packets).await {
        Ok(sent) => println!("Sent {sent} cover packets"),
        Err(e) => {
            eprintln!("cover traffic failed: {e}");
            std::process::exit(1);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn cmd_settle(
    batches_url: &str,
    batches_token: Option<&str>,
    rpc_url: &str,
    settlement_hex: &str,
    provider_private_key: Option<&str>,
    receipts_root_hex: &str,
    finalize_batch: Option<&str>,
    jitter_ms: u64,
) {
    let settlement_addr = match parse_address_hex(settlement_hex) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("invalid --settlement: {e}");
            std::process::exit(1);
        }
    };
    let key_hex = provider_private_key
        .map(|s| s.to_string())
        .or_else(|| std::env::var("DVPN_PROVIDER_KEY").ok());
    let Some(key_hex) = key_hex else {
        eprintln!("--provider-private-key or DVPN_PROVIDER_KEY is required");
        std::process::exit(1);
    };
    let (provider_key, provider_addr) = match parse_private_key_hex(&key_hex) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("invalid provider private key: {e}");
            std::process::exit(1);
        }
    };
    let rpc_client = RpcClient::new(rpc_url);

    if let Some(batch_hex) = finalize_batch {
        let batch_id = match parse_bytes32_hex(batch_hex) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("invalid --finalize-batch: {e}");
                std::process::exit(1);
            }
        };
        match rpc_client
            .finalize_batch(&provider_key, settlement_addr, batch_id)
            .await
        {
            Ok(tx) => println!("Finalized batch 0x{} tx={tx}", hex::encode(batch_id)),
            Err(e) => {
                eprintln!("finalizeBatch failed: {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    let receipts_root = match parse_bytes32_hex(receipts_root_hex) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("invalid --receipts-root: {e}");
            std::process::exit(1);
        }
    };
    let token = batches_token
        .map(|s| s.to_string())
        .or_else(|| std::env::var("DVPN_BATCHES_TOKEN").ok());
    let http = reqwest::Client::new();
    let mut req = http.get(batches_url);
    if let Some(t) = token.as_deref() {
        req = req.bearer_auth(t);
    }
    let resp = match req.send().await {
        Ok(r) => r,
        Err(e) => {
            eprintln!("fetch {batches_url} failed: {e}");
            std::process::exit(1);
        }
    };
    let status = resp.status();
    let body = match resp.bytes().await {
        Ok(b) => b,
        Err(e) => {
            eprintln!("read batches response failed: {e}");
            std::process::exit(1);
        }
    };
    if status != reqwest::StatusCode::OK {
        eprintln!(
            "batches endpoint HTTP {}: {}",
            status.as_u16(),
            String::from_utf8_lossy(&body).trim()
        );
        std::process::exit(1);
    }
    let batches: BTreeMap<String, Vec<Vec<VoucherJson>>> = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("decode batches JSON failed: {e}");
            std::process::exit(1);
        }
    };
    let mut submitted = 0usize;
    let mut had_error = false;
    for (token_hex, chunks) in batches {
        for chunk in chunks {
            let mut claims = Vec::new();
            let mut mismatched = false;
            for vj in &chunk {
                match decode_voucher_json(vj) {
                    Ok(claim) if claim.provider == provider_addr => claims.push(claim),
                    Ok(_) => {
                        mismatched = true;
                        break;
                    }
                    Err(e) => {
                        eprintln!("invalid queued voucher for {token_hex}: {e}");
                        had_error = true;
                        mismatched = true;
                        break;
                    }
                }
            }
            if mismatched || claims.is_empty() {
                if mismatched {
                    eprintln!("skipping batch for {token_hex}: provider mismatch/invalid");
                }
                continue;
            }
            if jitter_ms > 0 {
                let nanos = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.subsec_nanos() as u64)
                    .unwrap_or(0);
                let delay = nanos % (jitter_ms + 1);
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            match rpc_client
                .submit_batch(&provider_key, settlement_addr, &claims, receipts_root)
                .await
            {
                Ok((tx, batch_id)) => {
                    submitted += 1;
                    println!(
                        "Submitted {} claim(s) token={} batchId=0x{} tx={}",
                        claims.len(),
                        token_hex,
                        hex::encode(batch_id),
                        tx
                    );
                }
                Err(e) => {
                    eprintln!("submitBatch failed for {token_hex}: {e}");
                    had_error = true;
                }
            }
        }
    }
    if submitted == 0 && !had_error {
        println!("No queued batches to submit.");
    }
    if had_error {
        std::process::exit(1);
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

async fn cmd_probe(nodes_csv: &str, rounds: usize, json_out: bool) {
    let http_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("http client");
    let mut reports = Vec::new();
    let mut had_error = false;
    for raw in nodes_csv.split(',') {
        let u = raw.trim();
        if u.is_empty() {
            continue;
        }
        match probe_node(&http_client, u, None, rounds).await {
            Ok(report) => {
                if !json_out {
                    println!(
                        "{}  score={}  ok={}/{}  avg={:.2}ms  operator={}  role={}  asn={}",
                        report.url,
                        report.score,
                        report.successes,
                        report.rounds,
                        report.latency_ms_avg,
                        report.operator,
                        report.role,
                        report.asn
                    );
                    for err in &report.errors {
                        eprintln!("  [probe error] {err}");
                    }
                }
                reports.push(report);
            }
            Err(e) => {
                had_error = true;
                eprintln!("[ERROR] {u}: {e}");
            }
        }
    }
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&reports).unwrap_or_else(|_| "[]".to_string())
        );
    }
    if had_error {
        std::process::exit(1);
    }
}

async fn cmd_policy(nodes_csv: &str, domains_csv: Option<&str>) {
    use dvpn_node::policy::{DomainProof, verify_domain_proof, verify_policy_attestation};
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("http client");
    let mut had_error = false;
    for raw in nodes_csv.split(',') {
        let u = raw.trim().trim_end_matches('/');
        if u.is_empty() {
            continue;
        }
        let info = match fetch_node_info(&http, u).await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[ERROR] {u}: {e}");
                had_error = true;
                continue;
            }
        };
        let Some(policy) = info.policy.as_ref() else {
            println!("{u}: no exit policy advertised");
            continue;
        };
        match verify_policy_attestation(&info.pq_identity_hash, policy) {
            Ok(()) => println!(
                "{u}: policy attestation OK (domains={}, root={})",
                policy.domain_count, policy.domains_merkle_root
            ),
            Err(e) => {
                eprintln!("[ERROR] {u}: policy attestation failed: {e}");
                had_error = true;
                continue;
            }
        }
        if let Some(domains) = domains_csv {
            for d in domains.split(',').map(str::trim).filter(|d| !d.is_empty()) {
                let url = format!("{u}/v1/policy/proof?domain={d}");
                match http.get(&url).send().await {
                    Ok(resp) => {
                        let status = resp.status();
                        let body = resp.bytes().await.unwrap_or_default();
                        if status != reqwest::StatusCode::OK {
                            eprintln!(
                                "[ERROR] {u} domain {d}: HTTP {} {}",
                                status.as_u16(),
                                String::from_utf8_lossy(&body).trim()
                            );
                            had_error = true;
                            continue;
                        }
                        match serde_json::from_slice::<DomainProof>(&body) {
                            Ok(proof) => {
                                if verify_domain_proof(&proof, &policy.domains_merkle_root) {
                                    println!("{u}: domain {d} proof OK");
                                } else {
                                    eprintln!("[ERROR] {u}: domain {d} proof INVALID");
                                    had_error = true;
                                }
                            }
                            Err(e) => {
                                eprintln!("[ERROR] {u}: decode proof for {d}: {e}");
                                had_error = true;
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("[ERROR] {u}: proof request for {d}: {e}");
                        had_error = true;
                    }
                }
            }
        }
    }
    if had_error {
        std::process::exit(1);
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
