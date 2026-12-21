//! Orchestrates 1-hop, 2-hop, and 3-hop Avalanche L1 dVPN sessions:
//! - Node discovery & diversity checks
//! - Hybrid X25519 + ML-KEM-768 + ML-DSA-65 PSK establishment & rekeying
//! - Nested WireGuard profile rendering (1/2/3-hop)
//! - Dual-rail (DVPN + USDC) EIP-712 rolling voucher signing

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use k256::ecdsa::SigningKey;
use num_bigint::BigUint;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use dvpn_node::{
    ConnectRequest, ConnectResponse, DisconnectRequest, DisconnectResponse, NodeInfoResponse,
    RekeyRequest, RekeyResponse, UsageRequest, UsageResponse, VoucherJson, encode_voucher_json,
};
use dvpn_voucher::Claim;
use dvpn_wireguard::HopConfig;

#[derive(Debug, Clone)]
pub struct HopTarget {
    pub control_url: String,
    pub expected_identity_hash: Option<[u8; 32]>,
    pub hop_max_amount: BigUint,
}

#[derive(Debug, Clone)]
pub struct ActiveHop {
    pub target: HopTarget,
    pub info: NodeInfoResponse,
    pub provider_addr: [u8; 20],
    pub client_wg_priv: String,
    pub client_wg_pub: String,
    pub server_wg_pub: String,
    pub assigned_ip: String,
    pub psk: [u8; 32],
    pub rekey_epoch: u64,
    pub last_rekey_unix: u64,
    pub last_nonce: u64,
    pub wg_config_text: String,
}

pub struct Session {
    pub chain_id: u64,
    pub settlement_addr: [u8; 20],
    pub session_id: [u8; 32],
    pub session_id_hex: String,
    pub token_addr: [u8; 20],
    pub signer_priv: SigningKey,
    pub signer_addr: [u8; 20],
    pub pq_required: bool,
    pub hops: Vec<ActiveHop>,
    pub http_client: reqwest::Client,
}

pub async fn fetch_node_info(
    http_client: &reqwest::Client,
    control_url: &str,
) -> Result<NodeInfoResponse, String> {
    let url = format!("{}/v1/info", control_url.trim_end_matches('/'));
    let resp = http_client
        .get(&url)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = resp.status();
    let body = resp.bytes().await.map_err(|e| e.to_string())?;
    if status != reqwest::StatusCode::OK {
        return Err(format!(
            "node info HTTP {}: {}",
            status.as_u16(),
            String::from_utf8_lossy(&body).trim()
        ));
    }
    serde_json::from_slice(&body).map_err(|e| e.to_string())
}

/// Establishes a 1-hop, 2-hop, or 3-hop circuit with Hybrid X25519 + ML-KEM-768 PSK
/// authenticated by each node's ML-DSA-65 identity key.
pub async fn connect_circuit(
    chain_id: u64,
    settlement_addr: [u8; 20],
    session_id: [u8; 32],
    token_addr: [u8; 20],
    signer_priv: &SigningKey,
    targets: Vec<HopTarget>,
    pq_required: bool,
) -> Result<Session, String> {
    if targets.is_empty() || targets.len() > 3 {
        return Err("client: hop count must be 1, 2, or 3".to_string());
    }

    let http_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| e.to_string())?;
    let signer_addr = dvpn_voucher::pub_key_to_address(signer_priv.verifying_key());
    let sid_hex = format!("0x{}", hex::encode(session_id));

    let mut sess = Session {
        chain_id,
        settlement_addr,
        session_id,
        session_id_hex: sid_hex.clone(),
        token_addr,
        signer_priv: signer_priv.clone(),
        signer_addr,
        pq_required,
        hops: Vec::with_capacity(targets.len()),
        http_client,
    };

    // Enforce ASN, operator, and IPv4 /24 endpoint diversity across hops.
    let mut seen_asn: HashMap<u32, String> = HashMap::new();
    let mut seen_operator: HashMap<String, usize> = HashMap::new();
    let mut seen_subnet: HashMap<String, usize> = HashMap::new();
    let mut infos: Vec<NodeInfoResponse> = Vec::with_capacity(targets.len());
    for (i, t) in targets.iter().enumerate() {
        let info = fetch_node_info(&sess.http_client, &t.control_url)
            .await
            .map_err(|e| format!("hop {i} info: {e}"))?;
        if info.asn != 0
            && let Some(prev_op) = seen_asn.get(&info.asn)
        {
            return Err(format!(
                "diversity check failed: hop {i} ({}) shares ASN {} with {prev_op}",
                info.operator, info.asn
            ));
        }
        let op_key = info.operator.to_lowercase();
        if let Some(prev) = seen_operator.insert(op_key, i) {
            return Err(format!(
                "diversity check failed: hop {i} reuses operator {} from hop {prev}",
                info.operator
            ));
        }
        if let Some((host, _)) = split_host_port(&info.wg_endpoint)
            && let Ok(IpAddr::V4(v4)) = host.parse::<IpAddr>()
        {
            let octets = v4.octets();
            let prefix = format!("{}.{}.{}.0/24", octets[0], octets[1], octets[2]);
            if let Some(prev) = seen_subnet.insert(prefix.clone(), i) {
                return Err(format!(
                    "diversity check failed: hop {i} shares endpoint subnet {prefix} with hop {prev}"
                ));
            }
        }
        seen_asn.insert(info.asn, info.operator.clone());
        infos.push(info);
    }

    for (i, t) in targets.iter().enumerate() {
        let info = &infos[i];
        let prov_addr = dvpn_voucher::parse_address_hex(&info.operator)
            .map_err(|e| format!("hop {i} operator addr: {e}"))?;
        let (wg_priv, wg_pub) = dvpn_wireguard::generate_keypair()?;
        let (ephem, ch) = dvpn_pqc::new_client_hello(&sid_hex, 1).map_err(|e| e.to_string())?;
        let auth_sig = dvpn_voucher::sign_control_action(
            &sess.signer_priv,
            "connect",
            &sid_hex,
            ch.rekey_epoch,
            &wg_pub,
        )
        .map_err(|e| format!("hop {i} sign connect auth: {e}"))?;

        let mut c_resp: ConnectResponse = post_json(
            &sess.http_client,
            &format!("{}/v1/session/connect", t.control_url.trim_end_matches('/')),
            &ConnectRequest {
                session_id: sid_hex.clone(),
                token_address: dvpn_voucher::format_address(&token_addr),
                session_signer: dvpn_voucher::format_address(&signer_addr),
                hop_max_amount: t.hop_max_amount.to_string(),
                client_wg_pub: wg_pub.clone(),
                auth_sig_hex: format!("0x{}", hex::encode(&auth_sig)),
                client_hello: Some(ch.clone()),
            },
        )
        .await
        .map_err(|e| format!("hop {i} connect: {e}"))?;

        let server_hello = c_resp
            .server_hello
            .take()
            .ok_or_else(|| format!("hop {i} hybrid PQ verify: missing server_hello"))?;
        let psk = dvpn_pqc::complete_hybrid(
            &ephem,
            &ch,
            &server_hello,
            t.expected_identity_hash.as_ref(),
            pq_required,
        )
        .map_err(|e| format!("hop {i} hybrid PQ verify: {e}"))?;

        // Render WireGuard profile: outer hops route only the next hop endpoint IP;
        // the innermost (EXIT) hop routes full dual-stack traffic (capturing ::/0 too
        // prevents IPv6 leaks when the tunnel is IPv4-only).
        let mut allowed_ips = "0.0.0.0/0, ::/0".to_string();
        let mut dns = c_resp.dns.clone();
        if i < targets.len() - 1 {
            // Outer hops never install DNS; they route only the next hop endpoint IP.
            dns.clear();
            if let Some((next_host, _)) = split_host_port(&infos[i + 1].wg_endpoint)
                && let Ok(ip) = next_host.parse::<IpAddr>()
            {
                allowed_ips = match ip {
                    IpAddr::V4(_) => format!("{next_host}/32"),
                    IpAddr::V6(_) => format!("{next_host}/128"),
                };
            }
        }
        let mtu = 1420 - (i as i32 * 80);

        let cfg_text = dvpn_wireguard::render_client_config(&HopConfig {
            role: info.role.clone(),
            client_priv_key: wg_priv.clone(),
            assigned_ip: c_resp.assigned_ip.clone(),
            dns,
            server_pub_key: c_resp.server_wg_pub.clone(),
            preshared_key: dvpn_pqc::format_wireguard_psk(&psk),
            endpoint: c_resp.wg_endpoint.clone(),
            allowed_ips,
            mtu,
        });

        sess.hops.push(ActiveHop {
            target: t.clone(),
            info: info.clone(),
            provider_addr: prov_addr,
            client_wg_priv: wg_priv,
            client_wg_pub: wg_pub,
            server_wg_pub: c_resp.server_wg_pub,
            assigned_ip: c_resp.assigned_ip,
            psk,
            rekey_epoch: 1,
            last_rekey_unix: now_unix(),
            last_nonce: 0,
            wg_config_text: cfg_text,
        });
    }
    Ok(sess)
}

impl Session {
    /// Rotates the WireGuard PQ PSK for a specific hop using a fresh X25519 + ML-KEM-768 exchange.
    pub async fn rekey_hop(&mut self, hop_idx: usize) -> Result<[u8; 32], String> {
        if hop_idx >= self.hops.len() {
            return Err("client: invalid hop index".to_string());
        }
        let (control_url, expected_hash, next_epoch, client_wg_pub) = {
            let h = &self.hops[hop_idx];
            (
                h.target.control_url.clone(),
                h.target.expected_identity_hash,
                h.rekey_epoch + 1,
                h.client_wg_pub.clone(),
            )
        };
        let (ephem, ch) = dvpn_pqc::new_client_hello(&self.session_id_hex, next_epoch)
            .map_err(|e| e.to_string())?;
        let auth_sig = dvpn_voucher::sign_control_action(
            &self.signer_priv,
            "rekey",
            &self.session_id_hex,
            next_epoch,
            &client_wg_pub,
        )?;

        let mut resp: RekeyResponse = post_json(
            &self.http_client,
            &format!("{}/v1/session/rekey", control_url.trim_end_matches('/')),
            &RekeyRequest {
                session_id: self.session_id_hex.clone(),
                auth_sig_hex: format!("0x{}", hex::encode(&auth_sig)),
                client_hello: Some(ch.clone()),
            },
        )
        .await?;
        let server_hello = resp
            .server_hello
            .take()
            .ok_or_else(|| "client: missing rekey server_hello".to_string())?;
        let new_psk = dvpn_pqc::complete_hybrid(
            &ephem,
            &ch,
            &server_hello,
            expected_hash.as_ref(),
            self.pq_required,
        )
        .map_err(|e| e.to_string())?;
        let h = &mut self.hops[hop_idx];
        h.psk = new_psk;
        h.rekey_epoch = next_epoch;
        h.last_rekey_unix = now_unix();
        Ok(new_psk)
    }

    /// Signs and submits a cumulative EIP-712 VoucherClaim to a specific hop.
    pub async fn send_signed_usage(
        &mut self,
        hop_idx: usize,
        bytes_used: u64,
        cumulative_amount: &BigUint,
        expiry: u64,
    ) -> Result<(UsageResponse, Claim), String> {
        if hop_idx >= self.hops.len() {
            return Err("client: invalid hop index".to_string());
        }
        let (control_url, provider_addr, nonce) = {
            let h = &mut self.hops[hop_idx];
            h.last_nonce += 1;
            (h.target.control_url.clone(), h.provider_addr, h.last_nonce)
        };
        let mut c = Claim {
            session_id: self.session_id,
            provider: provider_addr,
            token: self.token_addr,
            nonce,
            bytes_used,
            cumulative_amount: cumulative_amount.clone(),
            expiry,
            pricing_version: 1,
            signature: Vec::new(),
        };
        dvpn_voucher::sign(
            &self.signer_priv,
            self.chain_id,
            self.settlement_addr,
            &mut c,
        )?;
        let resp: UsageResponse = post_json(
            &self.http_client,
            &format!("{}/v1/session/usage", control_url.trim_end_matches('/')),
            &UsageRequest {
                voucher: encode_voucher_json(&c),
            },
        )
        .await?;
        Ok((resp, c))
    }

    /// Cleanly tears down a hop with a final signed voucher so the node can queue batch settlement.
    pub async fn disconnect_hop(
        &mut self,
        hop_idx: usize,
        final_bytes: u64,
        final_amount: &BigUint,
        expiry: u64,
    ) -> Result<(DisconnectResponse, Claim), String> {
        if hop_idx >= self.hops.len() {
            return Err("client: invalid hop index".to_string());
        }
        let (control_url, provider_addr, nonce) = {
            let h = &mut self.hops[hop_idx];
            h.last_nonce += 1;
            (h.target.control_url.clone(), h.provider_addr, h.last_nonce)
        };
        let mut c = Claim {
            session_id: self.session_id,
            provider: provider_addr,
            token: self.token_addr,
            nonce,
            bytes_used: final_bytes,
            cumulative_amount: final_amount.clone(),
            expiry,
            pricing_version: 1,
            signature: Vec::new(),
        };
        dvpn_voucher::sign(
            &self.signer_priv,
            self.chain_id,
            self.settlement_addr,
            &mut c,
        )?;
        let vj: VoucherJson = encode_voucher_json(&c);
        let resp: DisconnectResponse = post_json(
            &self.http_client,
            &format!(
                "{}/v1/session/disconnect",
                control_url.trim_end_matches('/')
            ),
            &DisconnectRequest {
                session_id: self.session_id_hex.clone(),
                auth_sig_hex: None,
                final_voucher: Some(vj),
            },
        )
        .await?;
        Ok((resp, c))
    }
}

async fn post_json<In: Serialize + ?Sized, Out: DeserializeOwned>(
    client: &reqwest::Client,
    url: &str,
    input: &In,
) -> Result<Out, String> {
    let resp = client
        .post(url)
        .json(input)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = resp.status();
    let body = resp.bytes().await.map_err(|e| e.to_string())?;
    if status != reqwest::StatusCode::OK {
        return Err(format!(
            "HTTP {}: {}",
            status.as_u16(),
            String::from_utf8_lossy(&body).trim()
        ));
    }
    serde_json::from_slice(&body).map_err(|e| e.to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeReport {
    pub url: String,
    pub operator: String,
    pub role: String,
    pub country_code: String,
    pub asn: u32,
    pub wg_endpoint: String,
    pub pq_identity_hash: String,
    pub wg_public_key: String,
    pub rounds: usize,
    pub successes: usize,
    pub latency_ms_min: f64,
    pub latency_ms_avg: f64,
    pub latency_ms_max: f64,
    pub score: f64,
    pub errors: Vec<String>,
}

fn parse_hash32(s: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(s.strip_prefix("0x").unwrap_or(s))
        .map_err(|e| format!("invalid pq_identity_hash: {e}"))?;
    raw.as_slice()
        .try_into()
        .map_err(|_| "invalid pq_identity_hash length".to_string())
}

/// Cryptographically probes a node: signed ML-DSA-65 liveness challenge + latency scoring.
pub async fn probe_node(
    http_client: &reqwest::Client,
    control_url: &str,
    expected_identity_hash: Option<&[u8; 32]>,
    rounds: usize,
) -> Result<ProbeReport, String> {
    let info = fetch_node_info(http_client, control_url).await?;
    let info_hash = parse_hash32(&info.pq_identity_hash)?;
    if let Some(expected) = expected_identity_hash
        && expected != &info_hash
    {
        return Err(format!(
            "node identity hash {} does not match expected",
            info.pq_identity_hash
        ));
    }
    let rounds = rounds.max(1);
    let base = control_url.trim_end_matches('/');
    let mut latencies = Vec::new();
    let mut errors = Vec::new();
    for _ in 0..rounds {
        let mut raw = [0u8; 16];
        if let Err(e) = getrandom::fill(&mut raw) {
            errors.push(format!("csprng failure: {e}"));
            continue;
        }
        let nonce = hex::encode(raw);
        let started = std::time::Instant::now();
        match http_client
            .get(format!("{base}/v1/probe?nonce={nonce}"))
            .send()
            .await
        {
            Ok(resp) => {
                let status = resp.status();
                let body = resp.bytes().await.map_err(|e| e.to_string())?;
                if status != reqwest::StatusCode::OK {
                    errors.push(format!(
                        "probe HTTP {}: {}",
                        status.as_u16(),
                        String::from_utf8_lossy(&body).trim()
                    ));
                    continue;
                }
                let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
                match serde_json::from_slice::<dvpn_pqc::ProbeResponse>(&body) {
                    Ok(probe) => {
                        if probe.nonce != nonce {
                            errors.push("probe nonce mismatch".to_string());
                            continue;
                        }
                        if let Err(e) = dvpn_pqc::verify_probe(&probe, Some(&info_hash)) {
                            errors.push(format!("probe signature invalid: {e}"));
                            continue;
                        }
                        latencies.push(elapsed_ms);
                    }
                    Err(e) => errors.push(format!("decode probe: {e}")),
                }
            }
            Err(e) => errors.push(format!("probe request failed: {e}")),
        }
    }
    let successes = latencies.len();
    let (min_lat, avg_lat, max_lat) = if latencies.is_empty() {
        (0.0, 0.0, 0.0)
    } else {
        let min = latencies.iter().copied().fold(f64::INFINITY, f64::min);
        let max = latencies.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        let avg = latencies.iter().sum::<f64>() / successes as f64;
        (min, avg, max)
    };
    let latency_score = if avg_lat <= 20.0 {
        30.0
    } else if avg_lat <= 50.0 {
        20.0
    } else if avg_lat <= 100.0 {
        10.0
    } else {
        0.0
    };
    let score = ((successes as f64 / rounds as f64) * 70.0 + latency_score).round();
    Ok(ProbeReport {
        url: control_url.to_string(),
        operator: info.operator,
        role: info.role,
        country_code: info.country_code,
        asn: info.asn,
        wg_endpoint: info.wg_endpoint,
        pq_identity_hash: info.pq_identity_hash,
        wg_public_key: info.wg_public_key,
        rounds,
        successes,
        latency_ms_min: (min_lat * 100.0).round() / 100.0,
        latency_ms_avg: (avg_lat * 100.0).round() / 100.0,
        latency_ms_max: (max_lat * 100.0).round() / 100.0,
        score,
        errors,
    })
}

/// Sends fixed-size UDP chaff packets at a fixed rate (inside an active tunnel)
/// to provide opt-in cover traffic against timing/volume analysis.
pub async fn run_cover_traffic(
    target: std::net::SocketAddr,
    packets_per_sec: u32,
    payload_size: usize,
    max_packets: Option<u64>,
) -> Result<u64, String> {
    if packets_per_sec == 0 || packets_per_sec > 10_000 {
        return Err("packets_per_sec must be in 1..=10000".to_string());
    }
    if !(64..=65_507).contains(&payload_size) {
        return Err("payload size must be 64..=65507 bytes".to_string());
    }
    let sock = tokio::net::UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| format!("bind cover socket: {e}"))?;
    let payload = vec![0xA5u8; payload_size];
    let interval = std::time::Duration::from_secs_f64(1.0 / packets_per_sec as f64);
    let mut sent = 0u64;
    loop {
        if let Some(max) = max_packets
            && sent >= max
        {
            break;
        }
        sock.send_to(&payload, target)
            .await
            .map_err(|e| format!("cover send: {e}"))?;
        sent += 1;
        if let Some(max) = max_packets
            && sent >= max
        {
            break;
        }
        tokio::time::sleep(interval).await;
    }
    Ok(sent)
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Session {
    /// Returns hop indexes whose PSK is older than `max_age_secs` (for periodic rekey loops).
    pub fn hops_needing_rekey(&self, max_age_secs: u64) -> Vec<usize> {
        if max_age_secs == 0 {
            return Vec::new();
        }
        let now = now_unix();
        self.hops
            .iter()
            .enumerate()
            .filter(|(_, h)| now.saturating_sub(h.last_rekey_unix) >= max_age_secs)
            .map(|(i, _)| i)
            .collect()
    }
}

fn split_host_port(addr: &str) -> Option<(String, String)> {
    if let Some(rest) = addr.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = tail.strip_prefix(':')?;
        return Some((host.to_string(), port.to_string()));
    }
    let (host, port) = addr.rsplit_once(':')?;
    if host.contains(':') {
        return None;
    }
    Some((host.to_string(), port.to_string()))
}
