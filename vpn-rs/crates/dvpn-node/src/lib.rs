//! Avalanche L1 dVPN Exit/Entry/Middle Node control plane:
//! - Hybrid X25519 + ML-KEM-768 + ML-DSA-65 PSK handshake & periodic rekeying
//! - Authenticated control-plane requests (connect, rekey, disconnect) bound to sessionSigner
//! - WireGuard peer lifecycle + real-time byte metering + safe IPv4 pool recycling
//! - Dual-rail (DVPN + USDC) EIP-712 VoucherClaim verification
//! - RAM-only session state (no-log policy) + chunked per-token batch settlement queue (max 64)

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use num_bigint::BigUint;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Value, json};
use tokio::sync::Semaphore;

use dvpn_pqc::{ClientHello, NodeIdentity, ServerHello};
use dvpn_voucher::{Claim, VoucherResult};
use dvpn_wireguard::Backend;

pub mod policy;

pub const MAX_BATCH_SIZE: usize = 64;
pub const MAX_REQUEST_BYTES: usize = 1 << 20; // 1 MiB DoS cap
pub const PRICING_VERSION: u16 = 1;
pub const BYTES_PER_GIB: u64 = 1 << 30;

fn ser_biguint<S: Serializer>(v: &BigUint, s: S) -> Result<S::Ok, S::Error> {
    // Go's math/big.Int marshals as an unquoted JSON number, so emit the raw token.
    let raw = serde_json::value::RawValue::from_string(v.to_string())
        .map_err(serde::ser::Error::custom)?;
    raw.serialize(s)
}

fn de_biguint<'de, D: Deserializer<'de>>(d: D) -> Result<BigUint, D::Error> {
    let val = Value::deserialize(d)?;
    match val {
        Value::Number(n) => n
            .to_string()
            .parse::<BigUint>()
            .map_err(serde::de::Error::custom),
        Value::String(s) => s.parse::<BigUint>().map_err(serde::de::Error::custom),
        _ => Err(serde::de::Error::custom("expected integer for uint256")),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenRate {
    pub symbol: String,
    pub token_address: String,
    pub decimals: u8,
    #[serde(serialize_with = "ser_biguint", deserialize_with = "de_biguint")]
    pub price_per_gb: BigUint,
    #[serde(serialize_with = "ser_biguint", deserialize_with = "de_biguint")]
    pub min_escrow: BigUint,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub chain_id: u64,
    pub settlement_addr: [u8; 20],
    pub operator_addr: [u8; 20],
    pub role: String, // ENTRY, MIDDLE, EXIT, ALL
    pub country_code: String,
    pub asn: u32,
    pub wg_iface: String,
    pub wg_endpoint: String,
    pub wg_pub_key: String,
    pub dns: String,
    pub rates: BTreeMap<[u8; 20], TokenRate>,
    pub allow_tolerance_b: u64,
    /// Reject voucher usage if the session's PSK hasn't been rotated within this many seconds (0 = off).
    pub max_psk_age_sec: u64,
    /// Optional bearer token protecting `GET /v1/batches` (None = endpoint locked).
    pub batches_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeInfoResponse {
    pub operator: String,
    pub role: String,
    pub country_code: String,
    pub asn: u32,
    pub wg_public_key: String,
    pub wg_endpoint: String,
    pub pq_suite: String,
    pub pq_identity_hash: String,
    pub rates: Vec<TokenRate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<policy::PolicyInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectRequest {
    pub session_id: String,
    pub token_address: String,
    pub session_signer: String,
    pub hop_max_amount: String,
    pub client_wg_pub: String,
    pub auth_sig_hex: String,
    pub client_hello: Option<ClientHello>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectResponse {
    pub session_id: String,
    pub server_wg_pub: String,
    pub wg_endpoint: String,
    pub assigned_ip: String,
    pub dns: String,
    pub server_hello: Option<ServerHello>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RekeyRequest {
    pub session_id: String,
    pub auth_sig_hex: String,
    pub client_hello: Option<ClientHello>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RekeyResponse {
    pub session_id: String,
    pub rekey_epoch: u64,
    pub server_hello: Option<ServerHello>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoucherJson {
    pub session_id: String,
    pub provider: String,
    pub token: String,
    pub nonce: u64,
    pub bytes_used: u64,
    pub cumulative_amount: String,
    pub expiry: u64,
    pub pricing_version: u16,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageRequest {
    pub voucher: VoucherJson,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageResponse {
    pub accepted: bool,
    pub metered_bytes: u64,
    pub last_nonce: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DisconnectRequest {
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_sig_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_voucher: Option<VoucherJson>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisconnectResponse {
    pub disconnected: bool,
    pub queued_batch: bool,
    pub token: String,
}

#[derive(Clone)]
struct ActiveSession {
    session_id: [u8; 32],
    token: [u8; 20],
    session_signer: [u8; 20],
    hop_max_amount: BigUint,
    price_per_gb: BigUint,
    client_wg_pub: String,
    assigned_ip: String,
    rekey_epoch: u64,
    last_rekey_at: u64,
    last_nonce: u64,
    last_bytes_used: u64,
    last_amount: BigUint,
    last_voucher: Option<Claim>,
}

struct Inner {
    sessions: HashMap<String, ActiveSession>,
    next_ip_host: u32,
    free_ips: Vec<String>,
    batch_queues: BTreeMap<[u8; 20], Vec<Claim>>,
}

struct RateBucket {
    tokens: f64,
    last: Instant,
}

pub struct Server {
    cfg: Config,
    identity: NodeIdentity,
    wg: Arc<dyn Backend>,
    inner: Mutex<Inner>,
    rate_buckets: Mutex<HashMap<IpAddr, RateBucket>>,
    rate_burst: f64,
    rate_refill_per_sec: f64,
    handshake_sem: Arc<Semaphore>,
    policy_manifest: Option<policy::PolicyManifest>,
}

impl Server {
    pub fn new(cfg: Config, identity: NodeIdentity, wg: Arc<dyn Backend>) -> Self {
        let mut cfg = cfg;
        if cfg.dns.is_empty() {
            cfg.dns = "1.1.1.1".to_string();
        }
        if cfg.allow_tolerance_b == 0 {
            cfg.allow_tolerance_b = 1 << 20; // 1 MiB header tolerance
        }
        Self {
            cfg,
            identity,
            wg,
            inner: Mutex::new(Inner {
                sessions: HashMap::new(),
                next_ip_host: 2, // 10.66.0.2 (10.66.0.1 is server gateway)
                free_ips: Vec::new(),
                batch_queues: BTreeMap::new(),
            }),
            rate_buckets: Mutex::new(HashMap::new()),
            rate_burst: 120.0,
            rate_refill_per_sec: 2.0,
            handshake_sem: Arc::new(Semaphore::new(32)),
            policy_manifest: None,
        }
    }

    /// Configures (or clears) the signed Merkle domain allowlist policy.
    pub fn set_policy_domains(&mut self, domains: Option<&[String]>) -> Result<(), String> {
        self.policy_manifest = match domains {
            Some(list) if !list.is_empty() => {
                Some(policy::create_policy_manifest(&self.identity, list)?)
            }
            _ => None,
        };
        Ok(())
    }

    /// Override per-IP token-bucket burst/refill (mainly for tests or stricter deployments).
    pub fn set_rate_limit(&mut self, burst: f64, refill_per_sec: f64) {
        self.rate_burst = burst.max(1.0);
        self.rate_refill_per_sec = refill_per_sec.max(0.0);
        self.rate_buckets.lock().unwrap().clear();
    }

    /// Override max concurrent expensive connect/rekey handshakes.
    pub fn set_max_concurrent_handshakes(&mut self, n: usize) {
        self.handshake_sem = Arc::new(Semaphore::new(n.max(1)));
    }

    fn allow_request(&self, ip: Option<IpAddr>) -> bool {
        let Some(ip) = ip else {
            return true;
        };
        let now = Instant::now();
        let mut buckets = self.rate_buckets.lock().unwrap();
        if buckets.len() > 4096 {
            buckets.retain(|_, b| now.duration_since(b.last) < Duration::from_secs(300));
        }
        let bucket = buckets.entry(ip).or_insert(RateBucket {
            tokens: self.rate_burst,
            last: now,
        });
        let elapsed = now.duration_since(bucket.last).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.rate_refill_per_sec).min(self.rate_burst);
        bucket.last = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    pub fn identity(&self) -> &NodeIdentity {
        &self.identity
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    pub fn queued_claims(&self, token: &[u8; 20]) -> Vec<Claim> {
        self.inner
            .lock()
            .unwrap()
            .batch_queues
            .get(token)
            .cloned()
            .unwrap_or_default()
    }

    /// Splits queued claims for a token into `Settlement.sol` `MAX_BATCH` (64) chunks.
    pub fn chunked_batches(&self, token: &[u8; 20]) -> Vec<Vec<Claim>> {
        let all = self.queued_claims(token);
        all.chunks(MAX_BATCH_SIZE).map(|c| c.to_vec()).collect()
    }

    /// Returns a valid non-broadcast, non-network /32 IP from 10.66.0.2..10.66.255.254.
    fn allocate_ip_locked(&self, inner: &mut Inner) -> Result<String, String> {
        if let Some(ip) = inner.free_ips.pop() {
            return Ok(ip);
        }
        while inner.next_ip_host <= 0xfffe {
            let host = inner.next_ip_host;
            let oct3 = (host >> 8) & 0xff;
            let oct4 = host & 0xff;
            inner.next_ip_host += 1;
            if oct4 == 0 || oct4 == 255 {
                continue;
            }
            return Ok(format!("10.66.{oct3}.{oct4}/32"));
        }
        Err("tunnel IP pool exhausted".to_string())
    }

    fn release_ip_locked(&self, inner: &mut Inner, ip: &str) {
        if !ip.is_empty() {
            inner.free_ips.push(ip.to_string());
        }
    }

    pub fn handler(self: &Arc<Self>) -> Router {
        Router::new()
            .route("/v1/info", get(handle_info))
            .route("/v1/probe", get(handle_probe))
            .route("/v1/policy/proof", get(handle_policy_proof))
            .route("/v1/session/connect", post(handle_connect))
            .route("/v1/session/rekey", post(handle_rekey))
            .route("/v1/session/usage", post(handle_usage))
            .route("/v1/session/disconnect", post(handle_disconnect))
            .route("/v1/batches", get(handle_batches))
            .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
            .layer(middleware::from_fn_with_state(
                self.clone(),
                rate_limit_middleware,
            ))
            .with_state(self.clone())
    }

    fn verify_voucher_locked(
        &self,
        sess: &ActiveSession,
        c: &Claim,
        metered_bytes: u64,
    ) -> VoucherResult<()> {
        let now_secs = now_unix();
        if self.cfg.max_psk_age_sec > 0 {
            let age = now_secs.saturating_sub(sess.last_rekey_at);
            if age >= self.cfg.max_psk_age_sec {
                return Err(format!(
                    "rekey required: PSK age {age}s exceeds {}s",
                    self.cfg.max_psk_age_sec
                ));
            }
        }
        if c.session_id != sess.session_id {
            return Err("voucher session_id mismatch".to_string());
        }
        if c.provider != self.cfg.operator_addr {
            return Err("voucher provider mismatch".to_string());
        }
        if c.token != sess.token {
            return Err("voucher token mismatch".to_string());
        }
        if c.pricing_version != PRICING_VERSION {
            return Err(format!(
                "voucher pricing_version {} != {}",
                c.pricing_version, PRICING_VERSION
            ));
        }
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if c.expiry < now_unix {
            return Err(format!(
                "voucher expired: expiry={} now={now_unix}",
                c.expiry
            ));
        }
        if c.nonce <= sess.last_nonce {
            return Err(format!(
                "voucher nonce {} must exceed {}",
                c.nonce, sess.last_nonce
            ));
        }
        if c.bytes_used < sess.last_bytes_used {
            return Err(format!(
                "voucher bytes_used {} < previous {}",
                c.bytes_used, sess.last_bytes_used
            ));
        }
        dvpn_voucher::validate_uint256(&c.cumulative_amount)?;
        if c.cumulative_amount == BigUint::default() || c.cumulative_amount > sess.hop_max_amount {
            return Err("voucher amount out of hop cap bounds".to_string());
        }
        if c.cumulative_amount < sess.last_amount {
            return Err(format!(
                "voucher amount {} < previous {}",
                c.cumulative_amount, sess.last_amount
            ));
        }
        let tol = self.cfg.allow_tolerance_b;
        if metered_bytes > tol && (c.bytes_used as u128 + tol as u128) < metered_bytes as u128 {
            return Err(format!(
                "voucher under-reports bytes: voucher={} metered={metered_bytes}",
                c.bytes_used
            ));
        }
        let expected_min =
            (BigUint::from(c.bytes_used) * &sess.price_per_gb) / BigUint::from(BYTES_PER_GIB);
        if c.cumulative_amount < expected_min {
            return Err(format!(
                "voucher amount {} below priced minimum {}",
                c.cumulative_amount, expected_min
            ));
        }

        let recovered =
            dvpn_voucher::recover_signer(self.cfg.chain_id, self.cfg.settlement_addr, c)?;
        if recovered != sess.session_signer {
            return Err(format!(
                "voucher signer mismatch: got {} want {}",
                dvpn_voucher::format_address(&recovered),
                dvpn_voucher::format_address(&sess.session_signer)
            ));
        }
        Ok(())
    }
}

fn write_json<T: Serialize>(status: StatusCode, v: &T) -> Response {
    let body = serde_json::to_vec(v).unwrap_or_else(|_| b"{}".to_vec());
    (status, [(header::CONTENT_TYPE, "application/json")], body).into_response()
}

fn write_err(status: StatusCode, msg: impl Into<String>) -> Response {
    write_json(status, &json!({"error": msg.into()}))
}

fn parse_json<T: for<'de> Deserialize<'de>>(body: &Bytes) -> Result<T, String> {
    serde_json::from_slice(body).map_err(|e| e.to_string())
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn too_many_requests(msg: &str) -> Response {
    let mut resp = write_err(StatusCode::TOO_MANY_REQUESTS, msg);
    resp.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    resp
}

async fn rate_limit_middleware(State(s): State<Arc<Server>>, req: Request, next: Next) -> Response {
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    if !s.allow_request(peer_ip) {
        return too_many_requests("rate limit exceeded");
    }
    let path = req.uri().path().to_string();
    if path == "/v1/session/connect" || path == "/v1/session/rekey" {
        let Ok(permit) = s.handshake_sem.clone().try_acquire_owned() else {
            return too_many_requests("too many concurrent handshakes");
        };
        let resp = next.run(req).await;
        drop(permit);
        return resp;
    }
    next.run(req).await
}

async fn handle_info(State(s): State<Arc<Server>>) -> Response {
    let id_hash = s.identity.identity_hash();
    let rates: Vec<TokenRate> = s.cfg.rates.values().cloned().collect();
    write_json(
        StatusCode::OK,
        &NodeInfoResponse {
            operator: dvpn_voucher::format_address(&s.cfg.operator_addr),
            role: s.cfg.role.clone(),
            country_code: s.cfg.country_code.clone(),
            asn: s.cfg.asn,
            wg_public_key: s.cfg.wg_pub_key.clone(),
            wg_endpoint: s.cfg.wg_endpoint.clone(),
            pq_suite: dvpn_pqc::SUITE_HYBRID_X25519_MLKEM768.to_string(),
            pq_identity_hash: format!("0x{}", hex::encode(id_hash)),
            rates,
            policy: s.policy_manifest.as_ref().map(|m| m.info.clone()),
        },
    )
}

#[derive(Deserialize)]
struct ProbeQuery {
    nonce: String,
}

async fn handle_probe(State(s): State<Arc<Server>>, Query(q): Query<ProbeQuery>) -> Response {
    let nonce = q.nonce;
    if nonce.is_empty()
        || nonce.len() > 128
        || !nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return write_err(
            StatusCode::BAD_REQUEST,
            "invalid nonce: use 1..128 chars of [A-Za-z0-9_-]",
        );
    }
    match s.identity.sign_probe(&nonce, now_unix()) {
        Ok(resp) => write_json(StatusCode::OK, &resp),
        Err(e) => write_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct PolicyProofQuery {
    domain: String,
}

async fn handle_policy_proof(
    State(s): State<Arc<Server>>,
    Query(q): Query<PolicyProofQuery>,
) -> Response {
    let Some(manifest) = &s.policy_manifest else {
        return write_err(
            StatusCode::NOT_FOUND,
            "no exit policy configured on this node",
        );
    };
    let domain = match policy::normalize_domain(&q.domain) {
        Ok(d) => d,
        Err(e) => return write_err(StatusCode::BAD_REQUEST, e),
    };
    match policy::generate_domain_proof(&manifest.domains, &domain) {
        Ok(proof) => write_json(StatusCode::OK, &proof),
        Err(e) => write_err(StatusCode::NOT_FOUND, e),
    }
}

async fn handle_connect(State(s): State<Arc<Server>>, body: Bytes) -> Response {
    let req: ConnectRequest = match parse_json(&body) {
        Ok(r) => r,
        Err(e) => return write_err(StatusCode::BAD_REQUEST, format!("invalid json: {e}")),
    };
    let Some(client_hello) = req.client_hello.clone() else {
        return write_err(
            StatusCode::BAD_REQUEST,
            "missing client_hello or client_wg_pub",
        );
    };
    if req.client_wg_pub.is_empty() {
        return write_err(
            StatusCode::BAD_REQUEST,
            "missing client_hello or client_wg_pub",
        );
    }
    let sid = match parse_bytes32_hex(&req.session_id) {
        Ok(v) => v,
        Err(e) => return write_err(StatusCode::BAD_REQUEST, format!("invalid session_id: {e}")),
    };
    let tok_addr = match dvpn_voucher::parse_address_hex(&req.token_address) {
        Ok(v) => v,
        Err(e) => {
            return write_err(
                StatusCode::BAD_REQUEST,
                format!("invalid token_address: {e}"),
            );
        }
    };
    let Some(rate) = s.cfg.rates.get(&tok_addr) else {
        return write_err(
            StatusCode::BAD_REQUEST,
            "unsupported payment token on this node",
        );
    };
    let signer_addr = match dvpn_voucher::parse_address_hex(&req.session_signer) {
        Ok(v) => v,
        Err(e) => {
            return write_err(
                StatusCode::BAD_REQUEST,
                format!("invalid session_signer: {e}"),
            );
        }
    };
    let hop_max = match req.hop_max_amount.parse::<BigUint>() {
        Ok(v) if v != BigUint::default() && dvpn_voucher::validate_uint256(&v).is_ok() => v,
        _ => return write_err(StatusCode::BAD_REQUEST, "invalid hop_max_amount"),
    };

    let auth_sig = match hex::decode(
        req.auth_sig_hex
            .strip_prefix("0x")
            .unwrap_or(&req.auth_sig_hex),
    ) {
        Ok(v) => v,
        Err(_) => return write_err(StatusCode::UNAUTHORIZED, "invalid auth_sig_hex"),
    };
    if let Err(e) = dvpn_voucher::verify_control_action(
        signer_addr,
        "connect",
        &req.session_id,
        client_hello.rekey_epoch,
        &req.client_wg_pub,
        &auth_sig,
    ) {
        return write_err(
            StatusCode::UNAUTHORIZED,
            format!("connect auth failed: {e}"),
        );
    }

    let (sh, psk) = match dvpn_pqc::respond_hybrid(&s.identity, &client_hello) {
        Ok(v) => v,
        Err(e) => {
            return write_err(
                StatusCode::BAD_REQUEST,
                format!("hybrid PQ handshake failed: {e}"),
            );
        }
    };

    let mut inner = s.inner.lock().unwrap();
    if inner.sessions.contains_key(&req.session_id) {
        return write_err(StatusCode::CONFLICT, "session already active");
    }
    let assigned_ip = match s.allocate_ip_locked(&mut inner) {
        Ok(ip) => ip,
        Err(e) => return write_err(StatusCode::SERVICE_UNAVAILABLE, e),
    };

    if let Err(e) = s.wg.add_or_update_peer(
        &s.cfg.wg_iface,
        &req.client_wg_pub,
        &dvpn_pqc::format_wireguard_psk(&psk),
        &assigned_ip,
    ) {
        s.release_ip_locked(&mut inner, &assigned_ip);
        return write_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("wireguard add peer failed: {e}"),
        );
    }

    inner.sessions.insert(
        req.session_id.clone(),
        ActiveSession {
            session_id: sid,
            token: tok_addr,
            session_signer: signer_addr,
            hop_max_amount: hop_max,
            price_per_gb: rate.price_per_gb.clone(),
            client_wg_pub: req.client_wg_pub.clone(),
            assigned_ip: assigned_ip.clone(),
            rekey_epoch: client_hello.rekey_epoch,
            last_rekey_at: now_unix(),
            last_nonce: 0,
            last_bytes_used: 0,
            last_amount: BigUint::default(),
            last_voucher: None,
        },
    );
    drop(inner);

    write_json(
        StatusCode::OK,
        &ConnectResponse {
            session_id: req.session_id,
            server_wg_pub: s.cfg.wg_pub_key.clone(),
            wg_endpoint: s.cfg.wg_endpoint.clone(),
            assigned_ip,
            dns: s.cfg.dns.clone(),
            server_hello: Some(sh),
        },
    )
}

async fn handle_rekey(State(s): State<Arc<Server>>, body: Bytes) -> Response {
    let req: RekeyRequest = match parse_json(&body) {
        Ok(r) => r,
        Err(_) => return write_err(StatusCode::BAD_REQUEST, "invalid rekey request"),
    };
    if req.client_hello.is_none() {
        return write_err(StatusCode::BAD_REQUEST, "invalid rekey request");
    }
    let client_hello = req.client_hello.clone().unwrap();
    let auth_sig = match hex::decode(
        req.auth_sig_hex
            .strip_prefix("0x")
            .unwrap_or(&req.auth_sig_hex),
    ) {
        Ok(v) => v,
        Err(_) => return write_err(StatusCode::UNAUTHORIZED, "invalid auth_sig_hex"),
    };

    let mut inner = s.inner.lock().unwrap();
    let Some(sess) = inner.sessions.get(&req.session_id).cloned() else {
        return write_err(StatusCode::NOT_FOUND, "session not found");
    };
    if let Err(e) = dvpn_voucher::verify_control_action(
        sess.session_signer,
        "rekey",
        &req.session_id,
        client_hello.rekey_epoch,
        &sess.client_wg_pub,
        &auth_sig,
    ) {
        return write_err(StatusCode::UNAUTHORIZED, format!("rekey auth failed: {e}"));
    }
    if client_hello.rekey_epoch <= sess.rekey_epoch {
        return write_err(
            StatusCode::BAD_REQUEST,
            "rekey_epoch must strictly increase",
        );
    }
    let (sh, new_psk) = match dvpn_pqc::respond_hybrid(&s.identity, &client_hello) {
        Ok(v) => v,
        Err(e) => {
            return write_err(
                StatusCode::BAD_REQUEST,
                format!("rekey handshake failed: {e}"),
            );
        }
    };
    if let Err(e) = s.wg.rotate_psk(
        &s.cfg.wg_iface,
        &sess.client_wg_pub,
        &dvpn_pqc::format_wireguard_psk(&new_psk),
    ) {
        return write_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("wireguard rotate psk failed: {e}"),
        );
    }
    let new_epoch = client_hello.rekey_epoch;
    if let Some(sess) = inner.sessions.get_mut(&req.session_id) {
        sess.rekey_epoch = new_epoch;
        sess.last_rekey_at = now_unix();
    }
    drop(inner);

    write_json(
        StatusCode::OK,
        &RekeyResponse {
            session_id: req.session_id,
            rekey_epoch: new_epoch,
            server_hello: Some(sh),
        },
    )
}

async fn handle_usage(State(s): State<Arc<Server>>, body: Bytes) -> Response {
    let req: UsageRequest = match parse_json(&body) {
        Ok(r) => r,
        Err(_) => return write_err(StatusCode::BAD_REQUEST, "invalid usage json"),
    };
    let claim = match decode_voucher_json(&req.voucher) {
        Ok(c) => c,
        Err(e) => return write_err(StatusCode::BAD_REQUEST, e),
    };

    let mut inner = s.inner.lock().unwrap();
    let Some(sess) = inner.sessions.get(&req.voucher.session_id).cloned() else {
        return write_err(StatusCode::NOT_FOUND, "session not found");
    };
    let usage = match s.wg.read_usage(&s.cfg.wg_iface, &sess.client_wg_pub) {
        Ok(u) => u,
        Err(e) => {
            return write_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("read wg usage: {e}"),
            );
        }
    };
    if let Err(e) = s.verify_voucher_locked(&sess, &claim, usage.total_bytes()) {
        return write_err(StatusCode::UNAUTHORIZED, e);
    }
    if let Some(sess) = inner.sessions.get_mut(&req.voucher.session_id) {
        sess.last_nonce = claim.nonce;
        sess.last_bytes_used = claim.bytes_used;
        sess.last_amount = claim.cumulative_amount.clone();
        sess.last_voucher = Some(claim.clone());
    }
    drop(inner);

    write_json(
        StatusCode::OK,
        &UsageResponse {
            accepted: true,
            metered_bytes: usage.total_bytes(),
            last_nonce: claim.nonce,
        },
    )
}

async fn handle_disconnect(State(s): State<Arc<Server>>, body: Bytes) -> Response {
    let req: DisconnectRequest = match parse_json(&body) {
        Ok(r) => r,
        Err(_) => return write_err(StatusCode::BAD_REQUEST, "invalid disconnect json"),
    };

    let mut inner = s.inner.lock().unwrap();
    let Some(sess) = inner.sessions.get(&req.session_id).cloned() else {
        return write_err(StatusCode::NOT_FOUND, "session not found");
    };

    if let Some(fv) = &req.final_voucher {
        let claim = match decode_voucher_json(fv) {
            Ok(c) => c,
            Err(e) => return write_err(StatusCode::BAD_REQUEST, e),
        };
        let usage =
            s.wg.read_usage(&s.cfg.wg_iface, &sess.client_wg_pub)
                .unwrap_or_default();
        if let Err(e) = s.verify_voucher_locked(&sess, &claim, usage.total_bytes()) {
            return write_err(StatusCode::UNAUTHORIZED, e);
        }
        if let Some(active) = inner.sessions.get_mut(&req.session_id) {
            active.last_nonce = claim.nonce;
            active.last_bytes_used = claim.bytes_used;
            active.last_amount = claim.cumulative_amount.clone();
            active.last_voucher = Some(claim);
        }
    } else {
        let raw_sig = req.auth_sig_hex.clone().unwrap_or_default();
        let auth_sig = match hex::decode(raw_sig.strip_prefix("0x").unwrap_or(&raw_sig)) {
            Ok(v) => v,
            Err(_) => {
                return write_err(
                    StatusCode::UNAUTHORIZED,
                    "disconnect requires final_voucher or valid auth_sig_hex",
                );
            }
        };
        if let Err(e) = dvpn_voucher::verify_control_action(
            sess.session_signer,
            "disconnect",
            &req.session_id,
            sess.rekey_epoch,
            &sess.client_wg_pub,
            &auth_sig,
        ) {
            return write_err(
                StatusCode::UNAUTHORIZED,
                format!("disconnect auth failed: {e}"),
            );
        }
    }

    let _ = s.wg.remove_peer(&s.cfg.wg_iface, &sess.client_wg_pub);
    s.release_ip_locked(&mut inner, &sess.assigned_ip);

    let mut queued = false;
    let final_voucher = inner
        .sessions
        .get(&req.session_id)
        .and_then(|active| active.last_voucher.clone());
    if let Some(v) = final_voucher
        && v.cumulative_amount > BigUint::default()
    {
        inner.batch_queues.entry(sess.token).or_default().push(v);
        queued = true;
    }
    let tok_hex = dvpn_voucher::format_address(&sess.token);
    inner.sessions.remove(&req.session_id);
    drop(inner);

    write_json(
        StatusCode::OK,
        &DisconnectResponse {
            disconnected: true,
            queued_batch: queued,
            token: tok_hex,
        },
    )
}

async fn handle_batches(State(s): State<Arc<Server>>, headers: HeaderMap) -> Response {
    let Some(expected) = s.cfg.batches_token.as_deref() else {
        return write_err(
            StatusCode::FORBIDDEN,
            "batches endpoint locked: configure --batches-token",
        );
    };
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .or_else(|| {
            headers
                .get("x-api-key")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
        });
    if !matches!(provided, Some(p) if constant_time_eq(p.as_bytes(), expected.as_bytes())) {
        return write_err(StatusCode::UNAUTHORIZED, "invalid batches token");
    }
    let tokens: Vec<[u8; 20]> = s
        .inner
        .lock()
        .unwrap()
        .batch_queues
        .keys()
        .copied()
        .collect();
    let mut out: BTreeMap<String, Vec<Vec<VoucherJson>>> = BTreeMap::new();
    for tok in tokens {
        let chunks = s.chunked_batches(&tok);
        let encoded: Vec<Vec<VoucherJson>> = chunks
            .iter()
            .map(|ch| ch.iter().map(encode_voucher_json).collect())
            .collect();
        out.insert(dvpn_voucher::format_address(&tok), encoded);
    }
    write_json(StatusCode::OK, &out)
}

pub fn encode_voucher_json(c: &Claim) -> VoucherJson {
    VoucherJson {
        session_id: format!("0x{}", hex::encode(c.session_id)),
        provider: dvpn_voucher::format_address(&c.provider),
        token: dvpn_voucher::format_address(&c.token),
        nonce: c.nonce,
        bytes_used: c.bytes_used,
        cumulative_amount: c.cumulative_amount.to_string(),
        expiry: c.expiry,
        pricing_version: c.pricing_version,
        signature_hex: format!("0x{}", hex::encode(&c.signature)),
    }
}

pub fn decode_voucher_json(v: &VoucherJson) -> VoucherResult<Claim> {
    let sid = parse_bytes32_hex(&v.session_id)?;
    let prov = dvpn_voucher::parse_address_hex(&v.provider)?;
    let tok = dvpn_voucher::parse_address_hex(&v.token)?;
    let amt = match v.cumulative_amount.parse::<BigUint>() {
        Ok(a) if dvpn_voucher::validate_uint256(&a).is_ok() => a,
        _ => return Err("invalid uint256 cumulative_amount".to_string()),
    };
    let sig = hex::decode(
        v.signature_hex
            .strip_prefix("0x")
            .unwrap_or(&v.signature_hex),
    )
    .map_err(|e| e.to_string())?;
    Ok(Claim {
        session_id: sid,
        provider: prov,
        token: tok,
        nonce: v.nonce,
        bytes_used: v.bytes_used,
        cumulative_amount: amt,
        expiry: v.expiry,
        pricing_version: v.pricing_version,
        signature: sig,
    })
}

pub fn parse_bytes32_hex(s: &str) -> VoucherResult<[u8; 32]> {
    let raw = hex::decode(s.strip_prefix("0x").unwrap_or(s))
        .map_err(|_| format!("expected 32-byte hex: {s:?}"))?;
    if raw.len() != 32 {
        return Err(format!("expected 32-byte hex: {s:?}"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

/// Re-exported for `dvpn-node` binary convenience.
pub use dvpn_pqc::SUITE_HYBRID_X25519_MLKEM768;

/// Persistent node identity and WireGuard keys.
pub mod keys {
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::path::{Path, PathBuf};

    use dvpn_pqc::NodeIdentity;
    use dvpn_wireguard::{generate_keypair, keypair_from_private_base64};

    const IDENTITY_FILE: &str = "node-mldsa.seed";
    const WG_KEY_FILE: &str = "wireguard.key";

    #[derive(Clone)]
    pub struct NodeKeys {
        pub identity: NodeIdentity,
        pub wg_private_key: String,
        pub wg_public_key: String,
    }

    fn write_secret_file(path: &Path, contents: &str) -> Result<(), String> {
        #[cfg(unix)]
        let options = {
            use std::os::unix::fs::OpenOptionsExt;
            let mut o = OpenOptions::new();
            o.write(true).create(true).truncate(true).mode(0o600);
            o
        };
        #[cfg(not(unix))]
        let options = {
            let mut o = OpenOptions::new();
            o.write(true).create(true).truncate(true);
            o
        };
        let mut file = options
            .open(path)
            .map_err(|e| format!("open {}: {e}", path.display()))?;
        file.write_all(contents.as_bytes())
            .map_err(|e| format!("write {}: {e}", path.display()))?;
        file.sync_all()
            .map_err(|e| format!("sync {}: {e}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("chmod {}: {e}", path.display()))?;
        }
        Ok(())
    }

    /// Loads persisted ML-DSA-65 identity + WireGuard keypair from `dir`,
    /// creating and saving fresh keys (mode 0600) on first run.
    pub fn load_or_create_node_keys(dir: impl AsRef<Path>) -> Result<NodeKeys, String> {
        let dir = dir.as_ref();
        fs::create_dir_all(dir).map_err(|e| format!("create keys dir {}: {e}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("chmod {}: {e}", dir.display()))?;
        }

        let id_path = dir.join(IDENTITY_FILE);
        let identity = if id_path.exists() {
            let raw = fs::read_to_string(&id_path)
                .map_err(|e| format!("read {}: {e}", id_path.display()))?;
            let bytes = hex::decode(raw.trim())
                .map_err(|e| format!("invalid {} hex: {e}", id_path.display()))?;
            let seed: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| format!("invalid {} length: expected 32 bytes", id_path.display()))?;
            NodeIdentity::from_seed(&seed)
        } else {
            let identity = NodeIdentity::generate().map_err(|e| e.to_string())?;
            let seed = identity.seed();
            write_secret_file(&id_path, &format!("{}\n", hex::encode(seed)))?;
            identity
        };

        let wg_path = dir.join(WG_KEY_FILE);
        let (wg_private_key, wg_public_key) = if wg_path.exists() {
            let raw = fs::read_to_string(&wg_path)
                .map_err(|e| format!("read {}: {e}", wg_path.display()))?;
            keypair_from_private_base64(raw.trim())?
        } else {
            let (priv_b64, pub_b64) = generate_keypair()?;
            write_secret_file(&wg_path, &format!("{priv_b64}\n"))?;
            (priv_b64, pub_b64)
        };

        Ok(NodeKeys {
            identity,
            wg_private_key,
            wg_public_key,
        })
    }

    /// Returns the expected key file paths inside `dir` (useful for docs/ops checks).
    pub fn key_paths(dir: impl AsRef<Path>) -> (PathBuf, PathBuf) {
        let dir = dir.as_ref();
        (dir.join(IDENTITY_FILE), dir.join(WG_KEY_FILE))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn creates_then_reloads_identical_node_keys() {
            let dir = tempfile::tempdir().unwrap();
            let a = load_or_create_node_keys(dir.path()).unwrap();
            let b = load_or_create_node_keys(dir.path()).unwrap();
            assert_eq!(a.identity.identity_hash(), b.identity.identity_hash());
            assert_eq!(a.wg_private_key, b.wg_private_key);
            assert_eq!(a.wg_public_key, b.wg_public_key);
            let (id_path, wg_path) = key_paths(dir.path());
            assert!(id_path.exists() && wg_path.exists());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&wg_path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
            }
        }
    }
}
