use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::StatusCode;
use num_bigint::BigUint;

use dvpn_chain::{RpcClient, WalletTier};
use dvpn_client::{HopTarget, connect_circuit, probe_node, run_cover_traffic};
use dvpn_node::{Config, DisconnectRequest, RekeyRequest, Server, TokenRate};
use dvpn_pqc::{NodeIdentity, new_client_hello};
use dvpn_voucher::{
    Claim, NATIVE_DVPN_ADDRESS, digest, format_address, generate_signer_key, keccak256,
    parse_address_hex, sign,
};
use dvpn_wireguard::{Backend, MockBackend, generate_keypair};

struct TestServer {
    url: String,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn spawn_server(srv: Arc<Server>) -> TestServer {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = srv.handler();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    TestServer {
        url: format!("http://{addr}"),
        handle,
    }
}

fn build_rates(usdc: [u8; 20]) -> BTreeMap<[u8; 20], TokenRate> {
    let mut rates = BTreeMap::new();
    rates.insert(
        NATIVE_DVPN_ADDRESS,
        TokenRate {
            symbol: "DVPN".to_string(),
            token_address: format_address(&NATIVE_DVPN_ADDRESS),
            decimals: 18,
            price_per_gb: BigUint::from(50_000_000_000_000_000u64),
            min_escrow: BigUint::from(100_000_000_000_000_000u64),
        },
    );
    rates.insert(
        usdc,
        TokenRate {
            symbol: "USDC".to_string(),
            token_address: format_address(&usdc),
            decimals: 6,
            price_per_gb: BigUint::from(100_000u64), // $0.10 / GiB
            min_escrow: BigUint::from(250_000u64),
        },
    );
    rates
}

#[allow(clippy::too_many_arguments)]
fn base_config(
    chain_id: u64,
    settlement: [u8; 20],
    operator: [u8; 20],
    role: &str,
    country: &str,
    asn: u32,
    wg_endpoint: &str,
    wg_pub: String,
    rates: BTreeMap<[u8; 20], TokenRate>,
) -> Config {
    Config {
        chain_id,
        settlement_addr: settlement,
        operator_addr: operator,
        role: role.to_string(),
        country_code: country.to_string(),
        asn,
        wg_iface: "wg0".to_string(),
        wg_endpoint: wg_endpoint.to_string(),
        wg_pub_key: wg_pub,
        dns: String::new(),
        rates,
        allow_tolerance_b: 0,
        max_psk_age_sec: 0,
        batches_token: None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn end_to_end_2hop_usdc_hybrid_pq_rekey_metering_and_batch_queue() {
    const CHAIN_ID: u64 = 42661;
    let settlement = parse_address_hex("0x1111111111111111111111111111111111111111").unwrap();
    let usdc = parse_address_hex("0x3333333333333333333333333333333333333333").unwrap();
    let entry_op = parse_address_hex("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
    let exit_op = parse_address_hex("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap();

    let entry_id = NodeIdentity::generate().unwrap();
    let exit_id = NodeIdentity::generate().unwrap();
    let entry_hash = entry_id.identity_hash();
    let exit_hash = exit_id.identity_hash();

    let (_, entry_wg_pub) = generate_keypair().unwrap();
    let (_, exit_wg_pub) = generate_keypair().unwrap();
    let entry_wg = Arc::new(MockBackend::new());
    let exit_wg = Arc::new(MockBackend::new());
    let rates = build_rates(usdc);

    let entry_srv = Arc::new(Server::new(
        base_config(
            CHAIN_ID,
            settlement,
            entry_op,
            "ENTRY",
            "SG",
            13335,
            "203.0.113.10:51820",
            entry_wg_pub,
            rates.clone(),
        ),
        entry_id,
        entry_wg.clone() as Arc<dyn Backend>,
    ));
    let exit_srv = Arc::new(Server::new(
        base_config(
            CHAIN_ID,
            settlement,
            exit_op,
            "EXIT",
            "JP",
            2516,
            "198.51.100.20:51820",
            exit_wg_pub,
            rates,
        ),
        exit_id,
        exit_wg.clone() as Arc<dyn Backend>,
    ));

    let entry_http = spawn_server(entry_srv.clone()).await;
    let exit_http = spawn_server(exit_srv.clone()).await;

    let (signer_priv, _) = generate_signer_key().unwrap();
    let session_id = keccak256(&[b"e2e-2hop-usdc-session"]);

    let mut sess = connect_circuit(
        CHAIN_ID,
        settlement,
        session_id,
        usdc,
        &signer_priv,
        vec![
            HopTarget {
                control_url: entry_http.url.clone(),
                expected_identity_hash: Some(entry_hash),
                hop_max_amount: BigUint::from(200_000u32),
            },
            HopTarget {
                control_url: exit_http.url.clone(),
                expected_identity_hash: Some(exit_hash),
                hop_max_amount: BigUint::from(500_000u32),
            },
        ],
        true,
    )
    .await
    .expect("ConnectCircuit 2-hop");

    // Outer hop (Entry) routes only Exit endpoint IP; Exit routes 0.0.0.0/0.
    assert!(
        sess.hops[0]
            .wg_config_text
            .contains("AllowedIPs = 198.51.100.20/32"),
        "Entry hop should route only Exit IP:\n{}",
        sess.hops[0].wg_config_text
    );
    assert!(
        sess.hops[1]
            .wg_config_text
            .contains("AllowedIPs = 0.0.0.0/0, ::/0"),
        "Exit hop should route full dual-stack tunnel (IPv6 leak protection):\n{}",
        sess.hops[1].wg_config_text
    );

    // Hybrid PQ PSK matches on both Entry & Exit WireGuard backends.
    let entry_psk = entry_wg.get_peer_psk(&sess.hops[0].client_wg_pub);
    assert_eq!(
        entry_psk.as_deref(),
        Some(dvpn_pqc::format_wireguard_psk(&sess.hops[0].psk).as_str())
    );
    let exit_psk = exit_wg.get_peer_psk(&sess.hops[1].client_wg_pub);
    assert_eq!(
        exit_psk.as_deref(),
        Some(dvpn_pqc::format_wireguard_psk(&sess.hops[1].psk).as_str())
    );

    // Rotate Exit PQ PSK (epoch 2) and confirm WireGuard PSK updated identically on both sides.
    sess.hops[1].last_rekey_unix = 1;
    assert_eq!(sess.hops_needing_rekey(60), vec![1]);
    let old_exit_psk = sess.hops[1].psk;
    let new_exit_psk = sess.rekey_hop(1).await.expect("RekeyHop");
    assert!(sess.hops_needing_rekey(60).is_empty());
    assert_ne!(new_exit_psk, old_exit_psk, "expected fresh rotated PSK");
    assert_eq!(
        exit_wg.get_peer_psk(&sess.hops[1].client_wg_pub).as_deref(),
        Some(dvpn_pqc::format_wireguard_psk(&new_exit_psk).as_str()),
        "Exit WireGuard PSK not rotated"
    );

    // Simulate 512 MiB of tunnel traffic on both hops and submit signed rolling USDC vouchers.
    let half_gib: u64 = 512 << 20;
    entry_wg
        .add_simulated_traffic(&sess.hops[0].client_wg_pub, half_gib / 2, half_gib / 2)
        .unwrap();
    exit_wg
        .add_simulated_traffic(&sess.hops[1].client_wg_pub, half_gib / 2, half_gib / 2)
        .unwrap();

    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    let (u_entry, _) = sess
        .send_signed_usage(0, half_gib, &BigUint::from(50_000u32), exp)
        .await
        .expect("Entry usage");
    assert!(u_entry.accepted);
    assert_eq!(u_entry.metered_bytes, half_gib);
    let (u_exit, _) = sess
        .send_signed_usage(1, half_gib, &BigUint::from(60_000u32), exp)
        .await
        .expect("Exit usage");
    assert!(u_exit.accepted);
    assert_eq!(u_exit.metered_bytes, half_gib);

    // Disconnect both hops with final signed USDC vouchers -> queued for Settlement.submitBatch().
    let (d_entry, _) = sess
        .disconnect_hop(0, half_gib, &BigUint::from(55_000u32), exp)
        .await
        .expect("Entry disconnect");
    assert!(d_entry.disconnected && d_entry.queued_batch);
    let (d_exit, _) = sess
        .disconnect_hop(1, half_gib, &BigUint::from(75_000u32), exp)
        .await
        .expect("Exit disconnect");
    assert!(d_exit.disconnected && d_exit.queued_batch);

    assert_eq!(entry_srv.queued_claims(&usdc).len(), 1);
    assert_eq!(exit_srv.queued_claims(&usdc).len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn security_regressions_auth_expired_overflow_and_ip_recycling() {
    const CHAIN_ID: u64 = 42661;
    let settlement = parse_address_hex("0x1111111111111111111111111111111111111111").unwrap();
    let usdc = parse_address_hex("0x3333333333333333333333333333333333333333").unwrap();
    let op_addr = parse_address_hex("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap();

    let node_id = NodeIdentity::generate().unwrap();
    let (_, wg_pub) = generate_keypair().unwrap();
    let wg_backend = Arc::new(MockBackend::new());

    let srv = Arc::new(Server::new(
        base_config(
            CHAIN_ID,
            settlement,
            op_addr,
            "EXIT",
            "SG",
            13335,
            "198.51.100.20:51820",
            wg_pub,
            build_rates(usdc),
        ),
        node_id,
        wg_backend as Arc<dyn Backend>,
    ));
    let ts = spawn_server(srv).await;
    let http = reqwest::Client::new();

    let (signer_priv, _) = generate_signer_key().unwrap();
    let sid1 = keccak256(&[b"sec-session-1"]);
    let mut sess = connect_circuit(
        CHAIN_ID,
        settlement,
        sid1,
        usdc,
        &signer_priv,
        vec![HopTarget {
            control_url: ts.url.clone(),
            expected_identity_hash: None,
            hop_max_amount: BigUint::from(500_000u32),
        }],
        true,
    )
    .await
    .expect("ConnectCircuit");
    let first_ip = sess.hops[0].assigned_ip.clone();

    // 1. Unauthenticated /v1/session/rekey MUST return 401.
    let (_, fake_ch) = new_client_hello(&sess.session_id_hex, 2).unwrap();
    let body = RekeyRequest {
        session_id: sess.session_id_hex.clone(),
        auth_sig_hex: "0x00".to_string(),
        client_hello: Some(fake_ch),
    };
    let resp = http
        .post(format!("{}/v1/session/rekey", ts.url))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Unauthenticated /v1/session/disconnect without final voucher MUST return 401.
    let disc = DisconnectRequest {
        session_id: sess.session_id_hex.clone(),
        ..Default::default()
    };
    let resp2 = http
        .post(format!("{}/v1/session/disconnect", ts.url))
        .json(&disc)
        .send()
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::UNAUTHORIZED);

    // 3. Expired voucher MUST be rejected (401).
    assert!(
        sess.send_signed_usage(0, 10 << 20, &BigUint::from(50_000u32), 1)
            .await
            .is_err(),
        "expected expired voucher to be rejected"
    );

    // 4. Valid usage followed by shrinking cumulativeAmount MUST be rejected.
    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    sess.send_signed_usage(0, 10 << 20, &BigUint::from(100_000u32), exp)
        .await
        .expect("valid usage failed");
    assert!(
        sess.send_signed_usage(0, 10 << 20, &BigUint::from(50_000u32), exp)
            .await
            .is_err(),
        "expected shrinking cumulativeAmount to be rejected"
    );

    // 5. >256-bit cumulative_amount MUST return 400 without panicking.
    let overflow_json = format!(
        r#"{{"voucher":{{"session_id":"{}","provider":"{}","token":"{}","nonce":99,"bytes_used":100,"cumulative_amount":"99999999999999999999999999999999999999999999999999999999999999999999999999999999","expiry":2000000000,"pricing_version":1,"signature_hex":"0x00"}}}}"#,
        sess.session_id_hex,
        format_address(&op_addr),
        format_address(&usdc)
    );
    let resp3 = http
        .post(format!("{}/v1/session/usage", ts.url))
        .header("content-type", "application/json")
        .body(overflow_json)
        .send()
        .await
        .unwrap();
    assert_eq!(resp3.status(), StatusCode::BAD_REQUEST);

    // 6. Disconnect cleanly and confirm IP is recycled to next session.
    sess.disconnect_hop(0, 10 << 20, &BigUint::from(100_000u32), exp)
        .await
        .expect("DisconnectHop");
    let sid2 = keccak256(&[b"sec-session-2"]);
    let sess2 = connect_circuit(
        CHAIN_ID,
        settlement,
        sid2,
        usdc,
        &signer_priv,
        vec![HopTarget {
            control_url: ts.url.clone(),
            expected_identity_hash: None,
            hop_max_amount: BigUint::from(500_000u32),
        }],
        true,
    )
    .await
    .expect("ConnectCircuit 2");
    assert_eq!(
        sess2.hops[0].assigned_ip, first_ip,
        "expected disconnected IP to be recycled"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn signed_policy_attestation_and_domain_proofs() {
    let settlement = parse_address_hex("0x1111111111111111111111111111111111111111").unwrap();
    let usdc = parse_address_hex("0x3333333333333333333333333333333333333333").unwrap();
    let op = parse_address_hex("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap();
    let (_, wg_pub) = generate_keypair().unwrap();
    let mut srv = Server::new(
        base_config(
            42661,
            settlement,
            op,
            "EXIT",
            "SG",
            13335,
            "198.51.100.20:51820",
            wg_pub,
            build_rates(usdc),
        ),
        NodeIdentity::generate().unwrap(),
        Arc::new(MockBackend::new()) as Arc<dyn Backend>,
    );
    srv.set_policy_domains(Some(&[
        "example.com".to_string(),
        "docs.example.com".to_string(),
        "api.example.com".to_string(),
    ]))
    .unwrap();
    let ts = spawn_server(Arc::new(srv)).await;
    let http = reqwest::Client::new();
    let info = dvpn_client::fetch_node_info(&http, &ts.url).await.unwrap();
    let policy = info.policy.expect("policy info");
    dvpn_node::policy::verify_policy_attestation(&info.pq_identity_hash, &policy).unwrap();
    assert_eq!(policy.domain_count, 3);
    let proof: dvpn_node::policy::DomainProof = http
        .get(format!(
            "{}/v1/policy/proof?domain=docs.example.com",
            ts.url
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(dvpn_node::policy::verify_domain_proof(
        &proof,
        &policy.domains_merkle_root
    ));
    assert!(!dvpn_node::policy::verify_domain_proof(
        &proof,
        &format!("0x{}", "00".repeat(32))
    ));
    let resp = http
        .get(format!("{}/v1/policy/proof?domain=evil.com", ts.url))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread")]
async fn cover_traffic_sends_fixed_size_packets() {
    let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = receiver.local_addr().unwrap();
    let sent = run_cover_traffic(addr, 200, 512, Some(4)).await.unwrap();
    assert_eq!(sent, 4);
    let mut buf = [0u8; 2048];
    for _ in 0..4 {
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            receiver.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(n, 512);
        assert!(buf[..n].iter().all(|b| *b == 0xA5));
    }
    assert!(run_cover_traffic(addr, 0, 512, Some(1)).await.is_err());
    assert!(run_cover_traffic(addr, 10, 8, Some(1)).await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn signed_probe_liveness_and_scoring() {
    let settlement = parse_address_hex("0x1111111111111111111111111111111111111111").unwrap();
    let usdc = parse_address_hex("0x3333333333333333333333333333333333333333").unwrap();
    let op = parse_address_hex("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap();
    let id = NodeIdentity::generate().unwrap();
    let identity_hash = id.identity_hash();
    let (_, wg_pub) = generate_keypair().unwrap();
    let srv = Arc::new(Server::new(
        base_config(
            42661,
            settlement,
            op,
            "EXIT",
            "SG",
            13335,
            "198.51.100.20:51820",
            wg_pub,
            build_rates(usdc),
        ),
        id,
        Arc::new(MockBackend::new()) as Arc<dyn Backend>,
    ));
    let ts = spawn_server(srv).await;
    let http = reqwest::Client::new();
    let report = probe_node(&http, &ts.url, Some(&identity_hash), 2)
        .await
        .expect("probe");
    assert_eq!(report.rounds, 2);
    assert_eq!(report.successes, 2, "errors: {:?}", report.errors);
    assert!(report.score >= 70.0);
    assert_eq!(report.operator, format_address(&op));
    // Wrong expected identity hash must fail before probing.
    assert!(
        probe_node(&http, &ts.url, Some(&[0u8; 32]), 1)
            .await
            .is_err()
    );
    // Invalid nonce rejected by node.
    let resp = http
        .get(format!("{}/v1/probe?nonce=bad%20value", ts.url))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test(flavor = "multi_thread")]
async fn rate_limit_batches_token_and_psk_age_enforcement() {
    const CHAIN_ID: u64 = 42661;
    let settlement = parse_address_hex("0x1111111111111111111111111111111111111111").unwrap();
    let usdc = parse_address_hex("0x3333333333333333333333333333333333333333").unwrap();
    let op_addr = parse_address_hex("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap();
    let node_id = NodeIdentity::generate().unwrap();
    let (_, wg_pub) = generate_keypair().unwrap();

    // 1) Per-IP token bucket: burst=3, no refill -> 4th request gets 429.
    let mut limited = Server::new(
        base_config(
            CHAIN_ID,
            settlement,
            op_addr,
            "EXIT",
            "SG",
            13335,
            "198.51.100.20:51820",
            wg_pub,
            build_rates(usdc),
        ),
        node_id,
        Arc::new(MockBackend::new()) as Arc<dyn Backend>,
    );
    limited.set_rate_limit(3.0, 0.0);
    let ts = spawn_server(Arc::new(limited)).await;
    let http = reqwest::Client::new();
    for i in 0..3 {
        let resp = http
            .get(format!("{}/v1/info", ts.url))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "request {i} should pass");
    }
    let resp = http
        .get(format!("{}/v1/info", ts.url))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);

    // 2) /v1/batches is locked without token, 401 with wrong token, 200 with bearer token.
    let mut cfg = base_config(
        CHAIN_ID,
        settlement,
        op_addr,
        "EXIT",
        "SG",
        13335,
        "198.51.100.20:51820",
        generate_keypair().unwrap().1,
        build_rates(usdc),
    );
    cfg.batches_token = Some("secret-batch-token".to_string());
    cfg.max_psk_age_sec = 1;
    let srv = Arc::new(Server::new(
        cfg,
        NodeIdentity::generate().unwrap(),
        Arc::new(MockBackend::new()) as Arc<dyn Backend>,
    ));
    let ts2 = spawn_server(srv).await;
    let resp = http
        .get(format!("{}/v1/batches", ts2.url))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let resp = http
        .get(format!("{}/v1/batches", ts2.url))
        .bearer_auth("wrong")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let resp = http
        .get(format!("{}/v1/batches", ts2.url))
        .bearer_auth("secret-batch-token")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 3) PSK age enforcement: usage rejected after max age until rekey succeeds.
    let (signer_priv, _) = generate_signer_key().unwrap();
    let mut sess = connect_circuit(
        CHAIN_ID,
        settlement,
        keccak256(&[b"psk-age-session"]),
        usdc,
        &signer_priv,
        vec![HopTarget {
            control_url: ts2.url.clone(),
            expected_identity_hash: None,
            hop_max_amount: BigUint::from(500_000u32),
        }],
        true,
    )
    .await
    .expect("ConnectCircuit");
    tokio::time::sleep(std::time::Duration::from_millis(2200)).await;
    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    let err = sess
        .send_signed_usage(0, 10 << 20, &BigUint::from(100_000u32), exp)
        .await
        .expect_err("stale PSK should be rejected");
    assert!(err.contains("rekey required"), "unexpected error: {err}");
    sess.rekey_hop(0).await.expect("rekey");
    let (resp, _) = sess
        .send_signed_usage(0, 10 << 20, &BigUint::from(100_000u32), exp)
        .await
        .expect("usage after rekey should pass");
    assert!(resp.accepted);
}

#[tokio::test(flavor = "multi_thread")]
async fn live_anvil_rust_eip712_matches_solidity_on_chain() {
    let Ok(rpc_url) = std::env::var("ANVIL_RPC_URL") else {
        return;
    };
    let Ok(settlement_hex) = std::env::var("SETTLEMENT_ADDR") else {
        return;
    };
    let Ok(adapter_hex) = std::env::var("ADAPTER_ADDR") else {
        return;
    };
    let Ok(usdc_hex) = std::env::var("USDC_ADDR") else {
        return;
    };
    if rpc_url.is_empty()
        || settlement_hex.is_empty()
        || adapter_hex.is_empty()
        || usdc_hex.is_empty()
    {
        return;
    }

    let rpc = RpcClient::new(&rpc_url);
    let cid = rpc.chain_id().await.expect("ChainID");
    assert_eq!(cid, 42661, "expected chainId 42661");

    let settlement_addr = parse_address_hex(&settlement_hex).unwrap();
    let usdc_addr = parse_address_hex(&usdc_hex).unwrap();

    // 1. Verify Rust EIP-712 domainSeparator matches Solidity Settlement.domainSeparator().
    let on_chain_dom = rpc
        .query_domain_separator(&settlement_hex)
        .await
        .expect("QueryDomainSeparator");
    let rust_dom = dvpn_voucher::domain_separator(cid, settlement_addr);
    assert_eq!(on_chain_dom, rust_dom, "domainSeparator mismatch");

    // 2. Verify Rust-signed DVPN & USDC VoucherClaims pass Solidity ERC1271Adapter on-chain.
    let (priv_key, signer_addr) = generate_signer_key().unwrap();
    let provider_addr = parse_address_hex("0x70997970C51812dc3A010C7d01b50e0d17dc79C8").unwrap();
    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;

    for tok in [NATIVE_DVPN_ADDRESS, usdc_addr] {
        let mut claim = Claim {
            session_id: keccak256(&[b"live-anvil-cross-check"]),
            provider: provider_addr,
            token: tok,
            nonce: 1,
            bytes_used: 128 << 20,
            cumulative_amount: BigUint::from(500_000u32),
            expiry: exp,
            pricing_version: 1,
            signature: Vec::new(),
        };
        let sig = sign(&priv_key, cid, settlement_addr, &mut claim).expect("Sign");
        let d = digest(cid, settlement_addr, &claim);
        let ok = rpc
            .verify_signature_on_chain(&adapter_hex, signer_addr, d, &sig)
            .await
            .unwrap_or(false);
        assert!(
            ok,
            "ERC1271Adapter rejected Rust signature for token {tok:?}"
        );
    }

    // 3. Verify honest WalletTier detection.
    let eoa_tier = rpc
        .inspect_wallet_tier(&format_address(&signer_addr))
        .await
        .unwrap();
    assert_eq!(eoa_tier, WalletTier::ClassicalEoa);
    let sc_tier = rpc.inspect_wallet_tier(&settlement_hex).await.unwrap();
    assert_eq!(sc_tier, WalletTier::SmartAccountErc1271);
}
