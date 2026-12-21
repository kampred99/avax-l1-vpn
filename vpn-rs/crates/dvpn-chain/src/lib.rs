//! Zero-CGo Avalanche L1 JSON-RPC client for querying `chainId`, inspecting honest
//! wallet security tiers (CLASSICAL vs ERC-1271 SMART ACCOUNT), and verifying
//! EIP-712 digests directly against deployed `Settlement.sol` contracts.

use std::fmt;
use std::time::Duration;

use num_bigint::BigUint;
use serde_json::{Value, json};

/// Honestly classifies an EVM address without overclaiming post-quantum status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalletTier {
    ClassicalEoa,
    SmartAccountErc1271,
    PostQuantumQuill,
}

impl WalletTier {
    pub const CLASSICAL_EOA: &'static str = "CLASSICAL (EOA/ECDSA — quantum-vulnerable)";
    pub const SMART_ACCOUNT_ERC1271: &'static str =
        "SMART ACCOUNT (ERC-1271 — Quill-ready; PQ requires upstream ML-DSA precompile)";
    pub const POST_QUANTUM_QUILL: &'static str =
        "POST-QUANTUM SMART ACCOUNT (Quill ML-DSA verified)";
}

impl fmt::Display for WalletTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WalletTier::ClassicalEoa => f.write_str(Self::CLASSICAL_EOA),
            WalletTier::SmartAccountErc1271 => f.write_str(Self::SMART_ACCOUNT_ERC1271),
            WalletTier::PostQuantumQuill => f.write_str(Self::POST_QUANTUM_QUILL),
        }
    }
}

pub mod evm;

/// Talks to any Avalanche L1 Subnet-EVM or local Anvil JSON-RPC endpoint.
#[derive(Clone)]
pub struct RpcClient {
    pub endpoint: String,
    pub(crate) http: reqwest::Client,
}

impl RpcClient {
    pub fn new(endpoint: &str) -> Self {
        Self {
            endpoint: endpoint.to_string(),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .build()
                .expect("reqwest client"),
        }
    }

    pub async fn call(&self, method: &str, params: Vec<Value>) -> Result<Value, String> {
        let payload = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
            "id": 1,
        });
        let resp = self
            .http
            .post(&self.endpoint)
            .json(&payload)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let body = resp.bytes().await.map_err(|e| e.to_string())?;
        let out: Value =
            serde_json::from_slice(&body).map_err(|e| format!("decode rpc response: {e}"))?;
        if let Some(err) = out.get("error").filter(|v| !v.is_null()) {
            let code = err.get("code").and_then(Value::as_i64).unwrap_or(0);
            let message = err.get("message").and_then(Value::as_str).unwrap_or("");
            return Err(format!("rpc {method} error ({code}): {message}"));
        }
        Ok(out.get("result").cloned().unwrap_or(Value::Null))
    }

    /// Returns `eth_chainId` as `u64`.
    pub async fn chain_id(&self) -> Result<u64, String> {
        let raw = self.call("eth_chainId", vec![]).await?;
        let hex_str = raw
            .as_str()
            .ok_or_else(|| "decode eth_chainId: expected string".to_string())?;
        u64::from_str_radix(hex_str.strip_prefix("0x").unwrap_or(hex_str), 16)
            .map_err(|e| e.to_string())
    }

    /// Checks `eth_getCode` to distinguish classical EOAs from ERC-1271 contracts.
    pub async fn inspect_wallet_tier(&self, addr_hex: &str) -> Result<WalletTier, String> {
        let raw = self
            .call("eth_getCode", vec![json!(addr_hex), json!("latest")])
            .await?;
        let code = raw
            .as_str()
            .ok_or_else(|| "decode eth_getCode: expected string".to_string())?;
        let trimmed = code.to_lowercase();
        let trimmed = trimmed.strip_prefix("0x").unwrap_or(&trimmed);
        if trimmed.is_empty() {
            return Ok(WalletTier::ClassicalEoa);
        }
        Ok(WalletTier::SmartAccountErc1271)
    }

    /// Executes a read-only contract call and returns the decoded raw bytes.
    pub async fn eth_call(&self, to_hex: &str, data: &[u8]) -> Result<Vec<u8>, String> {
        let call_obj = json!({
            "to": to_hex,
            "data": format!("0x{}", hex::encode(data)),
        });
        let raw = self
            .call("eth_call", vec![call_obj, json!("latest")])
            .await?;
        let out_hex = raw
            .as_str()
            .ok_or_else(|| "decode eth_call: expected string".to_string())?;
        hex::decode(out_hex.strip_prefix("0x").unwrap_or(out_hex)).map_err(|e| e.to_string())
    }

    /// Calls `Settlement.domainSeparator()` on-chain to verify EIP-712 alignment.
    pub async fn query_domain_separator(&self, settlement_addr: &str) -> Result<[u8; 32], String> {
        let sel = dvpn_voucher::keccak256(&[b"domainSeparator()"]);
        let res = self.eth_call(settlement_addr, &sel[..4]).await?;
        if res.len() != 32 {
            return Err(format!("unexpected domainSeparator length: {}", res.len()));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&res);
        Ok(out)
    }

    /// Calls `ERC1271Adapter.isValidSignature(address,bytes32,bytes)` via `eth_call`.
    pub async fn verify_signature_on_chain(
        &self,
        adapter_addr: &str,
        signer: [u8; 20],
        digest: [u8; 32],
        signature: &[u8],
    ) -> Result<bool, String> {
        let sel = dvpn_voucher::keccak256(&[b"isValidSignature(address,bytes32,bytes)"]);
        // ABI encode: selector(4) + address(32) + bytes32(32) + offset(96)(32) + len(32) + padded sig
        let pad_len = signature.len().div_ceil(32) * 32;
        let mut data = vec![0u8; 4 + 32 * 4 + pad_len];
        data[0..4].copy_from_slice(&sel[..4]);
        data[4 + 12..4 + 32].copy_from_slice(&signer);
        data[4 + 32..4 + 64].copy_from_slice(&digest);
        data[4 + 64 + 31] = 96;
        let sig_len = BigUint::from(signature.len() as u64).to_bytes_be();
        data[4 + 96 + 32 - sig_len.len()..4 + 128].copy_from_slice(&sig_len);
        data[4 + 128..4 + 128 + signature.len()].copy_from_slice(signature);

        let res = self.eth_call(adapter_addr, &data).await?;
        if res.len() != 32 {
            return Err("unexpected bool return length".to_string());
        }
        Ok(res[31] == 1)
    }
}
