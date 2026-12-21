//! Minimal EVM ABI encoding + legacy (EIP-155) transaction signing/sending for
//! `EscrowVault.lockEscrow` and ERC-20 `approve`.
//!
//! Uses the same low-S secp256k1 signer as `dvpn-voucher` and plain JSON-RPC
//! (`eth_gasPrice`, `eth_estimateGas`, `eth_sendRawTransaction`, receipt polling).

use std::time::{Duration, Instant};

use dvpn_voucher::{format_address, keccak256, pub_key_to_address};
use k256::ecdsa::SigningKey;
use num_bigint::BigUint;
use serde_json::{Value, json};

use crate::RpcClient;

fn min_bytes(v: &BigUint) -> Vec<u8> {
    if *v == BigUint::default() {
        Vec::new()
    } else {
        v.to_bytes_be()
    }
}

fn trim_int(bytes: &[u8]) -> Vec<u8> {
    match bytes.iter().position(|b| *b != 0) {
        Some(idx) => bytes[idx..].to_vec(),
        None => Vec::new(),
    }
}

fn word_u64(v: u64) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[24..].copy_from_slice(&v.to_be_bytes());
    word
}

fn address_word(a: [u8; 20]) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(&a);
    word
}

fn biguint_word(v: &BigUint) -> Result<[u8; 32], String> {
    if v.bits() > 256 {
        return Err("uint256 overflow in ABI word".to_string());
    }
    let mut word = [0u8; 32];
    let raw = v.to_bytes_be();
    if *v != BigUint::default() {
        word[32 - raw.len()..].copy_from_slice(&raw);
    }
    Ok(word)
}

fn quantity_hex(v: &BigUint) -> String {
    if *v == BigUint::default() {
        return "0x0".to_string();
    }
    format!("0x{}", hex::encode(v.to_bytes_be()))
}

fn parse_quantity(value: &Value) -> Result<BigUint, String> {
    let s = value
        .as_str()
        .ok_or_else(|| format!("expected hex quantity, got {value}"))?;
    let h = s.strip_prefix("0x").unwrap_or(s);
    if h.is_empty() {
        return Ok(BigUint::default());
    }
    BigUint::parse_bytes(h.as_bytes(), 16).ok_or_else(|| format!("invalid hex quantity: {s:?}"))
}

fn selector(signature: &str) -> [u8; 4] {
    let h = keccak256(&[signature.as_bytes()]);
    [h[0], h[1], h[2], h[3]]
}

fn rlp_length_prefix(len: usize, short_base: u8, long_base: u8) -> Vec<u8> {
    if len <= 55 {
        vec![short_base + len as u8]
    } else {
        let len_bytes = min_bytes(&BigUint::from(len));
        let mut out = vec![long_base + len_bytes.len() as u8];
        out.extend_from_slice(&len_bytes);
        out
    }
}

fn rlp_bytes(data: &[u8]) -> Vec<u8> {
    if data.len() == 1 && data[0] < 0x80 {
        return data.to_vec();
    }
    if data.len() > 55 {
        // Only strings (tx data) can exceed 55 bytes; list encoding handled below.
        let mut out = rlp_length_prefix(data.len(), 0x80, 0xb7);
        out.extend_from_slice(data);
        return out;
    }
    let mut out = Vec::with_capacity(1 + data.len());
    out.push(0x80 + data.len() as u8);
    out.extend_from_slice(data);
    out
}

fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let mut payload = Vec::new();
    for item in items {
        payload.extend_from_slice(&rlp_bytes(item));
    }
    let mut out = rlp_length_prefix(payload.len(), 0xc0, 0xf7);
    out.extend_from_slice(&payload);
    out
}

/// ABI-encodes `approve(address spender, uint256 amount)`.
pub fn encode_approve_data(spender: [u8; 20], amount: &BigUint) -> Result<Vec<u8>, String> {
    let mut data = Vec::with_capacity(4 + 64);
    data.extend_from_slice(&selector("approve(address,uint256)"));
    data.extend_from_slice(&address_word(spender));
    data.extend_from_slice(&biguint_word(amount)?);
    Ok(data)
}

/// ABI-encodes `lockEscrow(bytes32,bytes32,address,address,address[],uint256[],uint64)`.
#[allow(clippy::too_many_arguments)]
pub fn encode_lock_escrow_data(
    circuit_hash: [u8; 32],
    quote_hash: [u8; 32],
    token: [u8; 20],
    session_signer: [u8; 20],
    providers: &[[u8; 20]],
    hop_max_amounts: &[BigUint],
    duration_sec: u64,
) -> Result<Vec<u8>, String> {
    if providers.is_empty() || providers.len() > 3 || providers.len() != hop_max_amounts.len() {
        return Err(
            "invalid hop arrays for lockEscrow (need 1..3 matching providers/caps)".to_string(),
        );
    }
    if hop_max_amounts.iter().any(|a| *a == BigUint::default()) {
        return Err("hop max amount must be > 0".to_string());
    }
    const HEAD_WORDS: usize = 7;
    let head_len = HEAD_WORDS * 32;
    let providers_offset = head_len;
    let hop_max_offset = head_len + 32 * (1 + providers.len());

    let mut data = Vec::new();
    data.extend_from_slice(&selector(
        "lockEscrow(bytes32,bytes32,address,address,address[],uint256[],uint64)",
    ));
    data.extend_from_slice(&circuit_hash);
    data.extend_from_slice(&quote_hash);
    data.extend_from_slice(&address_word(token));
    data.extend_from_slice(&address_word(session_signer));
    data.extend_from_slice(&word_u64(providers_offset as u64));
    data.extend_from_slice(&word_u64(hop_max_offset as u64));
    data.extend_from_slice(&word_u64(duration_sec));

    data.extend_from_slice(&word_u64(providers.len() as u64));
    for provider in providers {
        data.extend_from_slice(&address_word(*provider));
    }
    data.extend_from_slice(&word_u64(hop_max_amounts.len() as u64));
    for amount in hop_max_amounts {
        data.extend_from_slice(&biguint_word(amount)?);
    }
    Ok(data)
}

/// ABI-encodes `escrowByCircuit(bytes32)` for an `eth_call`.
pub fn encode_escrow_by_circuit_data(circuit_hash: [u8; 32]) -> Vec<u8> {
    let mut data = Vec::with_capacity(4 + 32);
    data.extend_from_slice(&selector("escrowByCircuit(bytes32)"));
    data.extend_from_slice(&circuit_hash);
    data
}

/// Signs a legacy EIP-155 transaction and returns its RLP-encoded raw bytes.
#[allow(clippy::too_many_arguments)]
pub fn sign_legacy_tx(
    signer: &SigningKey,
    chain_id: u64,
    nonce: u64,
    gas_price: &BigUint,
    gas_limit: u64,
    to: [u8; 20],
    value: &BigUint,
    data: &[u8],
) -> Result<Vec<u8>, String> {
    let nonce_b = min_bytes(&BigUint::from(nonce));
    let gas_price_b = min_bytes(gas_price);
    let gas_limit_b = min_bytes(&BigUint::from(gas_limit));
    let to_b = to.to_vec();
    let value_b = min_bytes(value);
    let data_b = data.to_vec();

    let signing_payload = rlp_list(&[
        nonce_b.clone(),
        gas_price_b.clone(),
        gas_limit_b.clone(),
        to_b.clone(),
        value_b.clone(),
        data_b.clone(),
        min_bytes(&BigUint::from(chain_id)),
        Vec::new(),
        Vec::new(),
    ]);
    let digest = keccak256(&[&signing_payload]);
    let (sig, recid) = signer.sign_prehash_recoverable(&digest);
    let sig_bytes = sig.to_bytes();
    let r = trim_int(&sig_bytes[..32]);
    let s = trim_int(&sig_bytes[32..]);
    let v = BigUint::from(chain_id) * 2u32 + 35u32 + recid.to_byte();

    Ok(rlp_list(&[
        nonce_b,
        gas_price_b,
        gas_limit_b,
        to_b,
        value_b,
        data_b,
        min_bytes(&v),
        r,
        s,
    ]))
}

impl RpcClient {
    /// Returns `eth_gasPrice`.
    pub async fn gas_price(&self) -> Result<BigUint, String> {
        let raw = self.call("eth_gasPrice", vec![]).await?;
        parse_quantity(&raw)
    }

    /// Returns the pending transaction count for `addr`.
    pub async fn transaction_count(&self, addr: [u8; 20]) -> Result<u64, String> {
        let raw = self
            .call(
                "eth_getTransactionCount",
                vec![json!(format_address(&addr)), json!("pending")],
            )
            .await?;
        let n = parse_quantity(&raw)?;
        n.try_into()
            .map_err(|_| "transaction count overflow".to_string())
    }

    /// Estimates gas for a call/transaction.
    pub async fn estimate_gas(
        &self,
        from: [u8; 20],
        to: [u8; 20],
        value: &BigUint,
        data: &[u8],
    ) -> Result<u64, String> {
        let call_obj = json!({
            "from": format_address(&from),
            "to": format_address(&to),
            "value": quantity_hex(value),
            "data": format!("0x{}", hex::encode(data)),
        });
        let raw = self
            .call("eth_estimateGas", vec![call_obj, json!("latest")])
            .await?;
        let n = parse_quantity(&raw)?;
        n.try_into()
            .map_err(|_| "gas estimate overflow".to_string())
    }

    /// Submits a signed raw transaction.
    pub async fn send_raw_transaction(&self, raw: &[u8]) -> Result<String, String> {
        let raw_hex = format!("0x{}", hex::encode(raw));
        let res = self
            .call("eth_sendRawTransaction", vec![json!(raw_hex)])
            .await?;
        res.as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| "expected tx hash from eth_sendRawTransaction".to_string())
    }

    /// Polls `eth_getTransactionReceipt` until mined or timeout.
    pub async fn wait_for_receipt(
        &self,
        tx_hash: &str,
        timeout_secs: u64,
    ) -> Result<Value, String> {
        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        loop {
            let raw = self
                .call("eth_getTransactionReceipt", vec![json!(tx_hash)])
                .await?;
            if !raw.is_null() {
                return Ok(raw);
            }
            if Instant::now() >= deadline {
                return Err(format!("timeout waiting for tx receipt {tx_hash}"));
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// Signs, sends, and waits for a legacy transaction to succeed.
    pub async fn send_transaction(
        &self,
        signer: &SigningKey,
        to: [u8; 20],
        value: &BigUint,
        data: Vec<u8>,
    ) -> Result<String, String> {
        let chain_id = self.chain_id().await?;
        let from = pub_key_to_address(signer.verifying_key());
        let nonce = self.transaction_count(from).await?;
        let gas_price = self.gas_price().await?;
        let gas_limit = self.estimate_gas(from, to, value, &data).await?;
        let raw = sign_legacy_tx(
            signer, chain_id, nonce, &gas_price, gas_limit, to, value, &data,
        )?;
        let tx_hash = self.send_raw_transaction(&raw).await?;
        let receipt = self.wait_for_receipt(&tx_hash, 120).await?;
        let status = receipt
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("0x0");
        if status != "0x1" {
            return Err(format!("transaction {tx_hash} reverted (status={status})"));
        }
        Ok(tx_hash)
    }

    /// Queries `EscrowVault.escrowByCircuit(bytes32)`.
    pub async fn escrow_id(
        &self,
        escrow_addr: [u8; 20],
        circuit_hash: [u8; 32],
    ) -> Result<u64, String> {
        let data = encode_escrow_by_circuit_data(circuit_hash);
        let res = self.eth_call(&format_address(&escrow_addr), &data).await?;
        if res.is_empty() {
            return Ok(0);
        }
        if res.len() != 32 {
            return Err(format!(
                "unexpected escrowByCircuit return length {}",
                res.len()
            ));
        }
        let id = BigUint::from_bytes_be(&res);
        id.try_into().map_err(|_| "escrowId overflow".to_string())
    }

    /// Locks escrow for a circuit: ERC-20 `approve` first when `token != address(0)`,
    /// then `EscrowVault.lockEscrow(...)`; returns `(tx_hash, escrow_id)`.
    #[allow(clippy::too_many_arguments)]
    pub async fn lock_escrow(
        &self,
        payer: &SigningKey,
        escrow_addr: [u8; 20],
        token: [u8; 20],
        session_signer: [u8; 20],
        circuit_hash: [u8; 32],
        quote_hash: [u8; 32],
        providers: &[[u8; 20]],
        hop_max_amounts: &[BigUint],
        duration_sec: u64,
    ) -> Result<(String, u64), String> {
        let total: BigUint = hop_max_amounts
            .iter()
            .fold(BigUint::default(), |acc, v| acc + v);
        let native = token == [0u8; 20];
        if !native {
            let approve_data = encode_approve_data(escrow_addr, &total)?;
            self.send_transaction(payer, token, &BigUint::default(), approve_data)
                .await?;
        }
        let value = if native { total } else { BigUint::default() };
        let data = encode_lock_escrow_data(
            circuit_hash,
            quote_hash,
            token,
            session_signer,
            providers,
            hop_max_amounts,
            duration_sec,
        )?;
        let tx_hash = self
            .send_transaction(payer, escrow_addr, &value, data)
            .await?;
        let escrow_id = self.escrow_id(escrow_addr, circuit_hash).await?;
        Ok((tx_hash, escrow_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approve_and_lock_selectors_match_cast() {
        let approve = encode_approve_data([0x11; 20], &BigUint::from(123u32)).unwrap();
        assert_eq!(&approve[..4], &[0x09, 0x5e, 0xa7, 0xb3]);
        let lock = encode_lock_escrow_data(
            [1u8; 32],
            [2u8; 32],
            [0u8; 20],
            [3u8; 20],
            &[[4u8; 20]],
            &[BigUint::from(5u32)],
            3600,
        )
        .unwrap();
        assert_eq!(&lock[..4], &[0xcf, 0x03, 0x79, 0x42]);
        // head(7 words=224) + len(1 word) + 1 addr + len(1 word) + 1 amount
        assert_eq!(lock.len(), 4 + 7 * 32 + (1 + 1) * 32 + (1 + 1) * 32);
        let escrow = encode_escrow_by_circuit_data([7u8; 32]);
        assert_eq!(&escrow[..4], &[0x29, 0x8b, 0xaf, 0xe6]);
    }

    #[test]
    fn sign_legacy_tx_matches_eip155_vector() {
        let key: [u8; 32] = [0x46; 32];
        let signer = SigningKey::from_slice(&key).unwrap();
        let raw = sign_legacy_tx(
            &signer,
            1,
            9,
            &BigUint::from(20_000_000_000u64),
            21_000,
            [0x35; 20],
            &BigUint::from(1_000_000_000_000_000_000u64),
            &[],
        )
        .unwrap();
        let expected = "f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83";
        assert_eq!(hex::encode(raw), expected);
    }
}
