//! EIP-712 typed-data hashing, signing, and recovery matching
//! `contracts/src/payments/Vouchers.sol` byte-for-byte for both native DVPN
//! (`address(0)`) and ERC-20 USDC settlement rails.

use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use num_bigint::BigUint;
use sha3::{Digest, Keccak256};

pub const DOMAIN_NAME: &str = "AvaxL1DVPN";
pub const DOMAIN_VERSION: &str = "1";

pub const NATIVE_DVPN_ADDRESS: [u8; 20] = [0u8; 20];

fn eip712_domain_type_hash() -> [u8; 32] {
    keccak256(&[
        b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
    ])
}

fn voucher_claim_type_hash() -> [u8; 32] {
    keccak256(&[
        b"VoucherClaim(bytes32 sessionId,address provider,address token,uint64 nonce,uint64 bytesUsed,uint256 cumulativeAmount,uint64 expiry,uint16 pricingVersion)",
    ])
}

fn domain_name_hash() -> [u8; 32] {
    keccak256(&[DOMAIN_NAME.as_bytes()])
}

fn domain_version_hash() -> [u8; 32] {
    keccak256(&[DOMAIN_VERSION.as_bytes()])
}

/// Mirrors `Vouchers.VoucherClaim` in Solidity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    pub session_id: [u8; 32],
    pub provider: [u8; 20],
    pub token: [u8; 20],
    pub nonce: u64,
    pub bytes_used: u64,
    pub cumulative_amount: BigUint,
    pub expiry: u64,
    pub pricing_version: u16,
    pub signature: Vec<u8>,
}

/// Computes Ethereum legacy Keccak-256 over the concatenated parts.
pub fn keccak256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Exact EIP-712 domain separator matching `Vouchers.sol`.
pub fn domain_separator(chain_id: u64, verifying_contract: [u8; 20]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(5 * 32);
    buf.extend_from_slice(&eip712_domain_type_hash());
    buf.extend_from_slice(&domain_name_hash());
    buf.extend_from_slice(&domain_version_hash());
    buf.extend_from_slice(&encode_u64_word(chain_id));
    buf.extend_from_slice(&encode_address_word(verifying_contract));
    keccak256(&[&buf])
}

/// Exact EIP-712 structHash matching `Vouchers.sol`.
pub fn struct_hash(c: &Claim) -> [u8; 32] {
    let mut buf = Vec::with_capacity(9 * 32);
    buf.extend_from_slice(&voucher_claim_type_hash());
    buf.extend_from_slice(&c.session_id);
    buf.extend_from_slice(&encode_address_word(c.provider));
    buf.extend_from_slice(&encode_address_word(c.token));
    buf.extend_from_slice(&encode_u64_word(c.nonce));
    buf.extend_from_slice(&encode_u64_word(c.bytes_used));
    buf.extend_from_slice(&encode_biguint_word(&c.cumulative_amount));
    buf.extend_from_slice(&encode_u64_word(c.expiry));
    buf.extend_from_slice(&encode_u64_word(u64::from(c.pricing_version)));
    keccak256(&[&buf])
}

/// `keccak256("\x19\x01" || domainSeparator || structHash)`.
pub fn digest(chain_id: u64, verifying_contract: [u8; 20], c: &Claim) -> [u8; 32] {
    let dom_sep = domain_separator(chain_id, verifying_contract);
    let sh = struct_hash(c);
    keccak256(&[&[0x19, 0x01], &dom_sep, &sh])
}

/// Fixed-size [`Claim`] revert helper; all errors are plain strings matching the Go replies.
pub type VoucherResult<T> = Result<T, String>;

/// Creates a fresh ephemeral secp256k1 private key and returns `(key, evmAddress)`.
pub fn generate_signer_key() -> VoucherResult<(SigningKey, [u8; 20])> {
    let mut raw = [0u8; 32];
    loop {
        getrandom::fill(&mut raw).map_err(|e| format!("generate signer key: {e}"))?;
        if let Ok(priv_key) = SigningKey::from_slice(&raw) {
            let addr = pub_key_to_address(priv_key.verifying_key());
            return Ok((priv_key, addr));
        }
    }
}

/// Loads a 32-byte hex private key (with or without `0x` prefix).
pub fn parse_private_key_hex(hex_key: &str) -> VoucherResult<(SigningKey, [u8; 20])> {
    let raw = hex::decode(hex_key.strip_prefix("0x").unwrap_or(hex_key))
        .map_err(|_| "voucher: invalid 32-byte private key hex".to_string())?;
    if raw.len() != 32 {
        return Err("voucher: invalid 32-byte private key hex".to_string());
    }
    let priv_key = SigningKey::from_slice(&raw)
        .map_err(|_| "voucher: invalid 32-byte private key hex".to_string())?;
    let addr = pub_key_to_address(priv_key.verifying_key());
    Ok((priv_key, addr))
}

/// Derives the 20-byte Ethereum address from an uncompressed secp256k1 public key.
pub fn pub_key_to_address(pub_key: &VerifyingKey) -> [u8; 20] {
    let uncompressed = pub_key.to_sec1_point(false);
    let bytes = uncompressed.as_bytes();
    let h = keccak256(&[&bytes[1..]]);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&h[12..]);
    addr
}

/// Raw private key bytes for a signer key (for `gen-signer` output).
pub fn signing_key_bytes(priv_key: &SigningKey) -> [u8; 32] {
    let bytes = priv_key.to_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

/// Signs an EIP-712 VoucherClaim producing Ethereum 65-byte low-S `[R || S || V(27|28)]`.
pub fn sign(
    priv_key: &SigningKey,
    chain_id: u64,
    verifying_contract: [u8; 20],
    c: &mut Claim,
) -> VoucherResult<Vec<u8>> {
    validate_uint256(&c.cumulative_amount)?;
    let d = digest(chain_id, verifying_contract, c);
    let (sig, recid) = priv_key.sign_prehash_recoverable(&d);
    let mut eth_sig = vec![0u8; 65];
    eth_sig[0..64].copy_from_slice(&sig.to_bytes());
    eth_sig[64] = 27 + recid.to_byte();
    c.signature = eth_sig.clone();
    Ok(eth_sig)
}

/// Recovers the 20-byte Ethereum address that signed the VoucherClaim.
pub fn recover_signer(
    chain_id: u64,
    verifying_contract: [u8; 20],
    c: &Claim,
) -> VoucherResult<[u8; 20]> {
    validate_uint256(&c.cumulative_amount)?;
    if c.signature.len() != 65 {
        return Err("voucher: signature must be 65 bytes".to_string());
    }
    let d = digest(chain_id, verifying_contract, c);
    let mut v = c.signature[64];
    if v < 27 {
        v += 27;
    }
    if v != 27 && v != 28 {
        return Err(format!("voucher: invalid recovery id v={v}"));
    }
    let compact_sig = Signature::from_slice(&c.signature[0..64])
        .map_err(|e| format!("voucher: recover failed: {e}"))?;
    if compact_sig.normalize_s() != compact_sig {
        return Err("voucher: signature must be canonical low-S".to_string());
    }
    let recid =
        RecoveryId::from_byte(v - 27).ok_or_else(|| "voucher: recover failed".to_string())?;
    let vk = VerifyingKey::recover_from_prehash(&d, &compact_sig, recid)
        .map_err(|e| format!("voucher: recover failed: {e}"))?;
    Ok(pub_key_to_address(&vk))
}

/// Parses a `0x`-prefixed 20-byte Ethereum address.
pub fn parse_address_hex(s: &str) -> VoucherResult<[u8; 20]> {
    let raw = hex::decode(s.strip_prefix("0x").unwrap_or(s))
        .map_err(|_| format!("invalid address hex: {s:?}"))?;
    if raw.len() != 20 {
        return Err(format!("invalid address hex: {s:?}"));
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(&raw);
    Ok(out)
}

/// Formats a 20-byte address with `0x` prefix (lowercase).
pub fn format_address(a: &[u8; 20]) -> String {
    format!("0x{}", hex::encode(a))
}

fn encode_address_word(a: [u8; 20]) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(&a);
    word
}

fn encode_u64_word(v: u64) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[24..].copy_from_slice(&v.to_be_bytes());
    word
}

/// Ensures an amount fits safely into Solidity `uint256`.
pub fn validate_uint256(v: &BigUint) -> VoucherResult<()> {
    if v.bits() > 256 {
        return Err("voucher: amount must be in uint256 range [0, 2^256-1]".to_string());
    }
    Ok(())
}

/// Domain-separated digest for control-plane requests (`connect`, `rekey`, `disconnect`).
pub fn control_action_digest(
    action: &str,
    session_id_hex: &str,
    epoch: u64,
    extra: &str,
) -> [u8; 32] {
    let epoch_word = encode_u64_word(epoch);
    let sid_lower = session_id_hex.to_lowercase();
    keccak256(&[
        b"avax-l1-dvpn:ctrl:v1:",
        action.as_bytes(),
        b":",
        sid_lower.as_bytes(),
        b":",
        &epoch_word,
        b":",
        extra.as_bytes(),
    ])
}

/// Signs a control-plane action digest with the ephemeral `sessionSigner` key.
pub fn sign_control_action(
    priv_key: &SigningKey,
    action: &str,
    session_id_hex: &str,
    epoch: u64,
    extra: &str,
) -> VoucherResult<Vec<u8>> {
    let d = control_action_digest(action, session_id_hex, epoch, extra);
    let (sig, recid) = priv_key.sign_prehash_recoverable(&d);
    let mut eth_sig = vec![0u8; 65];
    eth_sig[0..64].copy_from_slice(&sig.to_bytes());
    eth_sig[64] = 27 + recid.to_byte();
    Ok(eth_sig)
}

/// Verifies that a control-plane action was signed by `expected_signer`.
pub fn verify_control_action(
    expected_signer: [u8; 20],
    action: &str,
    session_id_hex: &str,
    epoch: u64,
    extra: &str,
    sig: &[u8],
) -> VoucherResult<()> {
    if sig.len() != 65 {
        return Err("voucher: control auth signature must be 65 bytes".to_string());
    }
    let d = control_action_digest(action, session_id_hex, epoch, extra);
    let mut v = sig[64];
    if v < 27 {
        v += 27;
    }
    if v != 27 && v != 28 {
        return Err(format!("voucher: invalid control signature v={v}"));
    }
    let compact_sig = Signature::from_slice(&sig[0..64])
        .map_err(|e| format!("voucher: control signature recover failed: {e}"))?;
    if compact_sig.normalize_s() != compact_sig {
        return Err("voucher: control signature must be canonical low-S".to_string());
    }
    let recid = RecoveryId::from_byte(v - 27)
        .ok_or_else(|| "voucher: control signature recover failed".to_string())?;
    let vk = VerifyingKey::recover_from_prehash(&d, &compact_sig, recid)
        .map_err(|e| format!("voucher: control signature recover failed: {e}"))?;
    let got = pub_key_to_address(&vk);
    if got != expected_signer {
        return Err(format!(
            "voucher: control auth signer mismatch: got {} want {}",
            format_address(&got),
            format_address(&expected_signer)
        ));
    }
    Ok(())
}

fn encode_biguint_word(v: &BigUint) -> [u8; 32] {
    let mut word = [0u8; 32];
    if v.bits() > 0 {
        let raw = v.to_bytes_be();
        if raw.len() <= 32 {
            word[32 - raw.len()..].copy_from_slice(&raw);
        } else {
            word.copy_from_slice(&raw[raw.len() - 32..]);
        }
    }
    word
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn voucher_sign_and_recover_dvpn_and_usdc() {
        let (priv_key, signer_addr) = generate_signer_key().unwrap();
        let settlement = parse_address_hex("0x1111111111111111111111111111111111111111").unwrap();
        let provider = parse_address_hex("0x2222222222222222222222222222222222222222").unwrap();
        let usdc = parse_address_hex("0x3333333333333333333333333333333333333333").unwrap();

        for (name, token, amt) in [
            (
                "DVPN_18dec",
                NATIVE_DVPN_ADDRESS,
                BigUint::from(400_000_000_000_000_000u64),
            ),
            ("USDC_6dec", usdc, BigUint::from(250_000u64)),
        ] {
            let mut c = Claim {
                session_id: keccak256(&[format!("session-{name}").as_bytes()]),
                provider,
                token,
                nonce: 2,
                bytes_used: 25_000_000,
                cumulative_amount: amt.clone(),
                expiry: 1_900_000_000,
                pricing_version: 1,
                signature: Vec::new(),
            };
            sign(&priv_key, 42661, settlement, &mut c).unwrap();
            let got = recover_signer(42661, settlement, &c).unwrap();
            assert_eq!(got, signer_addr);

            // Mutating cumulativeAmount must change recovered address / fail.
            c.cumulative_amount = amt + 1u32;
            if let Ok(got_bad) = recover_signer(42661, settlement, &c) {
                assert_ne!(
                    got_bad, signer_addr,
                    "expected tampered claim to fail verification"
                );
            }
        }
    }

    #[test]
    fn go_rust_golden_vector_parity() {
        let (priv_key, addr) = parse_private_key_hex(
            "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318",
        )
        .unwrap();
        assert_eq!(
            format_address(&addr),
            "0x2c7536e3605d9c16a7a3d7b1898e529396a65c23"
        );
        let settlement = parse_address_hex("0x1111111111111111111111111111111111111111").unwrap();
        let provider = parse_address_hex("0x2222222222222222222222222222222222222222").unwrap();
        let usdc = parse_address_hex("0x3333333333333333333333333333333333333333").unwrap();
        let mut c = Claim {
            session_id: keccak256(&[b"golden-vector-1"]),
            provider,
            token: usdc,
            nonce: 7,
            bytes_used: 123456789,
            cumulative_amount: BigUint::from(987654321u64),
            expiry: 1_900_000_000,
            pricing_version: 1,
            signature: Vec::new(),
        };
        assert_eq!(
            hex::encode(domain_separator(42661, settlement)),
            "108e2df70d3baac7f1c700c16068a2d5a8c470ba26a4907836e549e8f02ddf78"
        );
        assert_eq!(
            hex::encode(struct_hash(&c)),
            "0cd06b942a649d4e9581b7fbfc41ed38b0630d6ddc00f073ce4e653da74406ca"
        );
        assert_eq!(
            hex::encode(digest(42661, settlement, &c)),
            "ee574c8a134daaa26d398121fa3514864aa2553bf2906b5c1c1ab674a38b930e"
        );
        // Go decred SignCompact vector; Rust must both reproduce and recover it.
        let go_sig = hex::decode("598141b3c1959244f0cfe6500ce08ca87b356d620a566ddeb3a7419986546d51400aa179cb862ada49264149b9014f224e70d7c42d8db5f2760a77f0d3f992191c").unwrap();
        c.signature = go_sig.clone();
        assert_eq!(recover_signer(42661, settlement, &c).unwrap(), addr);
        let rust_sig = sign(&priv_key, 42661, settlement, &mut c).unwrap();
        assert_eq!(rust_sig, go_sig, "RFC6979 ECDSA signature parity with Go");
    }

    #[test]
    fn control_action_roundtrip_and_malleability_rejection() {
        let (priv_key, addr) = generate_signer_key().unwrap();
        let sig = sign_control_action(&priv_key, "connect", "0xAbCd", 1, "wgpub").unwrap();
        verify_control_action(addr, "connect", "0xabcd", 1, "wgpub", &sig).unwrap();
        assert!(verify_control_action(addr, "rekey", "0xabcd", 1, "wgpub", &sig).is_err());
        // high-S malleable counterpart must be rejected by ecrecover recovery.
        let mut bad = sig.clone();
        let n = k256::U256::from_be_hex(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
        );
        let s = k256::U256::from_be_slice(&bad[32..64]);
        let ns = n.wrapping_sub(&s);
        bad[32..64].copy_from_slice(&ns.to_be_bytes());
        bad[64] = if bad[64] == 27 { 28 } else { 27 };
        assert!(verify_control_action(addr, "connect", "0xabcd", 1, "wgpub", &bad).is_err());
    }
}
