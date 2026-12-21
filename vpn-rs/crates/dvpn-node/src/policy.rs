//! Signed exit-policy attestation + Merkle domain allowlist (VPN0-style MVP without ZK).
//! Nodes advertise a Merkle root of allowed domains signed by their ML-DSA-65 identity;
//! clients verify the attestation and individual domain membership proofs.

use dvpn_pqc::{NodeIdentity, verify_node_signature};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use dvpn_voucher::keccak256;

/// Response object included in `/v1/info` when a policy allowlist is configured.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyInfo {
    pub domains_merkle_root: String,
    pub domain_count: u64,
    pub node_mldsa65_pub_hex: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone)]
pub struct PolicyManifest {
    pub info: PolicyInfo,
    pub domains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainProof {
    pub domain: String,
    pub merkle_root: String,
    pub index: u32,
    pub proof: Vec<String>,
}

/// Validates and normalizes a DNS domain name.
pub fn normalize_domain(raw: &str) -> Result<String, String> {
    let domain = raw.trim().to_ascii_lowercase();
    if domain.is_empty() || domain.len() > 253 {
        return Err(format!("invalid domain length: {raw:?}"));
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid domain label in {raw:?}"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!("invalid domain label in {raw:?}"));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!("invalid domain character in {raw:?}"));
        }
    }
    Ok(domain)
}

fn leaf_hash(domain: &str) -> [u8; 32] {
    keccak256(&[b"avax-l1-dvpn:domain:v1:", domain.as_bytes()])
}

fn parent_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    keccak256(&[left, right])
}

/// Canonicalizes domains (normalize, sort, dedupe) and computes the Merkle root.
pub fn canonicalize_domains(domains: &[String]) -> Result<Vec<String>, String> {
    if domains.is_empty() {
        return Err("policy domain list is empty".to_string());
    }
    let mut out = Vec::with_capacity(domains.len());
    for d in domains {
        out.push(normalize_domain(d)?);
    }
    out.sort();
    out.dedup();
    Ok(out)
}

pub fn merkle_root(canonical_domains: &[String]) -> [u8; 32] {
    if canonical_domains.is_empty() {
        return [0u8; 32];
    }
    let mut level: Vec<[u8; 32]> = canonical_domains.iter().map(|d| leaf_hash(d)).collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            let left = level[i];
            let right = if i + 1 < level.len() {
                level[i + 1]
            } else {
                left
            };
            next.push(parent_hash(&left, &right));
            i += 2;
        }
        level = next;
    }
    level[0]
}

/// Creates a signed policy manifest bound to the node's ML-DSA-65 identity.
pub fn create_policy_manifest(
    identity: &NodeIdentity,
    raw_domains: &[String],
) -> Result<PolicyManifest, String> {
    let domains = canonicalize_domains(raw_domains)?;
    let root = merkle_root(&domains);
    let root_hex = format!("0x{}", hex::encode(root));
    let msg = format!("avax-l1-dvpn:policy:v1:{root_hex}");
    let signature = identity.sign(msg.as_bytes()).map_err(|e| e.to_string())?;
    let info = PolicyInfo {
        domains_merkle_root: root_hex,
        domain_count: domains.len() as u64,
        node_mldsa65_pub_hex: hex::encode(identity.public_key_bytes()),
        signature_hex: hex::encode(signature),
    };
    Ok(PolicyManifest { info, domains })
}

/// Verifies the node's ML-DSA-65 signature and that the signing key matches `pq_identity_hash`.
pub fn verify_policy_attestation(
    pq_identity_hash: &str,
    policy: &PolicyInfo,
) -> Result<(), String> {
    let pub_bytes = hex::decode(&policy.node_mldsa65_pub_hex)
        .map_err(|e| format!("invalid policy pubkey hex: {e}"))?;
    let expected_hash = hex::decode(
        pq_identity_hash
            .strip_prefix("0x")
            .unwrap_or(pq_identity_hash),
    )
    .map_err(|e| format!("invalid pq_identity_hash: {e}"))?;
    let digest = Sha256::digest(&pub_bytes);
    if digest.as_slice() != expected_hash.as_slice() {
        return Err("policy signing key does not match node pq_identity_hash".to_string());
    }
    let sig = hex::decode(&policy.signature_hex)
        .map_err(|e| format!("invalid policy signature hex: {e}"))?;
    let msg = format!("avax-l1-dvpn:policy:v1:{}", policy.domains_merkle_root);
    verify_node_signature(&pub_bytes, msg.as_bytes(), &sig).map_err(|e| e.to_string())
}

/// Generates a Merkle membership proof for `raw_domain`.
pub fn generate_domain_proof(
    canonical_domains: &[String],
    raw_domain: &str,
) -> Result<DomainProof, String> {
    let domain = normalize_domain(raw_domain)?;
    let idx = canonical_domains
        .binary_search(&domain)
        .map_err(|_| format!("domain {domain:?} is not in the policy allowlist"))?;
    let root = merkle_root(canonical_domains);
    let mut level: Vec<[u8; 32]> = canonical_domains.iter().map(|d| leaf_hash(d)).collect();
    let mut pos = idx;
    let mut proof = Vec::new();
    while level.len() > 1 {
        let sibling_idx = if pos.is_multiple_of(2) {
            if pos + 1 < level.len() { pos + 1 } else { pos }
        } else {
            pos - 1
        };
        proof.push(format!("0x{}", hex::encode(level[sibling_idx])));
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            let left = level[i];
            let right = if i + 1 < level.len() {
                level[i + 1]
            } else {
                left
            };
            next.push(parent_hash(&left, &right));
            i += 2;
        }
        level = next;
        pos /= 2;
    }
    Ok(DomainProof {
        domain,
        merkle_root: format!("0x{}", hex::encode(root)),
        index: idx as u32,
        proof,
    })
}

/// Verifies a Merkle membership proof against the policy root.
pub fn verify_domain_proof(proof: &DomainProof, expected_root: &str) -> bool {
    let roots_match = proof.merkle_root.eq_ignore_ascii_case(expected_root);
    if !roots_match {
        return false;
    }
    let Ok(root_bytes) = hex::decode(expected_root.strip_prefix("0x").unwrap_or(expected_root))
    else {
        return false;
    };
    if root_bytes.len() != 32 {
        return false;
    }
    let mut current = leaf_hash(&proof.domain);
    let mut idx = proof.index as usize;
    for sibling_hex in &proof.proof {
        let Ok(raw) = hex::decode(sibling_hex.strip_prefix("0x").unwrap_or(sibling_hex)) else {
            return false;
        };
        let Ok(sibling): Result<[u8; 32], _> = raw.as_slice().try_into() else {
            return false;
        };
        current = if idx.is_multiple_of(2) {
            parent_hash(&current, &sibling)
        } else {
            parent_hash(&sibling, &current)
        };
        idx /= 2;
    }
    current.as_slice() == root_bytes.as_slice()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merkle_proofs_verify_for_various_sizes() {
        for domains in [
            vec!["example.com".to_string()],
            vec!["b.com".into(), "a.com".into(), "c.com".into()],
            vec![
                "e.com".into(),
                "a.com".into(),
                "d.com".into(),
                "b.com".into(),
                "c.com".into(),
            ],
        ] {
            let canonical = canonicalize_domains(&domains).unwrap();
            let root = format!("0x{}", hex::encode(merkle_root(&canonical)));
            for d in &canonical {
                let proof = generate_domain_proof(&canonical, d).unwrap();
                assert!(verify_domain_proof(&proof, &root), "proof failed for {d}");
                let mut tampered = proof.clone();
                tampered.domain = "evil.com".to_string();
                assert!(!verify_domain_proof(&tampered, &root));
            }
        }
    }

    #[test]
    fn policy_attestation_binds_identity_and_root() {
        let id = NodeIdentity::generate().unwrap();
        let hash = format!("0x{}", hex::encode(id.identity_hash()));
        let manifest =
            create_policy_manifest(&id, &["example.com".into(), "docs.example.com".into()])
                .unwrap();
        verify_policy_attestation(&hash, &manifest.info).unwrap();
        let mut tampered = manifest.info.clone();
        tampered.domains_merkle_root = format!("0x{}", "00".repeat(32));
        assert!(verify_policy_attestation(&hash, &tampered).is_err());
        assert!(
            verify_policy_attestation(&format!("0x{}", "11".repeat(32)), &manifest.info).is_err()
        );
        assert!(normalize_domain("Bad Domain").is_err());
    }
}
