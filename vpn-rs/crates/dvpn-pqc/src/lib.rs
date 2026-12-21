//! Hybrid Post-Quantum key establishment and node authentication for the
//! Avalanche L1 dVPN control plane:
//! - Key Establishment: X25519 (RFC 7748) + ML-KEM-768 (FIPS 203)
//! - Node Identity Auth: ML-DSA-65 (FIPS 204)
//! - KDF: HKDF-SHA-256 over the full handshake transcript -> 32-byte WireGuard PSK
//!
//! Downgrade protection: when `pq_required` is set, classical-only handshakes are rejected.

use std::fmt;
use std::sync::Arc;

use base64::Engine as _;
use hkdf::Hkdf;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Generate as DsaGenerate, KeyExport as DsaKeyExport,
    Keypair as DsaKeypair, MlDsa65, Seed as DsaSeed, Signature as DsaSignature, Signer, SigningKey,
    Verifier, VerifyingKey,
};
use ml_kem::{
    Ciphertext, Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey, Kem,
    KeyExport as KemKeyExport, MlKem768, TryKeyInit as KemTryKeyInit,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};

pub const SUITE_HYBRID_X25519_MLKEM768: &str = "X25519+ML-KEM-768/ML-DSA-65/HKDF-SHA256";
const PSK_DOMAIN_INFO: &[u8] = b"avax-l1-dvpn:wg-psk:v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PqcError {
    DowngradeRejected,
    InvalidSignature,
    Other(String),
}

impl fmt::Display for PqcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PqcError::DowngradeRejected => {
                write!(
                    f,
                    "pqc: classical-only fallback rejected under PQ_REQUIRED policy"
                )
            }
            PqcError::InvalidSignature => write!(f, "pqc: invalid ML-DSA-65 node signature"),
            PqcError::Other(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for PqcError {}

fn other(msg: impl Into<String>) -> PqcError {
    PqcError::Other(msg.into())
}

fn random32() -> Result<[u8; 32], PqcError> {
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf).map_err(|e| other(format!("csprng failure: {e}")))?;
    Ok(buf)
}

/// Node's long-lived ML-DSA-65 signing identity.
#[derive(Clone)]
pub struct NodeIdentity {
    signing_key: Arc<SigningKey<MlDsa65>>,
    public_key_bytes: Vec<u8>,
}

impl NodeIdentity {
    /// Creates a fresh FIPS 204 ML-DSA-65 keypair.
    pub fn generate() -> Result<Self, PqcError> {
        let signing_key = SigningKey::<MlDsa65>::generate();
        let public_key_bytes = DsaKeyExport::to_bytes(&signing_key.verifying_key()).to_vec();
        Ok(Self {
            signing_key: Arc::new(signing_key),
            public_key_bytes,
        })
    }

    /// Loads an ML-DSA-65 identity from a 32-byte deterministic seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let seed_arr = DsaSeed::from(*seed);
        let signing_key = SigningKey::<MlDsa65>::from_seed(&seed_arr);
        let public_key_bytes = DsaKeyExport::to_bytes(&signing_key.verifying_key()).to_vec();
        Self {
            signing_key: Arc::new(signing_key),
            public_key_bytes,
        }
    }

    /// Exports the 32-byte ML-DSA-65 seed for persistence.
    pub fn seed(&self) -> [u8; 32] {
        let seed = DsaKeyExport::to_bytes(&*self.signing_key);
        let mut out = [0u8; 32];
        out.copy_from_slice(&seed);
        out
    }

    /// Raw ML-DSA-65 public key bytes.
    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.public_key_bytes.clone()
    }

    /// SHA-256(ML-DSA-65 pubkey), suitable for `ProviderRegistry.pqIdentityHash`.
    pub fn identity_hash(&self) -> [u8; 32] {
        let digest = Sha256::digest(&self.public_key_bytes);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    /// Authenticates a handshake transcript with ML-DSA-65.
    pub fn sign(&self, transcript: &[u8]) -> Result<Vec<u8>, PqcError> {
        let sig: DsaSignature<MlDsa65> = self.signing_key.sign(transcript);
        Ok(sig.encode().to_vec())
    }
}

/// Verifies an ML-DSA-65 signature against a node's raw public key bytes.
pub fn verify_node_signature(
    pub_bytes: &[u8],
    transcript: &[u8],
    sig: &[u8],
) -> Result<(), PqcError> {
    let vk_enc = EncodedVerifyingKey::<MlDsa65>::try_from(pub_bytes)
        .map_err(|_| other("unmarshal mldsa65 pubkey: invalid length"))?;
    let vk = VerifyingKey::<MlDsa65>::decode(&vk_enc);
    let sig_enc =
        EncodedSignature::<MlDsa65>::try_from(sig).map_err(|_| PqcError::InvalidSignature)?;
    let sig = DsaSignature::<MlDsa65>::decode(&sig_enc).ok_or(PqcError::InvalidSignature)?;
    vk.verify(transcript, &sig)
        .map_err(|_| PqcError::InvalidSignature)
}

/// Client's per-handshake X25519 and ML-KEM-768 ephemeral keys.
pub struct ClientEphemeral {
    x25519_priv: StaticSecret,
    mlkem_decap: DecapsulationKey<MlKem768>,
}

mod b64_bytes {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Vec<u8>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        STANDARD.decode(s).map_err(serde::de::Error::custom)
    }
}

/// Sent by the client to initiate a hybrid PQ PSK handshake or rekey.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientHello {
    pub suite: String,
    pub session_id: String,
    pub rekey_epoch: u64,
    #[serde(with = "b64_bytes")]
    pub x25519_pub: Vec<u8>,
    #[serde(rename = "mlkem768_encap_key", with = "b64_bytes")]
    pub mlkem_encap: Vec<u8>,
}

/// Returned by the node to complete the hybrid PQ PSK handshake.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServerHello {
    pub suite: String,
    pub session_id: String,
    pub rekey_epoch: u64,
    #[serde(with = "b64_bytes")]
    pub x25519_pub: Vec<u8>,
    #[serde(rename = "mlkem768_ciphertext", with = "b64_bytes")]
    pub mlkem_ciphertext: Vec<u8>,
    #[serde(rename = "node_mldsa65_pub", with = "b64_bytes")]
    pub node_mldsa_pub: Vec<u8>,
    #[serde(with = "b64_bytes")]
    pub signature: Vec<u8>,
}

/// Signed liveness response for `GET /v1/probe?nonce=...`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProbeResponse {
    pub nonce: String,
    pub timestamp: u64,
    pub suite: String,
    #[serde(rename = "node_mldsa65_pub", with = "b64_bytes")]
    pub node_mldsa_pub: Vec<u8>,
    #[serde(with = "b64_bytes")]
    pub signature: Vec<u8>,
}

fn probe_transcript(nonce: &str, timestamp: u64) -> Vec<u8> {
    format!("avax-l1-dvpn:probe:v1:{nonce}:{timestamp}").into_bytes()
}

impl NodeIdentity {
    /// Signs a liveness probe challenge with the node's ML-DSA-65 identity key.
    pub fn sign_probe(&self, nonce: &str, timestamp: u64) -> Result<ProbeResponse, PqcError> {
        let transcript = probe_transcript(nonce, timestamp);
        let signature = self.sign(&transcript)?;
        Ok(ProbeResponse {
            nonce: nonce.to_string(),
            timestamp,
            suite: SUITE_HYBRID_X25519_MLKEM768.to_string(),
            node_mldsa_pub: self.public_key_bytes(),
            signature,
        })
    }
}

/// Verifies a signed liveness probe and optional expected `pqIdentityHash`.
pub fn verify_probe(
    resp: &ProbeResponse,
    expected_identity_hash: Option<&[u8; 32]>,
) -> Result<(), PqcError> {
    if resp.suite != SUITE_HYBRID_X25519_MLKEM768 {
        return Err(PqcError::DowngradeRejected);
    }
    if let Some(expected) = expected_identity_hash {
        let digest = Sha256::digest(&resp.node_mldsa_pub);
        if digest.as_slice() != expected {
            return Err(other(
                "pqc: node ML-DSA-65 identity hash does not match on-chain registry",
            ));
        }
    }
    let transcript = probe_transcript(&resp.nonce, resp.timestamp);
    verify_node_signature(&resp.node_mldsa_pub, &transcript, &resp.signature)
}

/// Generates fresh ephemeral X25519 + ML-KEM-768 keys for a session or rekey epoch.
pub fn new_client_hello(
    session_id: &str,
    rekey_epoch: u64,
) -> Result<(ClientEphemeral, ClientHello), PqcError> {
    let x_secret = StaticSecret::from(random32()?);
    let x_pub = X25519Public::from(&x_secret);
    let (mlkem_decap, mlkem_encap) = MlKem768::generate_keypair();
    let ephem = ClientEphemeral {
        x25519_priv: x_secret,
        mlkem_decap,
    };
    let hello = ClientHello {
        suite: SUITE_HYBRID_X25519_MLKEM768.to_string(),
        session_id: session_id.to_string(),
        rekey_epoch,
        x25519_pub: x_pub.to_bytes().to_vec(),
        mlkem_encap: KemKeyExport::to_bytes(&mlkem_encap).to_vec(),
    };
    Ok((ephem, hello))
}

/// Executes the server side of the hybrid X25519 + ML-KEM-768 handshake, signs the
/// transcript with the node's ML-DSA-65 identity key, and returns the derived PSK.
pub fn respond_hybrid(
    node_id: &NodeIdentity,
    ch: &ClientHello,
) -> Result<(ServerHello, [u8; 32]), PqcError> {
    if ch.suite != SUITE_HYBRID_X25519_MLKEM768 || ch.mlkem_encap.is_empty() {
        return Err(PqcError::DowngradeRejected);
    }

    let client_x_bytes: [u8; 32] = ch
        .x25519_pub
        .as_slice()
        .try_into()
        .map_err(|_| other("parse client x25519 pub: invalid length"))?;
    let client_x_pub = X25519Public::from(client_x_bytes);
    let ek = EncapsulationKey::<MlKem768>::new_from_slice(&ch.mlkem_encap)
        .map_err(|_| other("parse client ml-kem-768 key: invalid key"))?;

    let server_x_secret = StaticSecret::from(random32()?);
    let server_x_pub = X25519Public::from(&server_x_secret);
    let shared = server_x_secret.diffie_hellman(&client_x_pub);
    if !shared.was_contributory() {
        return Err(other("x25519 ecdh: low-order public key"));
    }
    let x_shared = shared.to_bytes();

    let (pq_ciphertext, pq_shared) = ek.encapsulate();

    let mut sh = ServerHello {
        suite: SUITE_HYBRID_X25519_MLKEM768.to_string(),
        session_id: ch.session_id.clone(),
        rekey_epoch: ch.rekey_epoch,
        x25519_pub: server_x_pub.to_bytes().to_vec(),
        mlkem_ciphertext: pq_ciphertext.to_vec(),
        node_mldsa_pub: node_id.public_key_bytes(),
        signature: Vec::new(),
    };

    let transcript = build_transcript(ch, &sh);
    sh.signature = node_id.sign(&transcript)?;
    let psk = derive_psk(&x_shared, &pq_shared, &transcript)?;
    Ok((sh, psk))
}

/// Verifies the node's ML-DSA-65 transcript signature (and optional expected on-chain
/// `pqIdentityHash`), decapsulates ML-KEM-768 + X25519, and returns the matching PSK.
pub fn complete_hybrid(
    ephem: &ClientEphemeral,
    ch: &ClientHello,
    sh: &ServerHello,
    expected_identity_hash: Option<&[u8; 32]>,
    pq_required: bool,
) -> Result<[u8; 32], PqcError> {
    if pq_required && (sh.suite != SUITE_HYBRID_X25519_MLKEM768 || sh.mlkem_ciphertext.is_empty()) {
        return Err(PqcError::DowngradeRejected);
    }
    if sh.session_id != ch.session_id || sh.rekey_epoch != ch.rekey_epoch {
        return Err(other("pqc: session or rekey epoch mismatch"));
    }

    if let Some(expected) = expected_identity_hash {
        let digest = Sha256::digest(&sh.node_mldsa_pub);
        if digest.as_slice() != expected {
            return Err(other(
                "pqc: node ML-DSA-65 identity hash does not match on-chain registry",
            ));
        }
    }

    let transcript = build_transcript(ch, sh);
    verify_node_signature(&sh.node_mldsa_pub, &transcript, &sh.signature)?;

    let server_x_bytes: [u8; 32] = sh
        .x25519_pub
        .as_slice()
        .try_into()
        .map_err(|_| other("parse server x25519 pub: invalid length"))?;
    let server_x_pub = X25519Public::from(server_x_bytes);
    let shared = ephem.x25519_priv.diffie_hellman(&server_x_pub);
    if !shared.was_contributory() {
        return Err(other("x25519 ecdh: low-order public key"));
    }
    let x_shared = shared.to_bytes();

    let ct = Ciphertext::<MlKem768>::try_from(sh.mlkem_ciphertext.as_slice())
        .map_err(|_| other("ml-kem-768 decapsulate: invalid ciphertext length"))?;
    let pq_shared = ephem.mlkem_decap.decapsulate(&ct);

    derive_psk(&x_shared, &pq_shared, &transcript)
}

/// Encodes a 32-byte PSK into standard WireGuard base64 format.
pub fn format_wireguard_psk(psk: &[u8; 32]) -> String {
    base64::engine::general_purpose::STANDARD.encode(psk)
}

fn write_len_prefixed(h: &mut Sha256, b: &[u8]) {
    h.update((b.len() as u32).to_be_bytes());
    h.update(b);
}

fn build_transcript(ch: &ClientHello, sh: &ServerHello) -> Vec<u8> {
    let mut h = Sha256::new();
    write_len_prefixed(&mut h, SUITE_HYBRID_X25519_MLKEM768.as_bytes());
    write_len_prefixed(&mut h, ch.session_id.as_bytes());
    h.update(ch.rekey_epoch.to_be_bytes());
    write_len_prefixed(&mut h, &ch.x25519_pub);
    write_len_prefixed(&mut h, &ch.mlkem_encap);
    write_len_prefixed(&mut h, &sh.x25519_pub);
    write_len_prefixed(&mut h, &sh.mlkem_ciphertext);
    write_len_prefixed(&mut h, &sh.node_mldsa_pub);
    h.finalize().to_vec()
}

fn derive_psk(x_shared: &[u8], pq_shared: &[u8], transcript: &[u8]) -> Result<[u8; 32], PqcError> {
    let mut ikm = Vec::with_capacity(x_shared.len() + pq_shared.len());
    ikm.extend_from_slice(x_shared);
    ikm.extend_from_slice(pq_shared);

    let hk = Hkdf::<Sha256>::new(Some(transcript), &ikm);
    let mut out = [0u8; 32];
    hk.expand(PSK_DOMAIN_INFO, &mut out)
        .map_err(|_| other("hkdf derive psk: invalid length"))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_x25519_mlkem768_and_mldsa65_handshake() {
        let node_id = NodeIdentity::generate().expect("GenerateNodeIdentity");
        let expected_hash = node_id.identity_hash();

        let (ephem, ch) = new_client_hello("0xdeadbeef", 1).expect("NewClientHello");
        let (sh, server_psk) = respond_hybrid(&node_id, &ch).expect("RespondHybrid");
        let client_psk =
            complete_hybrid(&ephem, &ch, &sh, Some(&expected_hash), true).expect("CompleteHybrid");

        assert_eq!(client_psk, server_psk);
        assert!(!format_wireguard_psk(&client_psk).is_empty());

        // Tampering with ciphertext must fail ML-DSA-65 signature verification.
        let mut tampered = sh.clone();
        tampered.mlkem_ciphertext[0] ^= 0xff;
        assert!(complete_hybrid(&ephem, &ch, &tampered, Some(&expected_hash), true).is_err());

        // Downgrade attempt must be rejected when pq_required == true.
        let mut downgraded = ch.clone();
        downgraded.suite = "X25519-ONLY".to_string();
        downgraded.mlkem_encap = Vec::new();
        assert_eq!(
            respond_hybrid(&node_id, &downgraded).unwrap_err(),
            PqcError::DowngradeRejected
        );
    }

    #[test]
    fn seed_roundtrip_keeps_identity_stable() {
        let a = NodeIdentity::generate().unwrap();
        let seed = a.seed();
        let b = NodeIdentity::from_seed(&seed);
        assert_eq!(a.identity_hash(), b.identity_hash());
        assert_eq!(a.public_key_bytes(), b.public_key_bytes());
        assert_eq!(b.seed(), seed);
    }

    #[test]
    fn hybrid_handshake_transcript_binding_rejects_field_tampering() {
        let node = NodeIdentity::generate().unwrap();
        let hash = node.identity_hash();
        let (ephem, ch) = new_client_hello("0xfeed", 1).unwrap();
        let (sh, psk) = respond_hybrid(&node, &ch).unwrap();
        assert_eq!(
            complete_hybrid(&ephem, &ch, &sh, Some(&hash), true).unwrap(),
            psk
        );

        // Any tampered ServerHello field must break ML-DSA transcript verification or binding.
        let mut bad = sh.clone();
        bad.session_id.push('x');
        assert!(complete_hybrid(&ephem, &ch, &bad, Some(&hash), true).is_err());
        let mut bad = sh.clone();
        bad.rekey_epoch += 1;
        assert!(complete_hybrid(&ephem, &ch, &bad, Some(&hash), true).is_err());
        let mut bad = sh.clone();
        bad.suite = "X25519-ONLY".to_string();
        assert_eq!(
            complete_hybrid(&ephem, &ch, &bad, Some(&hash), true).unwrap_err(),
            PqcError::DowngradeRejected
        );
        for mutate in [0usize, 1, 2] {
            let mut bad = sh.clone();
            match mutate {
                0 => bad.x25519_pub[0] ^= 0xff,
                1 => bad.mlkem_ciphertext[0] ^= 0xff,
                _ => bad.node_mldsa_pub[0] ^= 0xff,
            }
            assert!(complete_hybrid(&ephem, &ch, &bad, Some(&hash), true).is_err());
        }
        let mut bad = sh.clone();
        bad.signature[0] ^= 0xff;
        assert!(complete_hybrid(&ephem, &ch, &bad, Some(&hash), true).is_err());

        // Wrong expected identity hash fails even with a valid signature.
        assert!(complete_hybrid(&ephem, &ch, &sh, Some(&[0u8; 32]), true).is_err());
    }

    #[test]
    fn signed_liveness_probe_roundtrip_and_tamper_rejection() {
        let id = NodeIdentity::generate().unwrap();
        let probe = id.sign_probe("nonce-123", 1_900_000_000).unwrap();
        let hash = id.identity_hash();
        verify_probe(&probe, Some(&hash)).unwrap();
        let mut tampered = probe.clone();
        tampered.timestamp += 1;
        assert!(verify_probe(&tampered, Some(&hash)).is_err());
        let wrong_hash = [0u8; 32];
        assert!(verify_probe(&probe, Some(&wrong_hash)).is_err());
    }

    #[test]
    fn hello_wire_json_uses_base64_and_snake_case() {
        let (_, ch) = new_client_hello("0xsession", 7).unwrap();
        let json = serde_json::to_value(&ch).unwrap();
        assert!(json["x25519_pub"].is_string());
        assert!(json["mlkem768_encap_key"].is_string());
        assert_eq!(json["rekey_epoch"], 7);
        let round: ClientHello = serde_json::from_value(json).unwrap();
        assert_eq!(round, ch);
    }
}
