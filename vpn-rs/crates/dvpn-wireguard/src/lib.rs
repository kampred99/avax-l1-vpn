//! Manages Linux kernel WireGuard peers, rotating Post-Quantum PresharedKeys (PSK),
//! real-time byte metering (`wg show <iface> dump`), and 1-hop / 2-hop / 3-hop nested
//! client configurations.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};

/// Tracks cumulative bytes transferred for a WireGuard peer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerUsage {
    pub public_key: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

impl PeerUsage {
    pub fn total_bytes(&self) -> u64 {
        self.rx_bytes.wrapping_add(self.tx_bytes)
    }
}

/// Abstracts kernel `wg` CLI operations so tests and non-root dry runs work
/// without modifying host network interfaces.
pub trait Backend: Send + Sync {
    fn add_or_update_peer(
        &self,
        iface: &str,
        peer_pub_key: &str,
        psk_base64: &str,
        allowed_ip: &str,
    ) -> Result<(), String>;
    fn rotate_psk(&self, iface: &str, peer_pub_key: &str, psk_base64: &str) -> Result<(), String>;
    fn remove_peer(&self, iface: &str, peer_pub_key: &str) -> Result<(), String>;
    fn read_usage(&self, iface: &str, peer_pub_key: &str) -> Result<PeerUsage, String>;

    /// Ensures the kernel WireGuard interface exists with the given private key and address.
    /// Mock/dry-run backends can keep the default no-op implementation.
    fn configure_interface(
        &self,
        _iface: &str,
        _private_key_base64: &str,
        _listen_port: u16,
        _address_cidr: &str,
    ) -> Result<(), String> {
        Ok(())
    }
}

/// Creates a standard WireGuard Curve25519 keypair in base64 format.
pub fn generate_keypair() -> Result<(String, String), String> {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|e| format!("generate wg keypair: {e}"))?;
    keypair_from_private_bytes(&raw)
}

fn keypair_from_private_bytes(raw: &[u8; 32]) -> Result<(String, String), String> {
    let secret = StaticSecret::from(*raw);
    let public = X25519Public::from(&secret);
    let engine = base64::engine::general_purpose::STANDARD;
    Ok((
        engine.encode(secret.to_bytes()),
        engine.encode(public.to_bytes()),
    ))
}

/// Loads a base64 WireGuard private key and returns `(private_base64, public_base64)`.
pub fn keypair_from_private_base64(private_key_base64: &str) -> Result<(String, String), String> {
    let engine = base64::engine::general_purpose::STANDARD;
    let raw = engine
        .decode(private_key_base64.trim())
        .map_err(|e| format!("invalid WireGuard private key base64: {e}"))?;
    let raw: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| "invalid WireGuard private key length (expected 32 bytes)".to_string())?;
    keypair_from_private_bytes(&raw)
}

/// Executes real `wg` commands on a Linux WireGuard interface.
pub struct CliExecBackend {
    pub wg_binary: String,
}

impl Default for CliExecBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl CliExecBackend {
    pub fn new() -> Self {
        Self {
            wg_binary: "wg".to_string(),
        }
    }
}

impl Backend for CliExecBackend {
    fn add_or_update_peer(
        &self,
        iface: &str,
        peer_pub_key: &str,
        psk_base64: &str,
        allowed_ip: &str,
    ) -> Result<(), String> {
        let psk_file = write_temp_psk(psk_base64)?;
        let output = Command::new(&self.wg_binary)
            .args([
                "set",
                iface,
                "peer",
                peer_pub_key,
                "preshared-key",
                psk_file
                    .path()
                    .to_str()
                    .ok_or_else(|| "invalid temp psk path".to_string())?,
                "allowed-ips",
                allowed_ip,
            ])
            .output()
            .map_err(|e| format!("wg set peer: {e}"))?;
        if !output.status.success() {
            return Err(format!(
                "wg set peer: {} ({})",
                output.status,
                combined_output(&output).trim()
            ));
        }
        Ok(())
    }

    fn rotate_psk(&self, iface: &str, peer_pub_key: &str, psk_base64: &str) -> Result<(), String> {
        let psk_file = write_temp_psk(psk_base64)?;
        let output = Command::new(&self.wg_binary)
            .args([
                "set",
                iface,
                "peer",
                peer_pub_key,
                "preshared-key",
                psk_file
                    .path()
                    .to_str()
                    .ok_or_else(|| "invalid temp psk path".to_string())?,
            ])
            .output()
            .map_err(|e| format!("wg rotate psk: {e}"))?;
        if !output.status.success() {
            return Err(format!(
                "wg rotate psk: {} ({})",
                output.status,
                combined_output(&output).trim()
            ));
        }
        Ok(())
    }

    fn configure_interface(
        &self,
        iface: &str,
        private_key_base64: &str,
        listen_port: u16,
        address_cidr: &str,
    ) -> Result<(), String> {
        let key_file = write_temp_psk(private_key_base64)?;
        let key_path = key_file
            .path()
            .to_str()
            .ok_or_else(|| "invalid temp key path".to_string())?;

        let exists = Command::new("ip")
            .args(["link", "show", "dev", iface])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !exists {
            run_checked("ip", &["link", "add", "dev", iface, "type", "wireguard"])?;
        }

        let port_string = listen_port.to_string();
        let mut wg_args = vec!["set", iface, "private-key", key_path];
        if listen_port > 0 {
            wg_args.push("listen-port");
            wg_args.push(&port_string);
        }
        run_checked(&self.wg_binary, &wg_args)?;

        run_checked("ip", &["addr", "replace", address_cidr, "dev", iface])?;
        run_checked("ip", &["link", "set", "dev", iface, "up"])?;
        Ok(())
    }

    fn remove_peer(&self, iface: &str, peer_pub_key: &str) -> Result<(), String> {
        let output = Command::new(&self.wg_binary)
            .args(["set", iface, "peer", peer_pub_key, "remove"])
            .output()
            .map_err(|e| format!("wg remove peer: {e}"))?;
        if !output.status.success() {
            return Err(format!(
                "wg remove peer: {} ({})",
                output.status,
                combined_output(&output).trim()
            ));
        }
        Ok(())
    }

    fn read_usage(&self, iface: &str, peer_pub_key: &str) -> Result<PeerUsage, String> {
        let output = Command::new(&self.wg_binary)
            .args(["show", iface, "dump"])
            .output()
            .map_err(|e| format!("wg show dump: {e}"))?;
        if !output.status.success() {
            return Err(format!(
                "wg show dump: {} ({})",
                output.status,
                combined_output(&output).trim()
            ));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        parse_dump_usage(&stdout, peer_pub_key)
    }
}

fn combined_output(output: &std::process::Output) -> String {
    let mut buf = String::from_utf8_lossy(&output.stdout).into_owned();
    buf.push_str(&String::from_utf8_lossy(&output.stderr));
    buf
}

fn run_checked(binary: &str, args: &[&str]) -> Result<(), String> {
    let output = Command::new(binary)
        .args(args)
        .output()
        .map_err(|e| format!("{binary} {}: {e}", args.join(" ")))?;
    if !output.status.success() {
        return Err(format!(
            "{binary} {}: {} ({})",
            args.join(" "),
            output.status,
            combined_output(&output).trim()
        ));
    }
    Ok(())
}

/// Parses `wg show <iface> dump` tab-separated output.
/// Peer lines have 8 columns: pubkey, psk, endpoint, allowed-ips, handshake, rx, tx, keepalive.
pub fn parse_dump_usage(dump_output: &str, peer_pub_key: &str) -> Result<PeerUsage, String> {
    for (i, line) in dump_output.trim().split('\n').enumerate() {
        if i == 0 {
            continue; // interface header line
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 7 {
            continue;
        }
        if cols[0] == peer_pub_key {
            let rx: u64 = cols[5].parse().map_err(|e| format!("parse rx: {e}"))?;
            let tx: u64 = cols[6].parse().map_err(|e| format!("parse tx: {e}"))?;
            return Ok(PeerUsage {
                public_key: peer_pub_key.to_string(),
                rx_bytes: rx,
                tx_bytes: tx,
            });
        }
    }
    Err(format!("peer {peer_pub_key} not found in wg dump"))
}

fn write_temp_psk(psk_base64: &str) -> Result<tempfile::NamedTempFile, String> {
    let tmp = tempfile::Builder::new()
        .prefix("dvpn-psk-")
        .tempfile()
        .map_err(|e| e.to_string())?;
    let path = tmp.path().to_path_buf();
    let mut file = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&path)
        .map_err(|e| e.to_string())?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())?;
    file.write_all(format!("{}\n", psk_base64.trim()).as_bytes())
        .map_err(|e| e.to_string())?;
    drop(file);
    Ok(tmp)
}

#[derive(Debug, Clone)]
pub struct MockPeerState {
    pub allowed_ip: String,
    pub psk: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// In-memory, thread-safe WireGuard backend for tests and dry-run demos.
#[derive(Default)]
pub struct MockBackend {
    peers: Mutex<HashMap<String, MockPeerState>>,
}

impl MockBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds synthetic rx/tx bytes to a mock peer for integration tests.
    pub fn add_simulated_traffic(
        &self,
        peer_pub_key: &str,
        rx: u64,
        tx: u64,
    ) -> Result<(), String> {
        let mut peers = self.peers.lock().unwrap();
        let peer = peers
            .get_mut(peer_pub_key)
            .ok_or_else(|| "mock wg: peer not found".to_string())?;
        peer.rx_bytes += rx;
        peer.tx_bytes += tx;
        Ok(())
    }

    /// Returns the current PSK stored for a peer in the mock backend.
    pub fn get_peer_psk(&self, peer_pub_key: &str) -> Option<String> {
        self.peers
            .lock()
            .unwrap()
            .get(peer_pub_key)
            .map(|p| p.psk.clone())
    }
}

impl Backend for MockBackend {
    fn add_or_update_peer(
        &self,
        _iface: &str,
        peer_pub_key: &str,
        psk_base64: &str,
        allowed_ip: &str,
    ) -> Result<(), String> {
        self.peers.lock().unwrap().insert(
            peer_pub_key.to_string(),
            MockPeerState {
                allowed_ip: allowed_ip.to_string(),
                psk: psk_base64.to_string(),
                rx_bytes: 0,
                tx_bytes: 0,
            },
        );
        Ok(())
    }

    fn rotate_psk(&self, _iface: &str, peer_pub_key: &str, psk_base64: &str) -> Result<(), String> {
        let mut peers = self.peers.lock().unwrap();
        let peer = peers
            .get_mut(peer_pub_key)
            .ok_or_else(|| "mock wg: peer not found".to_string())?;
        peer.psk = psk_base64.to_string();
        Ok(())
    }

    fn remove_peer(&self, _iface: &str, peer_pub_key: &str) -> Result<(), String> {
        self.peers.lock().unwrap().remove(peer_pub_key);
        Ok(())
    }

    fn read_usage(&self, _iface: &str, peer_pub_key: &str) -> Result<PeerUsage, String> {
        let peers = self.peers.lock().unwrap();
        let peer = peers
            .get(peer_pub_key)
            .ok_or_else(|| "mock wg: peer not found".to_string())?;
        Ok(PeerUsage {
            public_key: peer_pub_key.to_string(),
            rx_bytes: peer.rx_bytes,
            tx_bytes: peer.tx_bytes,
        })
    }
}

/// Describes one hop in a 1-hop, 2-hop, or 3-hop nested WireGuard configuration.
#[derive(Debug, Clone, Default)]
pub struct HopConfig {
    pub role: String,
    pub client_priv_key: String,
    pub assigned_ip: String,
    pub dns: String,
    pub server_pub_key: String,
    pub preshared_key: String,
    pub endpoint: String,
    pub allowed_ips: String,
    pub mtu: i32,
}

/// Generates a standard `wg-quick` INI config for a hop.
pub fn render_client_config(h: &HopConfig) -> String {
    let mut b = String::new();
    let _ = writeln!(
        b,
        "# Avalanche L1 dVPN WireGuard Profile ({} hop, Hybrid ML-KEM-768 PSK)",
        h.role
    );
    let _ = writeln!(b, "[Interface]");
    let _ = writeln!(b, "PrivateKey = {}", h.client_priv_key);
    let _ = writeln!(b, "Address = {}", h.assigned_ip);
    if !h.dns.is_empty() {
        let _ = writeln!(b, "DNS = {}", h.dns);
    }
    if h.mtu > 0 {
        let _ = writeln!(b, "MTU = {}", h.mtu);
    }
    let _ = writeln!(b, "\n[Peer]");
    let _ = writeln!(b, "PublicKey = {}", h.server_pub_key);
    if !h.preshared_key.is_empty() {
        let _ = writeln!(b, "PresharedKey = {}", h.preshared_key);
    }
    let _ = writeln!(b, "Endpoint = {}", h.endpoint);
    let allowed = if !h.allowed_ips.is_empty() {
        h.allowed_ips.clone()
    } else {
        // Capture both IPv4 and IPv6 by default so IPv6 traffic cannot leak around an IPv4-only tunnel.
        "0.0.0.0/0, ::/0".to_string()
    };
    let _ = writeln!(b, "AllowedIPs = {allowed}");
    let _ = writeln!(b, "PersistentKeepalive = 25");
    b
}

/// Convenience alias matching the Go type name.
pub type ArcBackend = Arc<dyn Backend>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_dump_usage_and_render_config() {
        let dump = "priv\tpub\t51820\toff\n\
                    peerA==\tpsk1\t1.2.3.4:5555\t10.66.0.2/32\t1700000000\t123456\t654321\t25\n";

        let u = parse_dump_usage(dump, "peerA==").unwrap();
        assert_eq!(u.rx_bytes, 123456);
        assert_eq!(u.tx_bytes, 654321);
        assert_eq!(u.total_bytes(), 777777);

        let (priv_key, pub_key) = generate_keypair().unwrap();
        assert!(!priv_key.is_empty() && !pub_key.is_empty());

        let cfg = render_client_config(&HopConfig {
            role: "EXIT".to_string(),
            client_priv_key: priv_key,
            assigned_ip: "10.66.0.2/32".to_string(),
            dns: "1.1.1.1".to_string(),
            server_pub_key: pub_key,
            preshared_key: "AAAA==".to_string(),
            endpoint: "203.0.113.10:51820".to_string(),
            allowed_ips: String::new(),
            mtu: 1360,
        });
        assert!(cfg.contains("PresharedKey = AAAA=="));
        assert!(cfg.contains("MTU = 1360"));
        assert!(cfg.contains("AllowedIPs = 0.0.0.0/0, ::/0"));
    }
    #[test]
    fn private_key_base64_reloads_same_public_key() {
        let (priv_b64, pub_b64) = generate_keypair().unwrap();
        let (priv2, pub2) = keypair_from_private_base64(&priv_b64).unwrap();
        assert_eq!(priv2, priv_b64);
        assert_eq!(pub2, pub_b64);
        assert!(keypair_from_private_base64("not-base64!").is_err());
    }
}
