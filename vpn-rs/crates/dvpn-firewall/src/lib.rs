//! Default egress anti-abuse nftables rules for Exit Nodes (blocking outbound
//! SMTP spam ports, lateral/internal network access, client-to-client traffic,
//! control-plane access, and rate-limiting SYN bursts).

/// Generates a hardened nftables ruleset for an Exit Node's WireGuard subnet.
pub fn render_exit_nftables(wg_iface: &str, egress_iface: &str, vpn_subnet: &str) -> String {
    format!(
        r#"#!/usr/sbin/nft -f
# Avalanche L1 dVPN Exit Node Egress Anti-Abuse Policy
table inet dvpn_egress {{
    chain forward {{
        type filter hook forward priority 0; policy accept;

        # Drop invalid conntrack states early
        ct state invalid counter drop

        # Isolate VPN clients from each other (no lateral movement via wg interface)
        iifname "{wg}" oifname "{wg}" counter drop

        # Block outbound SMTP spam ports from VPN clients
        iifname "{wg}" tcp dport {{ 25, 465, 587 }} counter drop

        # Block access to node control-plane / RPC / SSH ports through the tunnel
        iifname "{wg}" tcp dport {{ 22, 8443, 9650 }} counter drop

        # Block RFC1918, CGNAT, link-local, loopback, multicast and reserved ranges (IPv4)
        iifname "{wg}" ip daddr {{ 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 }} counter drop

        # Block loopback, link-local, ULA and multicast ranges (IPv6)
        iifname "{wg}" ip6 daddr {{ ::1/128, fe80::/10, fc00::/7, ff00::/8 }} counter drop

        # Rate-limit new TCP SYN bursts per source client IP
        iifname "{wg}" tcp flags syn meter syn_limit {{ ip saddr limit rate over 100/second burst 200 packets }} counter drop

        # Allow established/related return traffic
        ct state established,related accept
    }}

    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr {subnet} oifname "{egress}" masquerade
    }}
}}
"#,
        wg = wg_iface,
        subnet = vpn_subnet,
        egress = egress_iface
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_hardened_policy() {
        let out = render_exit_nftables("wg0", "eth0", "10.66.0.0/16");
        assert!(out.contains(r#"iifname "wg0" tcp dport { 25, 465, 587 } counter drop"#));
        assert!(out.contains(r#"iifname "wg0" tcp dport { 22, 8443, 9650 } counter drop"#));
        assert!(out.contains(r#"iifname "wg0" oifname "wg0" counter drop"#));
        assert!(out.contains("10.0.0.0/8"));
        assert!(out.contains("172.16.0.0/12"));
        assert!(out.contains("192.168.0.0/16"));
        assert!(out.contains("100.64.0.0/10"));
        assert!(out.contains("ff00::/8"));
        assert!(out.contains(r#"ip saddr 10.66.0.0/16 oifname "eth0" masquerade"#));
    }
}
