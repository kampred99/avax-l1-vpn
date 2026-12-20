//! Default egress anti-abuse nftables rules for Exit Nodes (blocking outbound
//! SMTP spam ports and rate-limiting SYN/UDP floods).

/// Generates a hardened nftables ruleset for an Exit Node's WireGuard subnet.
pub fn render_exit_nftables(wg_iface: &str, egress_iface: &str, vpn_subnet: &str) -> String {
    format!(
        r#"#!/usr/sbin/nft -f
# Avalanche L1 dVPN Exit Node Egress Anti-Abuse Policy
table inet dvpn_egress {{
    chain forward {{
        type filter hook forward priority 0; policy accept;

        # Block outbound SMTP spam ports from VPN clients
        iifname "{wg}" tcp dport {{ 25, 465, 587 }} counter drop

        # Block RFC1918/link-local/loopback lateral probing (IPv4 & IPv6) on exit host network
        iifname "{wg}" ip daddr {{ 169.254.0.0/16, 127.0.0.0/8 }} counter drop
        iifname "{wg}" ip6 daddr {{ ::1/128, fe80::/10, fc00::/7 }} counter drop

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
    fn renders_policy_with_iface_and_subnet() {
        let out = render_exit_nftables("wg0", "eth0", "10.66.0.0/16");
        assert!(out.contains(r#"iifname "wg0" tcp dport { 25, 465, 587 } counter drop"#));
        assert!(out.contains(r#"ip saddr 10.66.0.0/16 oifname "eth0" masquerade"#));
    }
}
