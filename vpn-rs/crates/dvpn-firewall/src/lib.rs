//! Default egress anti-abuse nftables rules for Exit Nodes (blocking outbound
//! SMTP spam ports, lateral/internal network access, client-to-client traffic,
//! control-plane access, and rate-limiting SYN bursts). Optional CIDR allow/block
//! policies support restricted exit nodes.

/// Generates a hardened nftables ruleset for an Exit Node's WireGuard subnet.
pub fn render_exit_nftables(wg_iface: &str, egress_iface: &str, vpn_subnet: &str) -> String {
    render_exit_nftables_policy(wg_iface, egress_iface, vpn_subnet, &[], &[])
        .expect("empty policy is always valid")
}

fn is_valid_cidr(cidr: &str) -> bool {
    !cidr.is_empty()
        && cidr.len() <= 64
        && cidr
            .chars()
            .all(|c| c.is_ascii_hexdigit() || matches!(c, '.' | ':' | '/'))
}

fn split_cidrs(list: &[String]) -> Result<(Vec<String>, Vec<String>), String> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for raw in list {
        let cidr = raw.trim();
        if !is_valid_cidr(cidr) {
            return Err(format!("invalid CIDR: {raw:?}"));
        }
        if cidr.contains(':') {
            v6.push(cidr.to_string());
        } else {
            v4.push(cidr.to_string());
        }
    }
    Ok((v4, v6))
}

/// Generates a hardened nftables ruleset with optional destination CIDR allowlist
/// (restricted exit node: only listed destinations allowed) and extra blocklist.
pub fn render_exit_nftables_policy(
    wg_iface: &str,
    egress_iface: &str,
    vpn_subnet: &str,
    allow_cidrs: &[String],
    block_cidrs: &[String],
) -> Result<String, String> {
    let (allow_v4, allow_v6) = split_cidrs(allow_cidrs)?;
    let (block_v4, block_v6) = split_cidrs(block_cidrs)?;
    let mut policy_rules = String::new();
    if !block_v4.is_empty() {
        policy_rules.push_str(&format!(
            "        iifname \"{wg_iface}\" ip daddr {{ {block} }} counter drop\n",
            block = block_v4.join(", ")
        ));
    }
    if !block_v6.is_empty() {
        policy_rules.push_str(&format!(
            "        iifname \"{wg_iface}\" ip6 daddr {{ {block} }} counter drop\n",
            block = block_v6.join(", ")
        ));
    }
    if !allow_cidrs.is_empty() {
        let allowed_v4 = if allow_v4.is_empty() {
            "0.0.0.0/0".to_string()
        } else {
            allow_v4.join(", ")
        };
        let allowed_v6 = if allow_v6.is_empty() {
            "::/0".to_string()
        } else {
            allow_v6.join(", ")
        };
        if allow_v4.is_empty() {
            policy_rules.push_str(&format!(
                "        iifname \"{wg_iface}\" ip daddr != {{ 0.0.0.0/0 }} counter drop\n"
            ));
        } else {
            policy_rules.push_str(&format!(
                "        # Restricted exit allowlist (IPv4)\n        iifname \"{wg_iface}\" ip daddr != {{ {allowed_v4} }} counter drop\n"
            ));
        }
        if allow_v6.is_empty() {
            policy_rules.push_str(&format!(
                "        iifname \"{wg_iface}\" ip6 daddr != {{ ::/0 }} counter drop\n"
            ));
        } else {
            policy_rules.push_str(&format!(
                "        # Restricted exit allowlist (IPv6)\n        iifname \"{wg_iface}\" ip6 daddr != {{ {allowed_v6} }} counter drop\n"
            ));
        }
    }

    Ok(format!(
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

{policy_rules}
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
        egress = egress_iface,
        policy_rules = policy_rules
    ))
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

    #[test]
    fn renders_restricted_allowlist_and_blocklist() {
        let allow = vec!["1.1.1.0/24".to_string(), "2606:4700::/32".to_string()];
        let block = vec!["203.0.113.0/24".to_string()];
        let out =
            render_exit_nftables_policy("wg0", "eth0", "10.66.0.0/16", &allow, &block).unwrap();
        assert!(out.contains(r#"ip daddr { 203.0.113.0/24 } counter drop"#));
        assert!(out.contains(r#"ip daddr != { 1.1.1.0/24 } counter drop"#));
        assert!(out.contains(r#"ip6 daddr != { 2606:4700::/32 } counter drop"#));
        // Invalid CIDR (nft injection attempt) rejected.
        assert!(
            render_exit_nftables_policy(
                "wg0",
                "eth0",
                "10.66.0.0/16",
                &["1.1.1.0/24; drop".to_string()],
                &[]
            )
            .is_err()
        );
    }

    #[test]
    fn allowlist_without_ipv6_drops_ipv6() {
        let out = render_exit_nftables_policy(
            "wg0",
            "eth0",
            "10.66.0.0/16",
            &["1.1.1.0/24".to_string()],
            &[],
        )
        .unwrap();
        assert!(out.contains(r#"ip6 daddr != { ::/0 } counter drop"#));
    }
}
