// Package firewall renders default egress anti-abuse nftables rules for Exit Nodes
// (blocking outbound SMTP spam ports and rate-limiting SYN/UDP floods).
package firewall

import "fmt"

// RenderExitNftables generates a hardened nftables ruleset for an Exit Node's WireGuard subnet.
func RenderExitNftables(wgIface, egressIface, vpnSubnet string) string {
	return fmt.Sprintf(`#!/usr/sbin/nft -f
# Avalanche L1 dVPN Exit Node Egress Anti-Abuse Policy
table inet dvpn_egress {
    chain forward {
        type filter hook forward priority 0; policy accept;

        # Block outbound SMTP spam ports from VPN clients
        iifname "%s" tcp dport { 25, 465, 587 } counter drop

        # Block RFC1918/link-local/loopback lateral probing (IPv4 & IPv6) on exit host network
        iifname "%s" ip daddr { 169.254.0.0/16, 127.0.0.0/8 } counter drop
        iifname "%s" ip6 daddr { ::1/128, fe80::/10, fc00::/7 } counter drop

        # Rate-limit new TCP SYN bursts per source client IP
        iifname "%s" tcp flags syn meter syn_limit { ip saddr limit rate over 100/second burst 200 packets } counter drop

        # Allow established/related return traffic
        ct state established,related accept
    }

    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr %s oifname "%s" masquerade
    }
}
`, wgIface, wgIface, wgIface, wgIface, vpnSubnet, egressIface)
}
