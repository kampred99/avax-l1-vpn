package wireguard

import (
	"strings"
	"testing"
)

func TestParseDumpUsageAndRenderConfig(t *testing.T) {
	dump := "priv\tpub\t51820\toff\n" +
		"peerA==\tpsk1\t1.2.3.4:5555\t10.66.0.2/32\t1700000000\t123456\t654321\t25\n"

	u, err := ParseDumpUsage(dump, "peerA==")
	if err != nil {
		t.Fatalf("ParseDumpUsage: %v", err)
	}
	if u.RxBytes != 123456 || u.TxBytes != 654321 || u.TotalBytes() != 777777 {
		t.Fatalf("unexpected usage: %+v", u)
	}

	priv, pub, err := GenerateKeypair()
	if err != nil || priv == "" || pub == "" {
		t.Fatalf("GenerateKeypair failed: %v", err)
	}

	cfg := RenderClientConfig(HopConfig{
		Role:          "EXIT",
		ClientPrivKey: priv,
		AssignedIP:    "10.66.0.2/32",
		DNS:           "1.1.1.1",
		ServerPubKey:  pub,
		PresharedKey:  "AAAA==",
		Endpoint:      "203.0.113.10:51820",
		MTU:           1360,
	})
	if !strings.Contains(cfg, "PresharedKey = AAAA==") || !strings.Contains(cfg, "MTU = 1360") {
		t.Fatalf("unexpected rendered config:\n%s", cfg)
	}
}
