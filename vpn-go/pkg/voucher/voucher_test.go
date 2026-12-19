package voucher

import (
	"math/big"
	"testing"
)

func TestVoucherSignAndRecoverDVPNAndUSDC(t *testing.T) {
	priv, signerAddr, err := GenerateSignerKey()
	if err != nil {
		t.Fatalf("GenerateSignerKey: %v", err)
	}
	settlementAddr, _ := ParseAddressHex("0x1111111111111111111111111111111111111111")
	providerAddr, _ := ParseAddressHex("0x2222222222222222222222222222222222222222")
	usdcAddr, _ := ParseAddressHex("0x3333333333333333333333333333333333333333")

	for _, tc := range []struct {
		name  string
		token [20]byte
		amt   *big.Int
	}{
		{"DVPN_18dec", NativeDVPNAddress, big.NewInt(400_000_000_000_000_000)},
		{"USDC_6dec", usdcAddr, big.NewInt(250_000)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Claim{
				SessionID:        Keccak256([]byte("session-" + tc.name)),
				Provider:         providerAddr,
				Token:            tc.token,
				Nonce:            2,
				BytesUsed:        25_000_000,
				CumulativeAmount: tc.amt,
				Expiry:           1_900_000_000,
				PricingVersion:   1,
			}
			if _, err := Sign(priv, 42661, settlementAddr, c); err != nil {
				t.Fatalf("Sign: %v", err)
			}
			got, err := RecoverSigner(42661, settlementAddr, c)
			if err != nil {
				t.Fatalf("RecoverSigner: %v", err)
			}
			if got != signerAddr {
				t.Fatalf("recovered %x != expected %x", got, signerAddr)
			}

			// Mutating cumulativeAmount must change recovered address
			c.CumulativeAmount = new(big.Int).Add(tc.amt, big.NewInt(1))
			gotBad, err := RecoverSigner(42661, settlementAddr, c)
			if err == nil && gotBad == signerAddr {
				t.Fatalf("expected tampered claim to fail verification")
			}
		})
	}
}
