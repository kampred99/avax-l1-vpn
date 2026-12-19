package pqc

import (
	"testing"
)

func TestHybridX25519MLKEM768AndMLDSA65Handshake(t *testing.T) {
	nodeID, err := GenerateNodeIdentity()
	if err != nil {
		t.Fatalf("GenerateNodeIdentity: %v", err)
	}
	expectedHash := nodeID.IdentityHash()

	ephem, ch, err := NewClientHello("0xdeadbeef", 1)
	if err != nil {
		t.Fatalf("NewClientHello: %v", err)
	}

	sh, serverPSK, err := RespondHybrid(nodeID, ch)
	if err != nil {
		t.Fatalf("RespondHybrid: %v", err)
	}

	clientPSK, err := CompleteHybrid(ephem, ch, sh, &expectedHash, true)
	if err != nil {
		t.Fatalf("CompleteHybrid: %v", err)
	}

	if clientPSK != serverPSK {
		t.Fatalf("PSK mismatch: client=%x server=%x", clientPSK, serverPSK)
	}
	if FormatWireGuardPSK(clientPSK) == "" {
		t.Fatalf("empty base64 PSK")
	}

	// Tampering with ciphertext must fail ML-DSA-65 signature verification.
	tampered := *sh
	tampered.MLKEMCiphertext = append([]byte(nil), sh.MLKEMCiphertext...)
	tampered.MLKEMCiphertext[0] ^= 0xff
	if _, err := CompleteHybrid(ephem, ch, &tampered, &expectedHash, true); err == nil {
		t.Fatalf("expected tampered ServerHello to fail signature check")
	}

	// Downgrade attempt must be rejected when pqRequired == true.
	downgraded := *ch
	downgraded.Suite = "X25519-ONLY"
	downgraded.MLKEMEncap = nil
	if _, _, err := RespondHybrid(nodeID, &downgraded); err != ErrDowngradeRejected {
		t.Fatalf("expected ErrDowngradeRejected, got %v", err)
	}
}
