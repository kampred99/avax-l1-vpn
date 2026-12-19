package vpngo_test

import (
	"bytes"
	"context"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/avax-l1-vpn/vpn-go/internal/client"
	"github.com/avax-l1-vpn/vpn-go/internal/node"
	"github.com/avax-l1-vpn/vpn-go/pkg/chain"
	"github.com/avax-l1-vpn/vpn-go/pkg/pqc"
	"github.com/avax-l1-vpn/vpn-go/pkg/voucher"
	"github.com/avax-l1-vpn/vpn-go/pkg/wireguard"
)

func TestEndToEnd_2Hop_USDC_HybridPQ_Rekey_Metering_And_BatchQueue(t *testing.T) {
	const chainID uint64 = 42661
	settlementAddr, _ := voucher.ParseAddressHex("0x1111111111111111111111111111111111111111")
	usdcAddr, _ := voucher.ParseAddressHex("0x3333333333333333333333333333333333333333")
	entryOp, _ := voucher.ParseAddressHex("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	exitOp, _ := voucher.ParseAddressHex("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")

	entryID, _ := pqc.GenerateNodeIdentity()
	exitID, _ := pqc.GenerateNodeIdentity()
	entryHash := entryID.IdentityHash()
	exitHash := exitID.IdentityHash()

	_, entryWGPub, _ := wireguard.GenerateKeypair()
	_, exitWGPub, _ := wireguard.GenerateKeypair()
	entryWG := wireguard.NewMockBackend()
	exitWG := wireguard.NewMockBackend()

	rates := map[[20]byte]node.TokenRate{
		voucher.NativeDVPNAddress: {
			Symbol:     "DVPN",
			TokenAddr:  voucher.FormatAddress(voucher.NativeDVPNAddress),
			Decimals:   18,
			PricePerGB: big.NewInt(50_000_000_000_000_000),
			MinEscrow:  big.NewInt(100_000_000_000_000_000),
		},
		usdcAddr: {
			Symbol:     "USDC",
			TokenAddr:  voucher.FormatAddress(usdcAddr),
			Decimals:   6,
			PricePerGB: big.NewInt(100_000), // $0.10 / GiB
			MinEscrow:  big.NewInt(250_000),
		},
	}

	entrySrv := node.NewServer(node.Config{
		ChainID:        chainID,
		SettlementAddr: settlementAddr,
		OperatorAddr:   entryOp,
		Role:           "ENTRY",
		CountryCode:    "SG",
		ASN:            13335,
		WGIface:        "wg0",
		WGEndpoint:     "203.0.113.10:51820",
		WGPubKey:       entryWGPub,
		Rates:          rates,
	}, entryID, entryWG)

	exitSrv := node.NewServer(node.Config{
		ChainID:        chainID,
		SettlementAddr: settlementAddr,
		OperatorAddr:   exitOp,
		Role:           "EXIT",
		CountryCode:    "JP",
		ASN:            2516,
		WGIface:        "wg0",
		WGEndpoint:     "198.51.100.20:51820",
		WGPubKey:       exitWGPub,
		Rates:          rates,
	}, exitID, exitWG)

	entryHTTP := httptest.NewServer(entrySrv.Handler())
	defer entryHTTP.Close()
	exitHTTP := httptest.NewServer(exitSrv.Handler())
	defer exitHTTP.Close()

	signerPriv, _, err := voucher.GenerateSignerKey()
	if err != nil {
		t.Fatalf("GenerateSignerKey: %v", err)
	}
	sessionID := voucher.Keccak256([]byte("e2e-2hop-usdc-session"))

	sess, err := client.ConnectCircuit(
		context.Background(),
		chainID,
		settlementAddr,
		sessionID,
		usdcAddr,
		signerPriv,
		[]client.HopTarget{
			{ControlURL: entryHTTP.URL, ExpectedIdentityHash: &entryHash, HopMaxAmount: big.NewInt(200_000)},
			{ControlURL: exitHTTP.URL, ExpectedIdentityHash: &exitHash, HopMaxAmount: big.NewInt(500_000)},
		},
		true,
	)
	if err != nil {
		t.Fatalf("ConnectCircuit 2-hop: %v", err)
	}

	// Verify outer hop (Entry) routes only Exit endpoint IP (nested tunnel!) and Exit routes 0.0.0.0/0
	if !strings.Contains(sess.Hops[0].WGConfigText, "AllowedIPs = 198.51.100.20/32") {
		t.Fatalf("Entry hop should route only Exit IP:\n%s", sess.Hops[0].WGConfigText)
	}
	if !strings.Contains(sess.Hops[1].WGConfigText, "AllowedIPs = 0.0.0.0/0") {
		t.Fatalf("Exit hop should route full IPv4 tunnel:\n%s", sess.Hops[1].WGConfigText)
	}

	// Verify Hybrid PQ PSK matches on both Entry & Exit WireGuard backends
	if gotPSK, ok := entryWG.GetPeerPSK(sess.Hops[0].ClientWGPub); !ok || gotPSK != pqc.FormatWireGuardPSK(sess.Hops[0].PSK) {
		t.Fatalf("Entry WireGuard PSK mismatch")
	}
	if gotPSK, ok := exitWG.GetPeerPSK(sess.Hops[1].ClientWGPub); !ok || gotPSK != pqc.FormatWireGuardPSK(sess.Hops[1].PSK) {
		t.Fatalf("Exit WireGuard PSK mismatch")
	}

	// Rotate Exit PQ PSK (epoch 2) and confirm WireGuard PSK updated identically on both sides
	oldExitPSK := sess.Hops[1].PSK
	newExitPSK, err := sess.RekeyHop(context.Background(), 1)
	if err != nil {
		t.Fatalf("RekeyHop: %v", err)
	}
	if newExitPSK == oldExitPSK {
		t.Fatalf("expected fresh rotated PSK")
	}
	if gotPSK, _ := exitWG.GetPeerPSK(sess.Hops[1].ClientWGPub); gotPSK != pqc.FormatWireGuardPSK(newExitPSK) {
		t.Fatalf("Exit WireGuard PSK not rotated")
	}

	// Simulate 512 MiB of tunnel traffic on both hops and submit signed rolling USDC vouchers
	const halfGiB uint64 = 512 << 20
	_ = entryWG.AddSimulatedTraffic(sess.Hops[0].ClientWGPub, halfGiB/2, halfGiB/2)
	_ = exitWG.AddSimulatedTraffic(sess.Hops[1].ClientWGPub, halfGiB/2, halfGiB/2)

	exp := uint64(time.Now().Add(1 * time.Hour).Unix())
	uEntry, _, err := sess.SendSignedUsage(context.Background(), 0, halfGiB, big.NewInt(50_000), exp)
	if err != nil || !uEntry.Accepted || uEntry.MeteredBytes != halfGiB {
		t.Fatalf("Entry usage failed: resp=%+v err=%v", uEntry, err)
	}
	uExit, _, err := sess.SendSignedUsage(context.Background(), 1, halfGiB, big.NewInt(60_000), exp)
	if err != nil || !uExit.Accepted || uExit.MeteredBytes != halfGiB {
		t.Fatalf("Exit usage failed: resp=%+v err=%v", uExit, err)
	}

	// Disconnect both hops with final signed USDC vouchers -> queued for Settlement.submitBatch()
	dEntry, _, err := sess.DisconnectHop(context.Background(), 0, halfGiB, big.NewInt(55_000), exp)
	if err != nil || !dEntry.Disconnected || !dEntry.QueuedBatch {
		t.Fatalf("Entry disconnect failed: %+v err=%v", dEntry, err)
	}
	dExit, _, err := sess.DisconnectHop(context.Background(), 1, halfGiB, big.NewInt(75_000), exp)
	if err != nil || !dExit.Disconnected || !dExit.QueuedBatch {
		t.Fatalf("Exit disconnect failed: %+v err=%v", dExit, err)
	}

	if len(entrySrv.QueuedClaims(usdcAddr)) != 1 || len(exitSrv.QueuedClaims(usdcAddr)) != 1 {
		t.Fatalf("expected 1 queued USDC claim on each hop")
	}
}

func TestSecurityRegressions_AuthExpiredOverflowAndIPRecycling(t *testing.T) {
	const chainID uint64 = 42661
	settlementAddr, _ := voucher.ParseAddressHex("0x1111111111111111111111111111111111111111")
	usdcAddr, _ := voucher.ParseAddressHex("0x3333333333333333333333333333333333333333")
	opAddr, _ := voucher.ParseAddressHex("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")

	nodeID, _ := pqc.GenerateNodeIdentity()
	_, wgPub, _ := wireguard.GenerateKeypair()
	wgBackend := wireguard.NewMockBackend()

	srv := node.NewServer(node.Config{
		ChainID:        chainID,
		SettlementAddr: settlementAddr,
		OperatorAddr:   opAddr,
		Role:           "EXIT",
		CountryCode:    "SG",
		ASN:            13335,
		WGIface:        "wg0",
		WGEndpoint:     "198.51.100.20:51820",
		WGPubKey:       wgPub,
		Rates: map[[20]byte]node.TokenRate{
			usdcAddr: {
				Symbol:     "USDC",
				TokenAddr:  voucher.FormatAddress(usdcAddr),
				Decimals:   6,
				PricePerGB: big.NewInt(100_000),
				MinEscrow:  big.NewInt(250_000),
			},
		},
	}, nodeID, wgBackend)

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	signerPriv, _, _ := voucher.GenerateSignerKey()
	sid1 := voucher.Keccak256([]byte("sec-session-1"))
	sess, err := client.ConnectCircuit(
		context.Background(),
		chainID,
		settlementAddr,
		sid1,
		usdcAddr,
		signerPriv,
		[]client.HopTarget{{ControlURL: ts.URL, HopMaxAmount: big.NewInt(500_000)}},
		true,
	)
	if err != nil {
		t.Fatalf("ConnectCircuit: %v", err)
	}
	firstIP := sess.Hops[0].AssignedIP

	// 1. Unauthenticated /v1/session/rekey MUST return 401
	_, fakeCH, _ := pqc.NewClientHello(sess.SessionIDHex, 2)
	body, _ := json.Marshal(node.RekeyRequest{SessionID: sess.SessionIDHex, AuthSigHex: "0x00", ClientHello: fakeCH})
	resp, err := http.Post(ts.URL+"/v1/session/rekey", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("post rekey: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated rekey, got %d", resp.StatusCode)
	}

	// 2. Unauthenticated /v1/session/disconnect without final voucher MUST return 401
	discBody, _ := json.Marshal(node.DisconnectRequest{SessionID: sess.SessionIDHex})
	resp2, err := http.Post(ts.URL+"/v1/session/disconnect", "application/json", bytes.NewReader(discBody))
	if err != nil {
		t.Fatalf("post disconnect: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated disconnect, got %d", resp2.StatusCode)
	}

	// 3. Expired voucher MUST be rejected (401)
	if _, _, err := sess.SendSignedUsage(context.Background(), 0, 10<<20, big.NewInt(50_000), 1); err == nil {
		t.Fatalf("expected expired voucher to be rejected")
	}

	// 4. Valid usage followed by shrinking cumulativeAmount MUST be rejected
	exp := uint64(time.Now().Add(time.Hour).Unix())
	if _, _, err := sess.SendSignedUsage(context.Background(), 0, 10<<20, big.NewInt(100_000), exp); err != nil {
		t.Fatalf("valid usage failed: %v", err)
	}
	if _, _, err := sess.SendSignedUsage(context.Background(), 0, 10<<20, big.NewInt(50_000), exp); err == nil {
		t.Fatalf("expected shrinking cumulativeAmount to be rejected")
	}

	// 5. >256-bit cumulative_amount MUST return 400 without panicking
	overflowJSON := `{"voucher":{"session_id":"` + sess.SessionIDHex + `","provider":"` +
		voucher.FormatAddress(opAddr) + `","token":"` + voucher.FormatAddress(usdcAddr) +
		`","nonce":99,"bytes_used":100,"cumulative_amount":"99999999999999999999999999999999999999999999999999999999999999999999999999999999","expiry":` +
		`2000000000,"pricing_version":1,"signature_hex":"0x00"}}`
	resp3, err := http.Post(ts.URL+"/v1/session/usage", "application/json", strings.NewReader(overflowJSON))
	if err != nil {
		t.Fatalf("post overflow: %v", err)
	}
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on uint256 overflow, got %d", resp3.StatusCode)
	}

	// 6. Disconnect cleanly and confirm IP is recycled to next session
	if _, _, err := sess.DisconnectHop(context.Background(), 0, 10<<20, big.NewInt(100_000), exp); err != nil {
		t.Fatalf("DisconnectHop: %v", err)
	}
	sid2 := voucher.Keccak256([]byte("sec-session-2"))
	sess2, err := client.ConnectCircuit(
		context.Background(),
		chainID,
		settlementAddr,
		sid2,
		usdcAddr,
		signerPriv,
		[]client.HopTarget{{ControlURL: ts.URL, HopMaxAmount: big.NewInt(500_000)}},
		true,
	)
	if err != nil {
		t.Fatalf("ConnectCircuit 2: %v", err)
	}
	if sess2.Hops[0].AssignedIP != firstIP {
		t.Fatalf("expected disconnected IP %s to be recycled, got %s", firstIP, sess2.Hops[0].AssignedIP)
	}
}

func TestLiveAnvil_GoEIP712MatchesSolidityOnChain(t *testing.T) {
	rpcURL := os.Getenv("ANVIL_RPC_URL")
	settlementHex := os.Getenv("SETTLEMENT_ADDR")
	adapterHex := os.Getenv("ADAPTER_ADDR")
	usdcHex := os.Getenv("USDC_ADDR")
	if rpcURL == "" || settlementHex == "" || adapterHex == "" || usdcHex == "" {
		t.Skip("set ANVIL_RPC_URL, SETTLEMENT_ADDR, ADAPTER_ADDR, USDC_ADDR to run live cross-language Anvil test")
	}

	ctx := context.Background()
	rpc := chain.NewRPCClient(rpcURL)
	cid, err := rpc.ChainID(ctx)
	if err != nil {
		t.Fatalf("ChainID: %v", err)
	}
	if cid != 42661 {
		t.Fatalf("expected chainId 42661, got %d", cid)
	}

	settlementAddr, _ := voucher.ParseAddressHex(settlementHex)
	usdcAddr, _ := voucher.ParseAddressHex(usdcHex)

	// 1. Verify Go EIP-712 domainSeparator matches Solidity Settlement.domainSeparator() byte-for-byte
	onChainDom, err := rpc.QueryDomainSeparator(ctx, settlementHex)
	if err != nil {
		t.Fatalf("QueryDomainSeparator: %v", err)
	}
	goDom := voucher.DomainSeparator(cid, settlementAddr)
	if onChainDom != goDom {
		t.Fatalf("domainSeparator mismatch: onChain=%x go=%x", onChainDom, goDom)
	}

	// 2. Verify Go-signed DVPN & USDC VoucherClaims pass Solidity ERC1271Adapter.isValidSignature() on-chain
	priv, signerAddr, err := voucher.GenerateSignerKey()
	if err != nil {
		t.Fatalf("GenerateSignerKey: %v", err)
	}
	providerAddr, _ := voucher.ParseAddressHex("0x70997970C51812dc3A010C7d01b50e0d17dc79C8")

	for _, tok := range [][20]byte{voucher.NativeDVPNAddress, usdcAddr} {
		claim := &voucher.Claim{
			SessionID:        voucher.Keccak256([]byte("live-anvil-cross-check")),
			Provider:         providerAddr,
			Token:            tok,
			Nonce:            1,
			BytesUsed:        128 << 20,
			CumulativeAmount: big.NewInt(500_000),
			Expiry:           uint64(time.Now().Add(time.Hour).Unix()),
			PricingVersion:   1,
		}
		sig, err := voucher.Sign(priv, cid, settlementAddr, claim)
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		digest := voucher.Digest(cid, settlementAddr, claim)
		ok, err := rpc.VerifySignatureOnChain(ctx, adapterHex, signerAddr, digest, sig)
		if err != nil || !ok {
			t.Fatalf("ERC1271Adapter rejected Go signature for token %x: ok=%v err=%v", tok, ok, err)
		}
	}

	// 3. Verify honest WalletTier detection
	eoaTier, err := rpc.InspectWalletTier(ctx, voucher.FormatAddress(signerAddr))
	if err != nil || eoaTier != chain.TierClassicalEOA {
		t.Fatalf("expected CLASSICAL EOA tier, got %q err=%v", eoaTier, err)
	}
	scTier, err := rpc.InspectWalletTier(ctx, settlementHex)
	if err != nil || scTier != chain.TierSmartAccountERC1271 {
		t.Fatalf("expected SMART ACCOUNT tier, got %q err=%v", scTier, err)
	}
}
