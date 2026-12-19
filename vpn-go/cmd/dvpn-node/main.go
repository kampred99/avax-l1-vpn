package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"os"
	"time"

	"github.com/avax-l1-vpn/vpn-go/internal/node"
	"github.com/avax-l1-vpn/vpn-go/pkg/firewall"
	"github.com/avax-l1-vpn/vpn-go/pkg/pqc"
	"github.com/avax-l1-vpn/vpn-go/pkg/voucher"
	"github.com/avax-l1-vpn/vpn-go/pkg/wireguard"
)

func main() {
	listenAddr := flag.String("listen", ":8443", "control-plane HTTP listen address")
	chainID := flag.Uint64("chain-id", 42661, "Avalanche L1 chain ID")
	settlementHex := flag.String("settlement", "0x0000000000000000000000000000000000000001", "Settlement.sol address")
	operatorHex := flag.String("operator", "0x70997970C51812dc3A010C7d01b50e0d17dc79C8", "Provider operator EVM address")
	usdcHex := flag.String("usdc", "0x5FbDB2315678afecb367f032d93F642f64180aa3", "ICTT USDC ERC-20 address on L1")
	role := flag.String("role", "EXIT", "Node role: ENTRY, MIDDLE, EXIT, ALL")
	country := flag.String("country", "SG", "ISO-3166 alpha-2 country code")
	asn := flag.Uint("asn", 13335, "Autonomous System Number")
	wgIface := flag.String("wg-iface", "wg0", "WireGuard network interface")
	wgEndpoint := flag.String("wg-endpoint", "127.0.0.1:51820", "Public WireGuard UDP endpoint")
	mockWG := flag.Bool("mock-wg", true, "Use in-memory WireGuard backend (set false on Linux root VPS)")
	printNft := flag.Bool("print-nftables", false, "Print egress anti-abuse nftables rules and exit")
	flag.Parse()

	if *printNft {
		fmt.Print(firewall.RenderExitNftables(*wgIface, "eth0", "10.66.0.0/16"))
		return
	}

	settlementAddr, err := voucher.ParseAddressHex(*settlementHex)
	if err != nil {
		log.Fatalf("invalid --settlement: %v", err)
	}
	operatorAddr, err := voucher.ParseAddressHex(*operatorHex)
	if err != nil {
		log.Fatalf("invalid --operator: %v", err)
	}
	usdcAddr, err := voucher.ParseAddressHex(*usdcHex)
	if err != nil {
		log.Fatalf("invalid --usdc: %v", err)
	}

	id, err := pqc.GenerateNodeIdentity()
	if err != nil {
		log.Fatalf("generate ML-DSA-65 identity: %v", err)
	}
	_, wgPub, err := wireguard.GenerateKeypair()
	if err != nil {
		log.Fatalf("generate WireGuard keypair: %v", err)
	}

	var backend wireguard.Backend
	if *mockWG {
		backend = wireguard.NewMockBackend()
	} else {
		backend = wireguard.NewCLIExecBackend()
	}

	srv := node.NewServer(node.Config{
		ChainID:        *chainID,
		SettlementAddr: settlementAddr,
		OperatorAddr:   operatorAddr,
		Role:           *role,
		CountryCode:    *country,
		ASN:            uint32(*asn),
		WGIface:        *wgIface,
		WGEndpoint:     *wgEndpoint,
		WGPubKey:       wgPub,
		Rates: map[[20]byte]node.TokenRate{
			voucher.NativeDVPNAddress: {
				Symbol:     "DVPN",
				TokenAddr:  voucher.FormatAddress(voucher.NativeDVPNAddress),
				Decimals:   18,
				PricePerGB: big.NewInt(50_000_000_000_000_000), // 0.05 DVPN / GiB
				MinEscrow:  big.NewInt(100_000_000_000_000_000),
			},
			usdcAddr: {
				Symbol:     "USDC",
				TokenAddr:  voucher.FormatAddress(usdcAddr),
				Decimals:   6,
				PricePerGB: big.NewInt(100_000), // $0.10 USDC / GiB
				MinEscrow:  big.NewInt(250_000), // $0.25 USDC min
			},
		},
	}, id, backend)

	idHash := id.IdentityHash()
	log.Printf("avax-l1-dvpn node starting on %s (role=%s country=%s asn=%d mockWG=%v)",
		*listenAddr, *role, *country, *asn, *mockWG)
	log.Printf("operator=%s pqSuite=%s pqIdentityHash=0x%s",
		voucher.FormatAddress(operatorAddr), pqc.SuiteHybridX25519MLKEM768, hex.EncodeToString(idHash[:]))
	log.Printf("payment rails enabled: DVPN (native) + USDC (%s)", voucher.FormatAddress(usdcAddr))

	httpSrv := &http.Server{
		Addr:              *listenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	if err := httpSrv.ListenAndServe(); err != nil {
		fmt.Fprintf(os.Stderr, "server error: %v\n", err)
		os.Exit(1)
	}
}
