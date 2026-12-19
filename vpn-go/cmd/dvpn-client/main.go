package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/avax-l1-vpn/vpn-go/internal/client"
	"github.com/avax-l1-vpn/vpn-go/pkg/chain"
	"github.com/avax-l1-vpn/vpn-go/pkg/pqc"
	"github.com/avax-l1-vpn/vpn-go/pkg/voucher"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "discover":
		cmdDiscover(os.Args[2:])
	case "wallet-tier":
		cmdWalletTier(os.Args[2:])
	case "connect":
		cmdConnect(os.Args[2:])
	case "gen-signer":
		cmdGenSigner()
	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`avax-l1-dvpn client CLI (Go · Dual-Rail DVPN/USDC · Hybrid ML-KEM-768 + WireGuard)

Subcommands:
  discover    --nodes http://host1:8443,http://host2:8443   Fetch node capabilities, PQ hashes & DVPN/USDC rates
  wallet-tier --rpc http://127.0.0.1:8545 --address 0x...   Inspect honest wallet security tier (EOA vs ERC-1271)
  connect     --nodes http://... [--currency dvpn|usdc]     Run hybrid PQ handshake & output WireGuard config(s)
  gen-signer                                                Generate a fresh ephemeral sessionSigner keypair`)
}

func cmdDiscover(args []string) {
	fs := flag.NewFlagSet("discover", flag.ExitOnError)
	nodesCSV := fs.String("nodes", "http://127.0.0.1:8443", "Comma-separated node control URLs")
	_ = fs.Parse(args)

	httpClient := &http.Client{Timeout: 10 * time.Second}
	for _, u := range strings.Split(*nodesCSV, ",") {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		info, err := client.FetchNodeInfo(context.Background(), httpClient, u)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] %s: %v\n", u, err)
			continue
		}
		b, _ := json.MarshalIndent(info, "", "  ")
		fmt.Printf("Node %s:\n%s\n", u, string(b))
	}
}

func cmdWalletTier(args []string) {
	fs := flag.NewFlagSet("wallet-tier", flag.ExitOnError)
	rpcURL := fs.String("rpc", "http://127.0.0.1:8545", "Avalanche L1 JSON-RPC URL")
	addr := fs.String("address", "", "EVM address to inspect")
	_ = fs.Parse(args)

	if *addr == "" {
		fmt.Fprintln(os.Stderr, "--address is required")
		os.Exit(1)
	}
	rpc := chain.NewRPCClient(*rpcURL)
	cid, err := rpc.ChainID(context.Background())
	if err != nil {
		fmt.Fprintf(os.Stderr, "rpc chainId error: %v\n", err)
		os.Exit(1)
	}
	tier, err := rpc.InspectWalletTier(context.Background(), *addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "inspect wallet tier error: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Chain ID : %d\nAddress  : %s\nTier     : %s\n", cid, *addr, tier)
}

func cmdConnect(args []string) {
	fs := flag.NewFlagSet("connect", flag.ExitOnError)
	nodesCSV := fs.String("nodes", "http://127.0.0.1:8443", "Ordered comma-separated hop URLs (1, 2, or 3 hops)")
	chainID := fs.Uint64("chain-id", 42661, "Avalanche L1 chain ID")
	settlementHex := fs.String("settlement", "0x0000000000000000000000000000000000000001", "Settlement.sol address")
	currency := fs.String("currency", "usdc", "Payment rail: dvpn or usdc")
	usdcHex := fs.String("usdc", "0x5FbDB2315678afecb367f032d93F642f64180aa3", "ICTT USDC ERC-20 address on L1")
	hopCapStr := fs.String("hop-cap", "500000", "Max escrow cap per hop in base units (wei for DVPN, 1e-6 for USDC)")
	pqRequired := fs.Bool("pq-required", true, "Reject classical-only fallback (Hybrid X25519+ML-KEM-768 required)")
	_ = fs.Parse(args)

	settlementAddr, err := voucher.ParseAddressHex(*settlementHex)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --settlement: %v\n", err)
		os.Exit(1)
	}
	var tokenAddr [20]byte
	if strings.EqualFold(*currency, "usdc") {
		tokenAddr, err = voucher.ParseAddressHex(*usdcHex)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid --usdc: %v\n", err)
			os.Exit(1)
		}
	}
	hopCap, ok := new(big.Int).SetString(*hopCapStr, 10)
	if !ok || hopCap.Sign() <= 0 {
		fmt.Fprintln(os.Stderr, "invalid --hop-cap")
		os.Exit(1)
	}

	priv, signerAddr, err := voucher.GenerateSignerKey()
	if err != nil {
		fmt.Fprintf(os.Stderr, "generate ephemeral signer: %v\n", err)
		os.Exit(1)
	}

	var targets []client.HopTarget
	for _, u := range strings.Split(*nodesCSV, ",") {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		targets = append(targets, client.HopTarget{
			ControlURL:   u,
			HopMaxAmount: hopCap,
		})
	}
	sessionID := voucher.Keccak256([]byte(fmt.Sprintf("session-%d-%x", time.Now().UnixNano(), signerAddr)))

	sess, err := client.ConnectCircuit(
		context.Background(),
		*chainID,
		settlementAddr,
		sessionID,
		tokenAddr,
		priv,
		targets,
		*pqRequired,
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "connect circuit failed: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Connected %d-hop circuit!\n", len(sess.Hops))
	fmt.Printf("  SessionID      : %s\n", sess.SessionIDHex)
	fmt.Printf("  EphemeralSigner: %s (%s)\n", voucher.FormatAddress(signerAddr), chain.TierClassicalEOA)
	fmt.Printf("  Currency       : %s (%s)\n", strings.ToUpper(*currency), voucher.FormatAddress(tokenAddr))
	fmt.Printf("  PQ Suite       : %s (downgrade protection=%v)\n\n", pqc.SuiteHybridX25519MLKEM768, *pqRequired)
	for i, h := range sess.Hops {
		fmt.Printf("=== Hop %d (%s · %s · ASN %d) ===\n%s\n", i+1, h.Info.Role, h.Info.CountryCode, h.Info.ASN, h.WGConfigText)
	}
}

func cmdGenSigner() {
	priv, addr, err := voucher.GenerateSignerKey()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Ephemeral sessionSigner address: %s\n", voucher.FormatAddress(addr))
	fmt.Printf("Private key (keep secret, RAM-only in prod): 0x%s\n", hex.EncodeToString(priv.Serialize()))
}
