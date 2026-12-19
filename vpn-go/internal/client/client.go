// Package client orchestrates 1-hop, 2-hop, and 3-hop Avalanche L1 dVPN sessions:
//   - Node discovery & diversity checks
//   - Hybrid X25519 + ML-KEM-768 + ML-DSA-65 PSK establishment & rekeying
//   - Nested WireGuard profile rendering (1/2/3-hop)
//   - Dual-rail (DVPN + USDC) EIP-712 rolling voucher signing
package client

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/avax-l1-vpn/vpn-go/internal/node"
	"github.com/avax-l1-vpn/vpn-go/pkg/pqc"
	"github.com/avax-l1-vpn/vpn-go/pkg/voucher"
	"github.com/avax-l1-vpn/vpn-go/pkg/wireguard"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

type HopTarget struct {
	ControlURL           string
	ExpectedIdentityHash *[32]byte
	HopMaxAmount         *big.Int
}

type ActiveHop struct {
	Target        HopTarget
	Info          *node.NodeInfoResponse
	ProviderAddr  [20]byte
	ClientWGPriv  string
	ClientWGPub   string
	ServerWGPub   string
	AssignedIP    string
	PSK           [32]byte
	RekeyEpoch    uint64
	LastNonce     uint64
	WGConfigText  string
}

type Session struct {
	ChainID        uint64
	SettlementAddr [20]byte
	SessionID      [32]byte
	SessionIDHex   string
	TokenAddr      [20]byte
	SignerPriv     *secp256k1.PrivateKey
	SignerAddr     [20]byte
	PQRequired     bool
	Hops           []*ActiveHop
	HTTPClient     *http.Client
}

func FetchNodeInfo(ctx context.Context, httpClient *http.Client, controlURL string) (*node.NodeInfoResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(controlURL, "/")+"/v1/info", nil)
	if err != nil {
		return nil, err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("node info HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var info node.NodeInfoResponse
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return nil, err
	}
	return &info, nil
}

// ConnectCircuit establishes a 1-hop, 2-hop, or 3-hop circuit with Hybrid X25519 + ML-KEM-768 PSK
// authenticated by each node's ML-DSA-65 identity key.
func ConnectCircuit(
	ctx context.Context,
	chainID uint64,
	settlementAddr [20]byte,
	sessionID [32]byte,
	tokenAddr [20]byte,
	signerPriv *secp256k1.PrivateKey,
	targets []HopTarget,
	pqRequired bool,
) (*Session, error) {
	if len(targets) == 0 || len(targets) > 3 {
		return nil, errors.New("client: hop count must be 1, 2, or 3")
	}

	httpClient := &http.Client{Timeout: 15 * time.Second}
	signerAddr := voucher.PubKeyToAddress(signerPriv.PubKey())
	sidHex := "0x" + hex.EncodeToString(sessionID[:])

	sess := &Session{
		ChainID:        chainID,
		SettlementAddr: settlementAddr,
		SessionID:      sessionID,
		SessionIDHex:   sidHex,
		TokenAddr:      tokenAddr,
		SignerPriv:     signerPriv,
		SignerAddr:     signerAddr,
		PQRequired:     pqRequired,
		Hops:           make([]*ActiveHop, 0, len(targets)),
		HTTPClient:     httpClient,
	}

	// Enforce ASN diversity across hops when multiple hops are used.
	seenASN := make(map[uint32]string)
	infos := make([]*node.NodeInfoResponse, len(targets))
	for i, t := range targets {
		info, err := FetchNodeInfo(ctx, httpClient, t.ControlURL)
		if err != nil {
			return nil, fmt.Errorf("hop %d info: %w", i, err)
		}
		if prevOp, dup := seenASN[info.ASN]; dup && info.ASN != 0 {
			return nil, fmt.Errorf("diversity check failed: hop %d (%s) shares ASN %d with %s",
				i, info.Operator, info.ASN, prevOp)
		}
		seenASN[info.ASN] = info.Operator
		infos[i] = info
	}

	for i, t := range targets {
		info := infos[i]
		provAddr, err := voucher.ParseAddressHex(info.Operator)
		if err != nil {
			return nil, fmt.Errorf("hop %d operator addr: %w", i, err)
		}
		wgPriv, wgPub, err := wireguard.GenerateKeypair()
		if err != nil {
			return nil, err
		}

		ephem, ch, err := pqc.NewClientHello(sidHex, 1)
		if err != nil {
			return nil, err
		}

		authSig, err := voucher.SignControlAction(signerPriv, "connect", sidHex, ch.RekeyEpoch, wgPub)
		if err != nil {
			return nil, fmt.Errorf("hop %d sign connect auth: %w", i, err)
		}

		var cResp node.ConnectResponse
		err = postJSON(ctx, httpClient, strings.TrimRight(t.ControlURL, "/")+"/v1/session/connect", node.ConnectRequest{
			SessionID:     sidHex,
			TokenAddr:     voucher.FormatAddress(tokenAddr),
			SessionSigner: voucher.FormatAddress(signerAddr),
			HopMaxAmount:  t.HopMaxAmount.String(),
			ClientWGPub:   wgPub,
			AuthSigHex:    "0x" + hex.EncodeToString(authSig),
			ClientHello:   ch,
		}, &cResp)
		if err != nil {
			return nil, fmt.Errorf("hop %d connect: %w", i, err)
		}

		psk, err := pqc.CompleteHybrid(ephem, ch, cResp.ServerHello, t.ExpectedIdentityHash, pqRequired)
		if err != nil {
			return nil, fmt.Errorf("hop %d hybrid PQ verify: %w", i, err)
		}

		// Render WireGuard profile: outer hops route only the next hop endpoint IP;
		// the innermost (EXIT) hop routes full internet traffic with nested MTU offset.
		allowedIPs := "0.0.0.0/0"
		if strings.Contains(cResp.AssignedIP, ":") {
			allowedIPs = "0.0.0.0/0, ::/0"
		}
		dns := cResp.DNS
		if i < len(targets)-1 {
			nextHost, _, splitErr := net.SplitHostPort(infos[i+1].WGEndpoint)
			if splitErr == nil && net.ParseIP(nextHost) != nil {
				allowedIPs = nextHost + "/32"
			}
			dns = ""
		}
		mtu := 1420 - (i * 80)

		cfgText := wireguard.RenderClientConfig(wireguard.HopConfig{
			Role:          info.Role,
			ClientPrivKey: wgPriv,
			AssignedIP:    cResp.AssignedIP,
			DNS:           dns,
			ServerPubKey:  cResp.ServerWGPub,
			PresharedKey:  pqc.FormatWireGuardPSK(psk),
			Endpoint:      cResp.WGEndpoint,
			AllowedIPs:    allowedIPs,
			MTU:           mtu,
		})

		sess.Hops = append(sess.Hops, &ActiveHop{
			Target:       t,
			Info:         info,
			ProviderAddr: provAddr,
			ClientWGPriv: wgPriv,
			ClientWGPub:  wgPub,
			ServerWGPub:  cResp.ServerWGPub,
			AssignedIP:   cResp.AssignedIP,
			PSK:          psk,
			RekeyEpoch:   1,
			WGConfigText: cfgText,
		})
	}
	return sess, nil
}

// RekeyHop rotates the WireGuard PQ PSK for a specific hop using a fresh X25519 + ML-KEM-768 exchange.
func (s *Session) RekeyHop(ctx context.Context, hopIdx int) ([32]byte, error) {
	var zero [32]byte
	if hopIdx < 0 || hopIdx >= len(s.Hops) {
		return zero, errors.New("client: invalid hop index")
	}
	h := s.Hops[hopIdx]
	nextEpoch := h.RekeyEpoch + 1
	ephem, ch, err := pqc.NewClientHello(s.SessionIDHex, nextEpoch)
	if err != nil {
		return zero, err
	}

	authSig, err := voucher.SignControlAction(s.SignerPriv, "rekey", s.SessionIDHex, nextEpoch, h.ClientWGPub)
	if err != nil {
		return zero, err
	}

	var resp node.RekeyResponse
	err = postJSON(ctx, s.HTTPClient, strings.TrimRight(h.Target.ControlURL, "/")+"/v1/session/rekey", node.RekeyRequest{
		SessionID:   s.SessionIDHex,
		AuthSigHex:  "0x" + hex.EncodeToString(authSig),
		ClientHello: ch,
	}, &resp)
	if err != nil {
		return zero, err
	}

	newPSK, err := pqc.CompleteHybrid(ephem, ch, resp.ServerHello, h.Target.ExpectedIdentityHash, s.PQRequired)
	if err != nil {
		return zero, err
	}
	h.PSK = newPSK
	h.RekeyEpoch = nextEpoch
	return newPSK, nil
}

// SendSignedUsage signs and submits a cumulative EIP-712 VoucherClaim to a specific hop.
func (s *Session) SendSignedUsage(
	ctx context.Context,
	hopIdx int,
	bytesUsed uint64,
	cumulativeAmount *big.Int,
	expiry uint64,
) (*node.UsageResponse, *voucher.Claim, error) {
	h := s.Hops[hopIdx]
	h.LastNonce++
	c := &voucher.Claim{
		SessionID:        s.SessionID,
		Provider:         h.ProviderAddr,
		Token:            s.TokenAddr,
		Nonce:            h.LastNonce,
		BytesUsed:        bytesUsed,
		CumulativeAmount: new(big.Int).Set(cumulativeAmount),
		Expiry:           expiry,
		PricingVersion:   1,
	}
	if _, err := voucher.Sign(s.SignerPriv, s.ChainID, s.SettlementAddr, c); err != nil {
		return nil, nil, err
	}
	var resp node.UsageResponse
	err := postJSON(ctx, s.HTTPClient, strings.TrimRight(h.Target.ControlURL, "/")+"/v1/session/usage", node.UsageRequest{
		Voucher: node.EncodeVoucherJSON(c),
	}, &resp)
	if err != nil {
		return nil, nil, err
	}
	return &resp, c, nil
}

// DisconnectHop cleanly tears down a hop with a final signed voucher so the node can queue batch settlement.
func (s *Session) DisconnectHop(
	ctx context.Context,
	hopIdx int,
	finalBytes uint64,
	finalAmount *big.Int,
	expiry uint64,
) (*node.DisconnectResponse, *voucher.Claim, error) {
	h := s.Hops[hopIdx]
	h.LastNonce++
	c := &voucher.Claim{
		SessionID:        s.SessionID,
		Provider:         h.ProviderAddr,
		Token:            s.TokenAddr,
		Nonce:            h.LastNonce,
		BytesUsed:        finalBytes,
		CumulativeAmount: new(big.Int).Set(finalAmount),
		Expiry:           expiry,
		PricingVersion:   1,
	}
	if _, err := voucher.Sign(s.SignerPriv, s.ChainID, s.SettlementAddr, c); err != nil {
		return nil, nil, err
	}
	vj := node.EncodeVoucherJSON(c)
	var resp node.DisconnectResponse
	err := postJSON(ctx, s.HTTPClient, strings.TrimRight(h.Target.ControlURL, "/")+"/v1/session/disconnect", node.DisconnectRequest{
		SessionID:    s.SessionIDHex,
		FinalVoucher: &vj,
	}, &resp)
	if err != nil {
		return nil, nil, err
	}
	return &resp, c, nil
}

func postJSON(ctx context.Context, c *http.Client, url string, in any, out any) error {
	raw, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return json.Unmarshal(body, out)
}
