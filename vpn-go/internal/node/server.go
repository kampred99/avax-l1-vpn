// Package node implements the Avalanche L1 dVPN Exit/Entry/Middle Node control plane:
//   - Hybrid X25519 + ML-KEM-768 + ML-DSA-65 PSK handshake & periodic rekeying
//   - Authenticated control-plane requests (connect, rekey, disconnect) bound to sessionSigner
//   - WireGuard peer lifecycle + real-time byte metering + safe IPv4 pool recycling
//   - Dual-rail (DVPN + USDC) EIP-712 VoucherClaim verification (expiry, pricingVersion, monotonic)
//   - RAM-only session state (no-log policy) + chunked per-token batch settlement queue (max 64)
package node

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/avax-l1-vpn/vpn-go/pkg/pqc"
	"github.com/avax-l1-vpn/vpn-go/pkg/voucher"
	"github.com/avax-l1-vpn/vpn-go/pkg/wireguard"
)

const (
	MaxBatchSize    = 64
	MaxRequestBytes = 1 << 20 // 1 MiB DoS cap
	PricingVersion  = uint16(1)
	BytesPerGiB     = 1 << 30
)

type TokenRate struct {
	Symbol     string   `json:"symbol"`
	TokenAddr  string   `json:"token_address"`
	Decimals   uint8    `json:"decimals"`
	PricePerGB *big.Int `json:"price_per_gb"`
	MinEscrow  *big.Int `json:"min_escrow"`
}

type Config struct {
	ChainID         uint64
	SettlementAddr  [20]byte
	OperatorAddr    [20]byte
	Role            string // ENTRY, MIDDLE, EXIT, ALL
	CountryCode     string
	ASN             uint32
	WGIface         string
	WGEndpoint      string
	WGPubKey        string
	DNS             string
	Rates           map[[20]byte]TokenRate
	AllowToleranceB uint64 // allowed byte delta tolerance (header overhead)
}

type NodeInfoResponse struct {
	Operator       string      `json:"operator"`
	Role           string      `json:"role"`
	CountryCode    string      `json:"country_code"`
	ASN            uint32      `json:"asn"`
	WGPubKey       string      `json:"wg_public_key"`
	WGEndpoint     string      `json:"wg_endpoint"`
	PQSuite        string      `json:"pq_suite"`
	PQIdentityHash string      `json:"pq_identity_hash"`
	Rates          []TokenRate `json:"rates"`
}

type ConnectRequest struct {
	SessionID     string           `json:"session_id"`
	TokenAddr     string           `json:"token_address"`
	SessionSigner string           `json:"session_signer"`
	HopMaxAmount  string           `json:"hop_max_amount"`
	ClientWGPub   string           `json:"client_wg_pub"`
	AuthSigHex    string           `json:"auth_sig_hex"`
	ClientHello   *pqc.ClientHello `json:"client_hello"`
}

type ConnectResponse struct {
	SessionID   string           `json:"session_id"`
	ServerWGPub string           `json:"server_wg_pub"`
	WGEndpoint  string           `json:"wg_endpoint"`
	AssignedIP  string           `json:"assigned_ip"`
	DNS         string           `json:"dns"`
	ServerHello *pqc.ServerHello `json:"server_hello"`
}

type RekeyRequest struct {
	SessionID   string           `json:"session_id"`
	AuthSigHex  string           `json:"auth_sig_hex"`
	ClientHello *pqc.ClientHello `json:"client_hello"`
}

type RekeyResponse struct {
	SessionID   string           `json:"session_id"`
	RekeyEpoch  uint64           `json:"rekey_epoch"`
	ServerHello *pqc.ServerHello `json:"server_hello"`
}

type VoucherJSON struct {
	SessionID        string `json:"session_id"`
	Provider         string `json:"provider"`
	Token            string `json:"token"`
	Nonce            uint64 `json:"nonce"`
	BytesUsed        uint64 `json:"bytes_used"`
	CumulativeAmount string `json:"cumulative_amount"`
	Expiry           uint64 `json:"expiry"`
	PricingVersion   uint16 `json:"pricing_version"`
	SignatureHex     string `json:"signature_hex"`
}

type UsageRequest struct {
	Voucher VoucherJSON `json:"voucher"`
}

type UsageResponse struct {
	Accepted     bool   `json:"accepted"`
	MeteredBytes uint64 `json:"metered_bytes"`
	LastNonce    uint64 `json:"last_nonce"`
}

type DisconnectRequest struct {
	SessionID    string       `json:"session_id"`
	AuthSigHex   string       `json:"auth_sig_hex,omitempty"`
	FinalVoucher *VoucherJSON `json:"final_voucher,omitempty"`
}

type DisconnectResponse struct {
	Disconnected bool   `json:"disconnected"`
	QueuedBatch  bool   `json:"queued_batch"`
	Token        string `json:"token"`
}

type activeSession struct {
	sessionID     [32]byte
	sessionIDHex  string
	token         [20]byte
	sessionSigner [20]byte
	hopMaxAmount  *big.Int
	pricePerGB    *big.Int
	clientWGPub   string
	assignedIP    string
	rekeyEpoch    uint64
	lastNonce     uint64
	lastBytesUsed uint64
	lastAmount    *big.Int
	lastVoucher   *voucher.Claim
	connectedAt   time.Time
}

type Server struct {
	cfg      Config
	identity *pqc.NodeIdentity
	wg       wireguard.Backend

	mu          sync.RWMutex
	sessions    map[string]*activeSession
	nextIPHost  uint32
	freeIPs     []string
	batchQueues map[[20]byte][]*voucher.Claim
}

func NewServer(cfg Config, id *pqc.NodeIdentity, wg wireguard.Backend) *Server {
	if cfg.DNS == "" {
		cfg.DNS = "1.1.1.1"
	}
	if cfg.AllowToleranceB == 0 {
		cfg.AllowToleranceB = 1 << 20 // 1 MiB header tolerance
	}
	return &Server{
		cfg:         cfg,
		identity:    id,
		wg:          wg,
		sessions:    make(map[string]*activeSession),
		nextIPHost:  2, // 10.66.0.2 (10.66.0.1 is server gateway)
		batchQueues: make(map[[20]byte][]*voucher.Claim),
	}
}

func (s *Server) Identity() *pqc.NodeIdentity { return s.identity }
func (s *Server) Config() Config              { return s.cfg }

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/info", s.handleInfo)
	mux.HandleFunc("POST /v1/session/connect", s.handleConnect)
	mux.HandleFunc("POST /v1/session/rekey", s.handleRekey)
	mux.HandleFunc("POST /v1/session/usage", s.handleUsage)
	mux.HandleFunc("POST /v1/session/disconnect", s.handleDisconnect)
	mux.HandleFunc("GET /v1/batches", s.handleBatches)
	return mux
}

func (s *Server) QueuedClaims(token [20]byte) []*voucher.Claim {
	s.mu.RLock()
	defer s.mu.RUnlock()
	src := s.batchQueues[token]
	out := make([]*voucher.Claim, len(src))
	copy(out, src)
	return out
}

// ChunkedBatches splits queued claims for a token into Settlement.sol MAX_BATCH (64) chunks.
func (s *Server) ChunkedBatches(token [20]byte) [][]*voucher.Claim {
	all := s.QueuedClaims(token)
	var chunks [][]*voucher.Claim
	for i := 0; i < len(all); i += MaxBatchSize {
		end := i + MaxBatchSize
		if end > len(all) {
			end = len(all)
		}
		chunks = append(chunks, all[i:end])
	}
	return chunks
}

// allocateIPLocked returns a valid non-broadcast, non-network /32 IP from 10.66.0.2..10.66.255.254.
func (s *Server) allocateIPLocked() (string, error) {
	if n := len(s.freeIPs); n > 0 {
		ip := s.freeIPs[n-1]
		s.freeIPs = s.freeIPs[:n-1]
		return ip, nil
	}
	for s.nextIPHost <= 0xfffe {
		oct3 := (s.nextIPHost >> 8) & 0xff
		oct4 := s.nextIPHost & 0xff
		s.nextIPHost++
		if oct4 == 0 || oct4 == 255 {
			continue
		}
		return fmt.Sprintf("10.66.%d.%d/32", oct3, oct4), nil
	}
	return "", errors.New("tunnel IP pool exhausted")
}

func (s *Server) releaseIPLocked(ip string) {
	if ip != "" {
		s.freeIPs = append(s.freeIPs, ip)
	}
}

func (s *Server) handleInfo(w http.ResponseWriter, _ *http.Request) {
	idHash := s.identity.IdentityHash()
	rates := make([]TokenRate, 0, len(s.cfg.Rates))
	for _, r := range s.cfg.Rates {
		rates = append(rates, r)
	}
	writeJSON(w, http.StatusOK, NodeInfoResponse{
		Operator:       voucher.FormatAddress(s.cfg.OperatorAddr),
		Role:           s.cfg.Role,
		CountryCode:    s.cfg.CountryCode,
		ASN:            s.cfg.ASN,
		WGPubKey:       s.cfg.WGPubKey,
		WGEndpoint:     s.cfg.WGEndpoint,
		PQSuite:        pqc.SuiteHybridX25519MLKEM768,
		PQIdentityHash: "0x" + hex.EncodeToString(idHash[:]),
		Rates:          rates,
	})
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, MaxRequestBytes)
	var req ConnectRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	if req.ClientHello == nil || req.ClientWGPub == "" {
		writeErr(w, http.StatusBadRequest, "missing client_hello or client_wg_pub")
		return
	}
	sid, err := parseBytes32Hex(req.SessionID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid session_id: "+err.Error())
		return
	}
	tokAddr, err := voucher.ParseAddressHex(req.TokenAddr)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid token_address: "+err.Error())
		return
	}
	rate, ok := s.cfg.Rates[tokAddr]
	if !ok {
		writeErr(w, http.StatusBadRequest, "unsupported payment token on this node")
		return
	}
	signerAddr, err := voucher.ParseAddressHex(req.SessionSigner)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid session_signer: "+err.Error())
		return
	}
	hopMax, ok := new(big.Int).SetString(req.HopMaxAmount, 10)
	if !ok || hopMax.Sign() <= 0 || voucher.ValidateUint256(hopMax) != nil {
		writeErr(w, http.StatusBadRequest, "invalid hop_max_amount")
		return
	}

	authSig, err := hex.DecodeString(strings.TrimPrefix(req.AuthSigHex, "0x"))
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "invalid auth_sig_hex")
		return
	}
	if err := voucher.VerifyControlAction(signerAddr, "connect", req.SessionID, req.ClientHello.RekeyEpoch, req.ClientWGPub, authSig); err != nil {
		writeErr(w, http.StatusUnauthorized, "connect auth failed: "+err.Error())
		return
	}

	sh, psk, err := pqc.RespondHybrid(s.identity, req.ClientHello)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "hybrid PQ handshake failed: "+err.Error())
		return
	}

	s.mu.Lock()
	if _, exists := s.sessions[req.SessionID]; exists {
		s.mu.Unlock()
		writeErr(w, http.StatusConflict, "session already active")
		return
	}
	assignedIP, err := s.allocateIPLocked()
	if err != nil {
		s.mu.Unlock()
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}

	if err := s.wg.AddOrUpdatePeer(s.cfg.WGIface, req.ClientWGPub, pqc.FormatWireGuardPSK(psk), assignedIP); err != nil {
		s.releaseIPLocked(assignedIP)
		s.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, "wireguard add peer failed: "+err.Error())
		return
	}

	s.sessions[req.SessionID] = &activeSession{
		sessionID:     sid,
		sessionIDHex:  req.SessionID,
		token:         tokAddr,
		sessionSigner: signerAddr,
		hopMaxAmount:  hopMax,
		pricePerGB:    new(big.Int).Set(rate.PricePerGB),
		clientWGPub:   req.ClientWGPub,
		assignedIP:    assignedIP,
		rekeyEpoch:    req.ClientHello.RekeyEpoch,
		lastAmount:    big.NewInt(0),
		connectedAt:   time.Now().UTC(),
	}
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, ConnectResponse{
		SessionID:   req.SessionID,
		ServerWGPub: s.cfg.WGPubKey,
		WGEndpoint:  s.cfg.WGEndpoint,
		AssignedIP:  assignedIP,
		DNS:         s.cfg.DNS,
		ServerHello: sh,
	})
}

func (s *Server) handleRekey(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, MaxRequestBytes)
	var req RekeyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ClientHello == nil {
		writeErr(w, http.StatusBadRequest, "invalid rekey request")
		return
	}
	authSig, err := hex.DecodeString(strings.TrimPrefix(req.AuthSigHex, "0x"))
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "invalid auth_sig_hex")
		return
	}

	s.mu.Lock()
	sess, ok := s.sessions[req.SessionID]
	if !ok {
		s.mu.Unlock()
		writeErr(w, http.StatusNotFound, "session not found")
		return
	}
	if err := voucher.VerifyControlAction(sess.sessionSigner, "rekey", req.SessionID, req.ClientHello.RekeyEpoch, sess.clientWGPub, authSig); err != nil {
		s.mu.Unlock()
		writeErr(w, http.StatusUnauthorized, "rekey auth failed: "+err.Error())
		return
	}
	if req.ClientHello.RekeyEpoch <= sess.rekeyEpoch {
		s.mu.Unlock()
		writeErr(w, http.StatusBadRequest, "rekey_epoch must strictly increase")
		return
	}
	sh, newPSK, err := pqc.RespondHybrid(s.identity, req.ClientHello)
	if err != nil {
		s.mu.Unlock()
		writeErr(w, http.StatusBadRequest, "rekey handshake failed: "+err.Error())
		return
	}
	if err := s.wg.RotatePSK(s.cfg.WGIface, sess.clientWGPub, pqc.FormatWireGuardPSK(newPSK)); err != nil {
		s.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, "wireguard rotate psk failed: "+err.Error())
		return
	}
	sess.rekeyEpoch = req.ClientHello.RekeyEpoch
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, RekeyResponse{
		SessionID:   req.SessionID,
		RekeyEpoch:  sess.rekeyEpoch,
		ServerHello: sh,
	})
}

func (s *Server) handleUsage(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, MaxRequestBytes)
	var req UsageRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid usage json")
		return
	}
	claim, err := DecodeVoucherJSON(req.Voucher)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	s.mu.Lock()
	sess, ok := s.sessions[req.Voucher.SessionID]
	if !ok {
		s.mu.Unlock()
		writeErr(w, http.StatusNotFound, "session not found")
		return
	}
	usage, err := s.wg.ReadUsage(s.cfg.WGIface, sess.clientWGPub)
	if err != nil {
		s.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, "read wg usage: "+err.Error())
		return
	}
	if err := s.verifyVoucherLocked(sess, claim, usage.TotalBytes()); err != nil {
		s.mu.Unlock()
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}
	sess.lastNonce = claim.Nonce
	sess.lastBytesUsed = claim.BytesUsed
	sess.lastAmount = new(big.Int).Set(claim.CumulativeAmount)
	sess.lastVoucher = claim
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, UsageResponse{
		Accepted:     true,
		MeteredBytes: usage.TotalBytes(),
		LastNonce:    claim.Nonce,
	})
}

func (s *Server) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, MaxRequestBytes)
	var req DisconnectRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid disconnect json")
		return
	}

	s.mu.Lock()
	sess, ok := s.sessions[req.SessionID]
	if !ok {
		s.mu.Unlock()
		writeErr(w, http.StatusNotFound, "session not found")
		return
	}

	if req.FinalVoucher != nil {
		claim, err := DecodeVoucherJSON(*req.FinalVoucher)
		if err != nil {
			s.mu.Unlock()
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		usage, _ := s.wg.ReadUsage(s.cfg.WGIface, sess.clientWGPub)
		if err := s.verifyVoucherLocked(sess, claim, usage.TotalBytes()); err != nil {
			s.mu.Unlock()
			writeErr(w, http.StatusUnauthorized, err.Error())
			return
		}
		sess.lastNonce = claim.Nonce
		sess.lastBytesUsed = claim.BytesUsed
		sess.lastAmount = new(big.Int).Set(claim.CumulativeAmount)
		sess.lastVoucher = claim
	} else {
		authSig, err := hex.DecodeString(strings.TrimPrefix(req.AuthSigHex, "0x"))
		if err != nil {
			s.mu.Unlock()
			writeErr(w, http.StatusUnauthorized, "disconnect requires final_voucher or valid auth_sig_hex")
			return
		}
		if err := voucher.VerifyControlAction(sess.sessionSigner, "disconnect", req.SessionID, sess.rekeyEpoch, sess.clientWGPub, authSig); err != nil {
			s.mu.Unlock()
			writeErr(w, http.StatusUnauthorized, "disconnect auth failed: "+err.Error())
			return
		}
	}

	_ = s.wg.RemovePeer(s.cfg.WGIface, sess.clientWGPub)
	s.releaseIPLocked(sess.assignedIP)

	queued := false
	if sess.lastVoucher != nil && sess.lastVoucher.CumulativeAmount.Sign() > 0 {
		s.batchQueues[sess.token] = append(s.batchQueues[sess.token], sess.lastVoucher)
		queued = true
	}
	tokHex := voucher.FormatAddress(sess.token)
	delete(s.sessions, req.SessionID)
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, DisconnectResponse{
		Disconnected: true,
		QueuedBatch:  queued,
		Token:        tokHex,
	})
}

func (s *Server) handleBatches(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	tokens := make([][20]byte, 0, len(s.batchQueues))
	for tok := range s.batchQueues {
		tokens = append(tokens, tok)
	}
	s.mu.RUnlock()

	out := make(map[string][][]VoucherJSON, len(tokens))
	for _, tok := range tokens {
		chunks := s.ChunkedBatches(tok)
		encoded := make([][]VoucherJSON, 0, len(chunks))
		for _, ch := range chunks {
			arr := make([]VoucherJSON, 0, len(ch))
			for _, c := range ch {
				arr = append(arr, EncodeVoucherJSON(c))
			}
			encoded = append(encoded, arr)
		}
		out[voucher.FormatAddress(tok)] = encoded
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) verifyVoucherLocked(sess *activeSession, c *voucher.Claim, meteredBytes uint64) error {
	if c.SessionID != sess.sessionID {
		return errors.New("voucher session_id mismatch")
	}
	if c.Provider != s.cfg.OperatorAddr {
		return errors.New("voucher provider mismatch")
	}
	if c.Token != sess.token {
		return errors.New("voucher token mismatch")
	}
	if c.PricingVersion != PricingVersion {
		return fmt.Errorf("voucher pricing_version %d != %d", c.PricingVersion, PricingVersion)
	}
	nowUnix := uint64(time.Now().Unix())
	if c.Expiry < nowUnix {
		return fmt.Errorf("voucher expired: expiry=%d now=%d", c.Expiry, nowUnix)
	}
	if c.Nonce <= sess.lastNonce {
		return fmt.Errorf("voucher nonce %d must exceed %d", c.Nonce, sess.lastNonce)
	}
	if c.BytesUsed < sess.lastBytesUsed {
		return fmt.Errorf("voucher bytes_used %d < previous %d", c.BytesUsed, sess.lastBytesUsed)
	}
	if err := voucher.ValidateUint256(c.CumulativeAmount); err != nil {
		return err
	}
	if c.CumulativeAmount.Sign() <= 0 || c.CumulativeAmount.Cmp(sess.hopMaxAmount) > 0 {
		return errors.New("voucher amount out of hop cap bounds")
	}
	if sess.lastAmount != nil && c.CumulativeAmount.Cmp(sess.lastAmount) < 0 {
		return fmt.Errorf("voucher amount %s < previous %s", c.CumulativeAmount, sess.lastAmount)
	}
	if meteredBytes > s.cfg.AllowToleranceB && c.BytesUsed+s.cfg.AllowToleranceB < meteredBytes {
		return fmt.Errorf("voucher under-reports bytes: voucher=%d metered=%d", c.BytesUsed, meteredBytes)
	}
	expectedMin := new(big.Int).Mul(new(big.Int).SetUint64(c.BytesUsed), sess.pricePerGB)
	expectedMin.Div(expectedMin, big.NewInt(BytesPerGiB))
	if c.CumulativeAmount.Cmp(expectedMin) < 0 {
		return fmt.Errorf("voucher amount %s below priced minimum %s", c.CumulativeAmount, expectedMin)
	}

	recovered, err := voucher.RecoverSigner(s.cfg.ChainID, s.cfg.SettlementAddr, c)
	if err != nil {
		return err
	}
	if recovered != sess.sessionSigner {
		return fmt.Errorf("voucher signer mismatch: got %s want %s",
			voucher.FormatAddress(recovered), voucher.FormatAddress(sess.sessionSigner))
	}
	return nil
}

func EncodeVoucherJSON(c *voucher.Claim) VoucherJSON {
	return VoucherJSON{
		SessionID:        "0x" + hex.EncodeToString(c.SessionID[:]),
		Provider:         voucher.FormatAddress(c.Provider),
		Token:            voucher.FormatAddress(c.Token),
		Nonce:            c.Nonce,
		BytesUsed:        c.BytesUsed,
		CumulativeAmount: c.CumulativeAmount.String(),
		Expiry:           c.Expiry,
		PricingVersion:   c.PricingVersion,
		SignatureHex:     "0x" + hex.EncodeToString(c.Signature),
	}
}

func DecodeVoucherJSON(v VoucherJSON) (*voucher.Claim, error) {
	sid, err := parseBytes32Hex(v.SessionID)
	if err != nil {
		return nil, err
	}
	prov, err := voucher.ParseAddressHex(v.Provider)
	if err != nil {
		return nil, err
	}
	tok, err := voucher.ParseAddressHex(v.Token)
	if err != nil {
		return nil, err
	}
	amt, ok := new(big.Int).SetString(v.CumulativeAmount, 10)
	if !ok || voucher.ValidateUint256(amt) != nil {
		return nil, errors.New("invalid uint256 cumulative_amount")
	}
	sig, err := hex.DecodeString(strings.TrimPrefix(v.SignatureHex, "0x"))
	if err != nil {
		return nil, err
	}
	return &voucher.Claim{
		SessionID:        sid,
		Provider:         prov,
		Token:            tok,
		Nonce:            v.Nonce,
		BytesUsed:        v.BytesUsed,
		CumulativeAmount: amt,
		Expiry:           v.Expiry,
		PricingVersion:   v.PricingVersion,
		Signature:        sig,
	}, nil
}

func parseBytes32Hex(s string) ([32]byte, error) {
	var out [32]byte
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil || len(b) != 32 {
		return out, fmt.Errorf("expected 32-byte hex: %q", s)
	}
	copy(out[:], b)
	return out, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
