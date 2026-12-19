// Package wireguard manages Linux kernel WireGuard peers, rotating Post-Quantum
// PresharedKeys (PSK), real-time byte metering (`wg show <iface> dump`), and
// 1-hop / 2-hop / 3-hop nested client configurations.
package wireguard

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
)

// PeerUsage tracks cumulative bytes transferred for a WireGuard peer.
type PeerUsage struct {
	PublicKey string
	RxBytes   uint64
	TxBytes   uint64
}

func (u PeerUsage) TotalBytes() uint64 {
	return u.RxBytes + u.TxBytes
}

// Backend abstracts kernel `wg` CLI operations so tests and non-root dry runs
// work without modifying host network interfaces.
type Backend interface {
	AddOrUpdatePeer(iface, peerPubKey, pskBase64, allowedIP string) error
	RotatePSK(iface, peerPubKey, pskBase64 string) error
	RemovePeer(iface, peerPubKey string) error
	ReadUsage(iface, peerPubKey string) (PeerUsage, error)
}

// GenerateKeypair creates a standard WireGuard Curve25519 keypair in base64 format.
func GenerateKeypair() (privBase64, pubBase64 string, err error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate wg keypair: %w", err)
	}
	return base64.StdEncoding.EncodeToString(priv.Bytes()),
		base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
		nil
}

// CLIExecBackend executes real `wg` commands on a Linux WireGuard interface.
type CLIExecBackend struct {
	WGBinary string
}

func NewCLIExecBackend() *CLIExecBackend {
	return &CLIExecBackend{WGBinary: "wg"}
}

func (b *CLIExecBackend) AddOrUpdatePeer(iface, peerPubKey, pskBase64, allowedIP string) error {
	pskFile, err := writeTempPSK(pskBase64)
	if err != nil {
		return err
	}
	defer os.Remove(pskFile)

	cmd := exec.Command(b.WGBinary, "set", iface, "peer", peerPubKey, "preshared-key", pskFile, "allowed-ips", allowedIP)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("wg set peer: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (b *CLIExecBackend) RotatePSK(iface, peerPubKey, pskBase64 string) error {
	pskFile, err := writeTempPSK(pskBase64)
	if err != nil {
		return err
	}
	defer os.Remove(pskFile)

	cmd := exec.Command(b.WGBinary, "set", iface, "peer", peerPubKey, "preshared-key", pskFile)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("wg rotate psk: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (b *CLIExecBackend) RemovePeer(iface, peerPubKey string) error {
	cmd := exec.Command(b.WGBinary, "set", iface, "peer", peerPubKey, "remove")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("wg remove peer: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (b *CLIExecBackend) ReadUsage(iface, peerPubKey string) (PeerUsage, error) {
	cmd := exec.Command(b.WGBinary, "show", iface, "dump")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return PeerUsage{}, fmt.Errorf("wg show dump: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return ParseDumpUsage(string(out), peerPubKey)
}

// ParseDumpUsage parses `wg show <iface> dump` tab-separated output.
// Peer lines have 8 columns: pubkey, psk, endpoint, allowed-ips, handshake, rx, tx, keepalive.
func ParseDumpUsage(dumpOutput, peerPubKey string) (PeerUsage, error) {
	lines := strings.Split(strings.TrimSpace(dumpOutput), "\n")
	for i, line := range lines {
		if i == 0 {
			continue // interface header line
		}
		cols := strings.Split(line, "\t")
		if len(cols) < 7 {
			continue
		}
		if cols[0] == peerPubKey {
			rx, err := strconv.ParseUint(cols[5], 10, 64)
			if err != nil {
				return PeerUsage{}, fmt.Errorf("parse rx: %w", err)
			}
			tx, err := strconv.ParseUint(cols[6], 10, 64)
			if err != nil {
				return PeerUsage{}, fmt.Errorf("parse tx: %w", err)
			}
			return PeerUsage{PublicKey: peerPubKey, RxBytes: rx, TxBytes: tx}, nil
		}
	}
	return PeerUsage{}, fmt.Errorf("peer %s not found in wg dump", peerPubKey)
}

func writeTempPSK(pskBase64 string) (string, error) {
	f, err := os.CreateTemp("", "dvpn-psk-*")
	if err != nil {
		return "", err
	}
	path := f.Name()
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		os.Remove(path)
		return "", err
	}
	if _, err := f.WriteString(strings.TrimSpace(pskBase64) + "\n"); err != nil {
		f.Close()
		os.Remove(path)
		return "", err
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return "", err
	}
	return path, nil
}

// MockPeerState tracks in-memory WireGuard peer state for dev/test environments.
type MockPeerState struct {
	AllowedIP string
	PSK       string
	RxBytes   uint64
	TxBytes   uint64
}

// MockBackend is an in-memory, thread-safe WireGuard backend for tests and dry-run demos.
type MockBackend struct {
	mu    sync.RWMutex
	peers map[string]*MockPeerState
}

func NewMockBackend() *MockBackend {
	return &MockBackend{peers: make(map[string]*MockPeerState)}
}

func (m *MockBackend) AddOrUpdatePeer(_, peerPubKey, pskBase64, allowedIP string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.peers[peerPubKey] = &MockPeerState{
		AllowedIP: allowedIP,
		PSK:       pskBase64,
	}
	return nil
}

func (m *MockBackend) RotatePSK(_, peerPubKey, pskBase64 string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.peers[peerPubKey]
	if !ok {
		return errors.New("mock wg: peer not found")
	}
	p.PSK = pskBase64
	return nil
}

func (m *MockBackend) RemovePeer(_, peerPubKey string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.peers, peerPubKey)
	return nil
}

func (m *MockBackend) ReadUsage(_, peerPubKey string) (PeerUsage, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.peers[peerPubKey]
	if !ok {
		return PeerUsage{}, errors.New("mock wg: peer not found")
	}
	return PeerUsage{PublicKey: peerPubKey, RxBytes: p.RxBytes, TxBytes: p.TxBytes}, nil
}

// AddSimulatedTraffic adds synthetic rx/tx bytes to a mock peer for integration tests.
func (m *MockBackend) AddSimulatedTraffic(peerPubKey string, rx, tx uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.peers[peerPubKey]
	if !ok {
		return errors.New("mock wg: peer not found")
	}
	p.RxBytes += rx
	p.TxBytes += tx
	return nil
}

// GetPeerPSK returns the current PSK stored for a peer in the mock backend.
func (m *MockBackend) GetPeerPSK(peerPubKey string) (string, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.peers[peerPubKey]
	if !ok {
		return "", false
	}
	return p.PSK, true
}

// HopConfig describes one hop in a 1-hop, 2-hop, or 3-hop nested WireGuard configuration.
type HopConfig struct {
	Role           string
	ClientPrivKey  string
	AssignedIP     string
	DNS            string
	ServerPubKey   string
	PresharedKey   string
	Endpoint       string
	AllowedIPs     string
	MTU            int
}

// RenderClientConfig generates a standard wg-quick INI config for a hop.
// In 2-hop / 3-hop nested tunnels, outer hops route only the next hop's endpoint IP
// while the innermost (EXIT) hop routes 0.0.0.0/0, ::/0 with slightly lower MTU.
func RenderClientConfig(h HopConfig) string {
	var b bytes.Buffer
	fmt.Fprintf(&b, "# Avalanche L1 dVPN WireGuard Profile (%s hop, Hybrid ML-KEM-768 PSK)\n", h.Role)
	fmt.Fprintf(&b, "[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", h.ClientPrivKey)
	fmt.Fprintf(&b, "Address = %s\n", h.AssignedIP)
	if h.DNS != "" {
		fmt.Fprintf(&b, "DNS = %s\n", h.DNS)
	}
	if h.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", h.MTU)
	}
	fmt.Fprintf(&b, "\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", h.ServerPubKey)
	if h.PresharedKey != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", h.PresharedKey)
	}
	fmt.Fprintf(&b, "Endpoint = %s\n", h.Endpoint)
	allowed := h.AllowedIPs
	if allowed == "" {
		if strings.Contains(h.AssignedIP, ":") {
			allowed = "0.0.0.0/0, ::/0"
		} else {
			allowed = "0.0.0.0/0"
		}
	}
	fmt.Fprintf(&b, "AllowedIPs = %s\n", allowed)
	fmt.Fprintf(&b, "PersistentKeepalive = 25\n")
	return b.String()
}
