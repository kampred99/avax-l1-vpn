// Package pqc implements Hybrid Post-Quantum key establishment and node authentication
// for the Avalanche L1 dVPN control plane:
//   - Key Establishment: X25519 (RFC 7748) + ML-KEM-768 (FIPS 203, Go stdlib crypto/mlkem)
//   - Node Identity Auth: ML-DSA-65 (FIPS 204, cloudflare/circl)
//   - KDF: HKDF-SHA-256 over the full handshake transcript -> 32-byte WireGuard PresharedKey (PSK)
//
// Downgrade protection: when PQRequired is set, classical-only handshakes are rejected.
package pqc

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	SuiteHybridX25519MLKEM768 = "X25519+ML-KEM-768/ML-DSA-65/HKDF-SHA256"
	pskDomainInfo             = "avax-l1-dvpn:wg-psk:v1"
)

var (
	ErrDowngradeRejected = errors.New("pqc: classical-only fallback rejected under PQ_REQUIRED policy")
	ErrInvalidSignature  = errors.New("pqc: invalid ML-DSA-65 node signature")
)

// NodeIdentity holds a node's long-lived ML-DSA-65 signing keypair.
type NodeIdentity struct {
	PublicKey  *mldsa65.PublicKey
	PrivateKey *mldsa65.PrivateKey
}

// GenerateNodeIdentity creates a fresh FIPS 204 ML-DSA-65 keypair.
func GenerateNodeIdentity() (*NodeIdentity, error) {
	pub, priv, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate mldsa65 identity: %w", err)
	}
	return &NodeIdentity{PublicKey: pub, PrivateKey: priv}, nil
}

// PublicKeyBytes returns the raw ML-DSA-65 public key bytes.
func (id *NodeIdentity) PublicKeyBytes() []byte {
	b, _ := id.PublicKey.MarshalBinary()
	return b
}

// IdentityHash returns SHA-256(ML-DSA-65 pubkey) suitable for on-chain ProviderRegistry.pqIdentityHash.
func (id *NodeIdentity) IdentityHash() [32]byte {
	return sha256.Sum256(id.PublicKeyBytes())
}

// Sign authenticates a handshake transcript with ML-DSA-65.
func (id *NodeIdentity) Sign(transcript []byte) ([]byte, error) {
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(id.PrivateKey, transcript, nil, false, sig); err != nil {
		return nil, fmt.Errorf("mldsa65 sign: %w", err)
	}
	return sig, nil
}

// VerifyNodeSignature checks an ML-DSA-65 signature against a node's raw public key bytes.
func VerifyNodeSignature(pubBytes, transcript, sig []byte) error {
	var pub mldsa65.PublicKey
	if err := pub.UnmarshalBinary(pubBytes); err != nil {
		return fmt.Errorf("unmarshal mldsa65 pubkey: %w", err)
	}
	if !mldsa65.Verify(&pub, transcript, nil, sig) {
		return ErrInvalidSignature
	}
	return nil
}

// ClientEphemeral holds the client's per-handshake X25519 and ML-KEM-768 ephemeral keys.
type ClientEphemeral struct {
	X25519Priv *ecdh.PrivateKey
	MLKEMDecap *mlkem.DecapsulationKey768
}

// ClientHello is sent by the client to initiate a hybrid PQ PSK handshake or rekey.
type ClientHello struct {
	Suite      string `json:"suite"`
	SessionID  string `json:"session_id"`
	RekeyEpoch uint64 `json:"rekey_epoch"`
	X25519Pub  []byte `json:"x25519_pub"`
	MLKEMEncap []byte `json:"mlkem768_encap_key"`
}

// ServerHello is returned by the node to complete the hybrid PQ PSK handshake.
type ServerHello struct {
	Suite           string `json:"suite"`
	SessionID       string `json:"session_id"`
	RekeyEpoch      uint64 `json:"rekey_epoch"`
	X25519Pub       []byte `json:"x25519_pub"`
	MLKEMCiphertext []byte `json:"mlkem768_ciphertext"`
	NodeMLDSAPub    []byte `json:"node_mldsa65_pub"`
	Signature       []byte `json:"signature"`
}

// NewClientHello generates fresh ephemeral X25519 + ML-KEM-768 keys for a session or rekey epoch.
func NewClientHello(sessionID string, rekeyEpoch uint64) (*ClientEphemeral, *ClientHello, error) {
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate x25519: %w", err)
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, fmt.Errorf("generate ml-kem-768: %w", err)
	}
	ephem := &ClientEphemeral{
		X25519Priv: xPriv,
		MLKEMDecap: dk,
	}
	hello := &ClientHello{
		Suite:      SuiteHybridX25519MLKEM768,
		SessionID:  sessionID,
		RekeyEpoch: rekeyEpoch,
		X25519Pub:  xPriv.PublicKey().Bytes(),
		MLKEMEncap: dk.EncapsulationKey().Bytes(),
	}
	return ephem, hello, nil
}

// RespondHybrid executes the server side of the hybrid X25519 + ML-KEM-768 handshake,
// signs the full transcript with the node's ML-DSA-65 identity key, and returns the
// derived 32-byte WireGuard PresharedKey (PSK).
func RespondHybrid(nodeID *NodeIdentity, ch *ClientHello) (*ServerHello, [32]byte, error) {
	var zero [32]byte
	if ch.Suite != SuiteHybridX25519MLKEM768 || len(ch.MLKEMEncap) == 0 {
		return nil, zero, ErrDowngradeRejected
	}

	clientXPub, err := ecdh.X25519().NewPublicKey(ch.X25519Pub)
	if err != nil {
		return nil, zero, fmt.Errorf("parse client x25519 pub: %w", err)
	}
	ek, err := mlkem.NewEncapsulationKey768(ch.MLKEMEncap)
	if err != nil {
		return nil, zero, fmt.Errorf("parse client ml-kem-768 key: %w", err)
	}

	serverXPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, zero, fmt.Errorf("generate server x25519: %w", err)
	}
	xShared, err := serverXPriv.ECDH(clientXPub)
	if err != nil {
		return nil, zero, fmt.Errorf("x25519 ecdh: %w", err)
	}

	pqShared, pqCiphertext := ek.Encapsulate()

	sh := &ServerHello{
		Suite:           SuiteHybridX25519MLKEM768,
		SessionID:       ch.SessionID,
		RekeyEpoch:      ch.RekeyEpoch,
		X25519Pub:       serverXPriv.PublicKey().Bytes(),
		MLKEMCiphertext: pqCiphertext,
		NodeMLDSAPub:    nodeID.PublicKeyBytes(),
	}

	transcript := buildTranscript(ch, sh)
	sig, err := nodeID.Sign(transcript)
	if err != nil {
		return nil, zero, err
	}
	sh.Signature = sig

	psk, err := derivePSK(xShared, pqShared, transcript)
	if err != nil {
		return nil, zero, err
	}
	return sh, psk, nil
}

// CompleteHybrid verifies the node's ML-DSA-65 transcript signature (and optional expected
// on-chain pqIdentityHash), decapsulates ML-KEM-768 + X25519, and returns the matching 32-byte PSK.
func CompleteHybrid(
	ephem *ClientEphemeral,
	ch *ClientHello,
	sh *ServerHello,
	expectedIdentityHash *[32]byte,
	pqRequired bool,
) ([32]byte, error) {
	var zero [32]byte
	if pqRequired && (sh.Suite != SuiteHybridX25519MLKEM768 || len(sh.MLKEMCiphertext) == 0) {
		return zero, ErrDowngradeRejected
	}
	if sh.SessionID != ch.SessionID || sh.RekeyEpoch != ch.RekeyEpoch {
		return zero, errors.New("pqc: session or rekey epoch mismatch")
	}

	if expectedIdentityHash != nil {
		gotHash := sha256.Sum256(sh.NodeMLDSAPub)
		if gotHash != *expectedIdentityHash {
			return zero, errors.New("pqc: node ML-DSA-65 identity hash does not match on-chain registry")
		}
	}

	transcript := buildTranscript(ch, sh)
	if err := VerifyNodeSignature(sh.NodeMLDSAPub, transcript, sh.Signature); err != nil {
		return zero, err
	}

	serverXPub, err := ecdh.X25519().NewPublicKey(sh.X25519Pub)
	if err != nil {
		return zero, fmt.Errorf("parse server x25519 pub: %w", err)
	}
	xShared, err := ephem.X25519Priv.ECDH(serverXPub)
	if err != nil {
		return zero, fmt.Errorf("x25519 ecdh: %w", err)
	}

	pqShared, err := ephem.MLKEMDecap.Decapsulate(sh.MLKEMCiphertext)
	if err != nil {
		return zero, fmt.Errorf("ml-kem-768 decapsulate: %w", err)
	}

	return derivePSK(xShared, pqShared, transcript)
}

// FormatWireGuardPSK encodes a 32-byte PSK into standard WireGuard base64 format.
func FormatWireGuardPSK(psk [32]byte) string {
	return base64.StdEncoding.EncodeToString(psk[:])
}

func buildTranscript(ch *ClientHello, sh *ServerHello) []byte {
	h := sha256.New()
	writeLenPrefixed(h, []byte(SuiteHybridX25519MLKEM768))
	writeLenPrefixed(h, []byte(ch.SessionID))
	var epochBuf [8]byte
	binary.BigEndian.PutUint64(epochBuf[:], ch.RekeyEpoch)
	h.Write(epochBuf[:])
	writeLenPrefixed(h, ch.X25519Pub)
	writeLenPrefixed(h, ch.MLKEMEncap)
	writeLenPrefixed(h, sh.X25519Pub)
	writeLenPrefixed(h, sh.MLKEMCiphertext)
	writeLenPrefixed(h, sh.NodeMLDSAPub)
	return h.Sum(nil)
}

func writeLenPrefixed(h interface{ Write([]byte) (int, error) }, b []byte) {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(b)))
	_, _ = h.Write(l[:])
	_, _ = h.Write(b)
}

func derivePSK(xShared, pqShared, transcript []byte) ([32]byte, error) {
	var out [32]byte
	ikm := make([]byte, 0, len(xShared)+len(pqShared))
	ikm = append(ikm, xShared...)
	ikm = append(ikm, pqShared...)

	derived, err := hkdf.Key(sha256.New, ikm, transcript, pskDomainInfo, 32)
	if err != nil {
		return out, fmt.Errorf("hkdf derive psk: %w", err)
	}
	copy(out[:], derived)
	return out, nil
}
