// Package voucher implements EIP-712 typed-data hashing, signing, and recovery
// matching contracts/src/payments/Vouchers.sol byte-for-byte for both native DVPN
// (address(0)) and ERC-20 USDC settlement rails.
package voucher

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	secp_ecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"
)

const (
	DomainName    = "AvaxL1DVPN"
	DomainVersion = "1"
)

var (
	NativeDVPNAddress = [20]byte{}

	eip712DomainTypeHash = Keccak256([]byte("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"))
	voucherClaimTypeHash = Keccak256([]byte("VoucherClaim(bytes32 sessionId,address provider,address token,uint64 nonce,uint64 bytesUsed,uint256 cumulativeAmount,uint64 expiry,uint16 pricingVersion)"))
	domainNameHash       = Keccak256([]byte(DomainName))
	domainVersionHash    = Keccak256([]byte(DomainVersion))
)

// Claim mirrors Vouchers.VoucherClaim in Solidity.
type Claim struct {
	SessionID        [32]byte `json:"session_id"`
	Provider         [20]byte `json:"provider"`
	Token            [20]byte `json:"token"`
	Nonce            uint64   `json:"nonce"`
	BytesUsed        uint64   `json:"bytes_used"`
	CumulativeAmount *big.Int `json:"cumulative_amount"`
	Expiry           uint64   `json:"expiry"`
	PricingVersion   uint16   `json:"pricing_version"`
	Signature        []byte   `json:"signature,omitempty"`
}

// Keccak256 computes Ethereum legacy Keccak-256.
func Keccak256(parts ...[]byte) [32]byte {
	h := sha3.NewLegacyKeccak256()
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// DomainSeparator computes the exact EIP-712 domain separator matching Vouchers.sol.
func DomainSeparator(chainID uint64, verifyingContract [20]byte) [32]byte {
	buf := make([]byte, 0, 5*32)
	buf = append(buf, eip712DomainTypeHash[:]...)
	buf = append(buf, domainNameHash[:]...)
	buf = append(buf, domainVersionHash[:]...)
	buf = append(buf, encodeUint64Word(chainID)...)
	buf = append(buf, encodeAddressWord(verifyingContract)...)
	return Keccak256(buf)
}

// StructHash computes the exact EIP-712 structHash matching Vouchers.sol.
func StructHash(c *Claim) [32]byte {
	buf := make([]byte, 0, 9*32)
	buf = append(buf, voucherClaimTypeHash[:]...)
	buf = append(buf, c.SessionID[:]...)
	buf = append(buf, encodeAddressWord(c.Provider)...)
	buf = append(buf, encodeAddressWord(c.Token)...)
	buf = append(buf, encodeUint64Word(c.Nonce)...)
	buf = append(buf, encodeUint64Word(c.BytesUsed)...)
	buf = append(buf, encodeBigIntWord(c.CumulativeAmount)...)
	buf = append(buf, encodeUint64Word(c.Expiry)...)
	buf = append(buf, encodeUint64Word(uint64(c.PricingVersion))...)
	return Keccak256(buf)
}

// Digest returns keccak256("\x19\x01" || domainSeparator || structHash).
func Digest(chainID uint64, verifyingContract [20]byte, c *Claim) [32]byte {
	domSep := DomainSeparator(chainID, verifyingContract)
	sh := StructHash(c)
	return Keccak256([]byte{0x19, 0x01}, domSep[:], sh[:])
}

// GenerateSignerKey creates a fresh ephemeral secp256k1 private key and returns (priv, evmAddress).
func GenerateSignerKey() (*secp256k1.PrivateKey, [20]byte, error) {
	priv, err := secp256k1.GeneratePrivateKeyFromRand(rand.Reader)
	if err != nil {
		return nil, [20]byte{}, err
	}
	return priv, PubKeyToAddress(priv.PubKey()), nil
}

// ParsePrivateKeyHex loads a 32-byte hex private key (with or without 0x prefix).
func ParsePrivateKeyHex(hexKey string) (*secp256k1.PrivateKey, [20]byte, error) {
	raw, err := hex.DecodeString(strings.TrimPrefix(hexKey, "0x"))
	if err != nil || len(raw) != 32 {
		return nil, [20]byte{}, errors.New("voucher: invalid 32-byte private key hex")
	}
	priv := secp256k1.PrivKeyFromBytes(raw)
	return priv, PubKeyToAddress(priv.PubKey()), nil
}

// PubKeyToAddress derives the 20-byte Ethereum address from an uncompressed secp256k1 public key.
func PubKeyToAddress(pub *secp256k1.PublicKey) [20]byte {
	uncomp := pub.SerializeUncompressed() // 65 bytes: 0x04 || X(32) || Y(32)
	h := Keccak256(uncomp[1:])
	var addr [20]byte
	copy(addr[:], h[12:])
	return addr
}

// Sign signs an EIP-712 VoucherClaim producing Ethereum 65-byte [R(32) || S(32) || V(27|28)] low-S signature.
func Sign(priv *secp256k1.PrivateKey, chainID uint64, verifyingContract [20]byte, c *Claim) ([]byte, error) {
	if err := ValidateUint256(c.CumulativeAmount); err != nil {
		return nil, err
	}
	d := Digest(chainID, verifyingContract, c)
	// SignCompact returns [27+recid, R(32), S(32)] when isCompressedKey == false, with canonical low-S.
	compact := secp_ecdsa.SignCompact(priv, d[:], false)
	if len(compact) != 65 {
		return nil, errors.New("voucher: unexpected compact signature length")
	}
	ethSig := make([]byte, 65)
	copy(ethSig[0:64], compact[1:65])
	ethSig[64] = compact[0] // 27 or 28
	c.Signature = ethSig
	return ethSig, nil
}

// RecoverSigner recovers the 20-byte Ethereum address that signed the VoucherClaim.
func RecoverSigner(chainID uint64, verifyingContract [20]byte, c *Claim) ([20]byte, error) {
	if err := ValidateUint256(c.CumulativeAmount); err != nil {
		return [20]byte{}, err
	}
	if len(c.Signature) != 65 {
		return [20]byte{}, errors.New("voucher: signature must be 65 bytes")
	}
	d := Digest(chainID, verifyingContract, c)
	v := c.Signature[64]
	if v < 27 {
		v += 27
	}
	if v != 27 && v != 28 {
		return [20]byte{}, fmt.Errorf("voucher: invalid recovery id v=%d", v)
	}
	compact := make([]byte, 65)
	compact[0] = v
	copy(compact[1:65], c.Signature[0:64])

	pub, _, err := secp_ecdsa.RecoverCompact(compact, d[:])
	if err != nil {
		return [20]byte{}, fmt.Errorf("voucher: recover failed: %w", err)
	}
	return PubKeyToAddress(pub), nil
}

// ParseAddressHex parses a 0x-prefixed 20-byte Ethereum address.
func ParseAddressHex(s string) ([20]byte, error) {
	var out [20]byte
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil || len(b) != 20 {
		return out, fmt.Errorf("invalid address hex: %q", s)
	}
	copy(out[:], b)
	return out, nil
}

// FormatAddress formats a 20-byte address with 0x prefix.
func FormatAddress(a [20]byte) string {
	return "0x" + hex.EncodeToString(a[:])
}

func encodeAddressWord(a [20]byte) []byte {
	word := make([]byte, 32)
	copy(word[12:], a[:])
	return word
}

func encodeUint64Word(v uint64) []byte {
	word := make([]byte, 32)
	new(big.Int).SetUint64(v).FillBytes(word)
	return word
}

// ValidateUint256 ensures a big.Int fits safely into Solidity uint256 without panicking FillBytes.
func ValidateUint256(v *big.Int) error {
	if v == nil || v.Sign() < 0 || v.BitLen() > 256 {
		return errors.New("voucher: amount must be in uint256 range [0, 2^256-1]")
	}
	return nil
}

// ControlActionDigest computes a domain-separated digest for control-plane requests
// (connect, rekey, disconnect) so unauthenticated callers cannot squat, hijack PSKs, or kick sessions.
func ControlActionDigest(action, sessionIDHex string, epoch uint64, extra string) [32]byte {
	return Keccak256(
		[]byte("avax-l1-dvpn:ctrl:v1:"),
		[]byte(action),
		[]byte(":"),
		[]byte(strings.ToLower(sessionIDHex)),
		[]byte(":"),
		encodeUint64Word(epoch),
		[]byte(":"),
		[]byte(extra),
	)
}

// SignControlAction signs a control-plane action digest with the ephemeral sessionSigner key.
func SignControlAction(priv *secp256k1.PrivateKey, action, sessionIDHex string, epoch uint64, extra string) ([]byte, error) {
	d := ControlActionDigest(action, sessionIDHex, epoch, extra)
	compact := secp_ecdsa.SignCompact(priv, d[:], false)
	if len(compact) != 65 {
		return nil, errors.New("voucher: unexpected compact signature length")
	}
	ethSig := make([]byte, 65)
	copy(ethSig[0:64], compact[1:65])
	ethSig[64] = compact[0]
	return ethSig, nil
}

// VerifyControlAction verifies that a control-plane action was signed by expectedSigner.
func VerifyControlAction(expectedSigner [20]byte, action, sessionIDHex string, epoch uint64, extra string, sig []byte) error {
	if len(sig) != 65 {
		return errors.New("voucher: control auth signature must be 65 bytes")
	}
	d := ControlActionDigest(action, sessionIDHex, epoch, extra)
	v := sig[64]
	if v < 27 {
		v += 27
	}
	if v != 27 && v != 28 {
		return fmt.Errorf("voucher: invalid control signature v=%d", v)
	}
	compact := make([]byte, 65)
	compact[0] = v
	copy(compact[1:65], sig[0:64])
	pub, _, err := secp_ecdsa.RecoverCompact(compact, d[:])
	if err != nil {
		return fmt.Errorf("voucher: control signature recover failed: %w", err)
	}
	got := PubKeyToAddress(pub)
	if got != expectedSigner {
		return fmt.Errorf("voucher: control auth signer mismatch: got %s want %s",
			FormatAddress(got), FormatAddress(expectedSigner))
	}
	return nil
}

func encodeBigIntWord(v *big.Int) []byte {
	word := make([]byte, 32)
	if v != nil && v.Sign() > 0 {
		if v.BitLen() <= 256 {
			v.FillBytes(word)
		} else {
			raw := v.Bytes()
			copy(word, raw[len(raw)-32:])
		}
	}
	return word
}
