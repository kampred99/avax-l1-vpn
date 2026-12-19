// Package chain provides a zero-CGo Avalanche L1 JSON-RPC client for querying chainId,
// inspecting honest wallet security tiers (CLASSICAL vs ERC-1271 SMART ACCOUNT),
// and verifying EIP-712 digests directly against deployed Settlement.sol contracts.
package chain

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/avax-l1-vpn/vpn-go/pkg/voucher"
)

// WalletTier honestly classifies an EVM address without overclaiming post-quantum status.
type WalletTier string

const (
	TierClassicalEOA          WalletTier = "CLASSICAL (EOA/ECDSA — quantum-vulnerable)"
	TierSmartAccountERC1271   WalletTier = "SMART ACCOUNT (ERC-1271 — Quill-ready; PQ requires upstream ML-DSA precompile)"
	TierPostQuantumQuill      WalletTier = "POST-QUANTUM SMART ACCOUNT (Quill ML-DSA verified)"
)

// RPCClient talks to any Avalanche L1 Subnet-EVM or local Anvil JSON-RPC endpoint.
type RPCClient struct {
	Endpoint   string
	HTTPClient *http.Client
}

func NewRPCClient(endpoint string) *RPCClient {
	return &RPCClient{
		Endpoint: endpoint,
		HTTPClient: &http.Client{
			Timeout: 15 * time.Second,
		},
	}
}

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  []any  `json:"params"`
	ID      int    `json:"id"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func (c *RPCClient) Call(ctx context.Context, method string, params ...any) (json.RawMessage, error) {
	if params == nil {
		params = []any{}
	}
	payload, err := json.Marshal(rpcRequest{
		JSONRPC: "2.0",
		Method:  method,
		Params:  params,
		ID:      1,
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	var out rpcResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode rpc response: %w", err)
	}
	if out.Error != nil {
		return nil, fmt.Errorf("rpc %s error (%d): %s", method, out.Error.Code, out.Error.Message)
	}
	return out.Result, nil
}

// ChainID returns eth_chainId as uint64.
func (c *RPCClient) ChainID(ctx context.Context) (uint64, error) {
	raw, err := c.Call(ctx, "eth_chainId")
	if err != nil {
		return 0, err
	}
	var hexStr string
	if err := json.Unmarshal(raw, &hexStr); err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimPrefix(hexStr, "0x"), 16, 64)
}

// InspectWalletTier checks eth_getCode to honestly distinguish classical EOAs from ERC-1271 contracts.
func (c *RPCClient) InspectWalletTier(ctx context.Context, addrHex string) (WalletTier, error) {
	raw, err := c.Call(ctx, "eth_getCode", addrHex, "latest")
	if err != nil {
		return "", err
	}
	var code string
	if err := json.Unmarshal(raw, &code); err != nil {
		return "", err
	}
	trimmed := strings.TrimPrefix(strings.ToLower(code), "0x")
	if len(trimmed) == 0 {
		return TierClassicalEOA, nil
	}
	return TierSmartAccountERC1271, nil
}

// EthCall executes a read-only contract call and returns the decoded raw bytes.
func (c *RPCClient) EthCall(ctx context.Context, toHex string, data []byte) ([]byte, error) {
	callObj := map[string]string{
		"to":   toHex,
		"data": "0x" + hex.EncodeToString(data),
	}
	raw, err := c.Call(ctx, "eth_call", callObj, "latest")
	if err != nil {
		return nil, err
	}
	var outHex string
	if err := json.Unmarshal(raw, &outHex); err != nil {
		return nil, err
	}
	return hex.DecodeString(strings.TrimPrefix(outHex, "0x"))
}

// QueryDomainSeparator calls Settlement.domainSeparator() on-chain to verify EIP-712 alignment.
func (c *RPCClient) QueryDomainSeparator(ctx context.Context, settlementAddr string) ([32]byte, error) {
	var out [32]byte
	sel := voucher.Keccak256([]byte("domainSeparator()"))
	res, err := c.EthCall(ctx, settlementAddr, sel[:4])
	if err != nil {
		return out, err
	}
	if len(res) != 32 {
		return out, fmt.Errorf("unexpected domainSeparator length: %d", len(res))
	}
	copy(out[:], res)
	return out, nil
}

// VerifySignatureOnChain calls ERC1271Adapter.isValidSignature(address,bytes32,bytes) via eth_call.
func (c *RPCClient) VerifySignatureOnChain(
	ctx context.Context,
	adapterAddr string,
	signer [20]byte,
	digest [32]byte,
	signature []byte,
) (bool, error) {
	sel := voucher.Keccak256([]byte("isValidSignature(address,bytes32,bytes)"))
	// ABI encode: selector(4) + address(32) + bytes32(32) + offset(96)(32) + len(32) + padded sig
	padLen := ((len(signature) + 31) / 32) * 32
	data := make([]byte, 4+32*4+padLen)
	copy(data[0:4], sel[:4])
	copy(data[4+12:4+32], signer[:])
	copy(data[4+32:4+64], digest[:])
	new(big.Int).SetUint64(96).FillBytes(data[4+64 : 4+96])
	new(big.Int).SetUint64(uint64(len(signature))).FillBytes(data[4+96 : 4+128])
	copy(data[4+128:4+128+len(signature)], signature)

	res, err := c.EthCall(ctx, adapterAddr, data)
	if err != nil {
		return false, err
	}
	if len(res) != 32 {
		return false, errors.New("unexpected bool return length")
	}
	return res[31] == 1, nil
}
