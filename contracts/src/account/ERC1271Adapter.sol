// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IERC1271 {
    function isValidSignature(bytes32 hash, bytes memory signature) external view returns (bytes4 magicValue);
}

interface ISignatureGate {
    function isValidSignature(address signer, bytes32 digest, bytes calldata signature) external view returns (bool);
}

/**
 * @title ERC1271Adapter
 * @notice Unified signature verification gate supporting:
 *         - Classical EOAs (secp256k1 ecrecover with low-s malleability check)
 *         - ERC-1271 Smart Accounts (Safe, hybrid accounts, and future Avalanche Quill ML-DSA accounts)
 * @dev Avalanche Quill ML-DSA precompile is an UPSTREAM DEPENDENCY. This adapter never claims
 *      post-quantum verification is active for an address unless a verified Quill smart account
 *      is deployed at that address.
 */
contract ERC1271Adapter is ISignatureGate {
    bytes4 public constant ERC1271_MAGIC_VALUE = 0x1626ba7e;
    uint256 internal constant SECP256K1N_HALF =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    enum WalletTier {
        CLASSICAL_EOA,
        SMART_ACCOUNT_ERC1271
    }

    function walletTier(address account) external view returns (WalletTier) {
        if (account.code.length > 0) {
            return WalletTier.SMART_ACCOUNT_ERC1271;
        }
        return WalletTier.CLASSICAL_EOA;
    }

    function isValidSignature(address signer, bytes32 digest, bytes calldata signature)
        external
        view
        override
        returns (bool)
    {
        if (signer == address(0)) return false;

        if (signer.code.length > 0) {
            try IERC1271(signer).isValidSignature(digest, signature) returns (bytes4 magic) {
                return magic == ERC1271_MAGIC_VALUE;
            } catch {
                return false;
            }
        }

        if (signature.length != 65) return false;
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(signature.offset)
            s := calldataload(add(signature.offset, 32))
            v := byte(0, calldataload(add(signature.offset, 64)))
        }
        if (v < 27) v += 27;
        if (v != 27 && v != 28) return false;
        if (uint256(s) > SECP256K1N_HALF) return false;

        address recovered = ecrecover(digest, v, r, s);
        return recovered != address(0) && recovered == signer;
    }
}
