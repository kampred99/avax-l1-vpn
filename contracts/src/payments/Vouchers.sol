// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title Vouchers
 * @notice Canonical EIP-712 typed-data digest builder for off-chain VPN bandwidth vouchers.
 *         Shared byte-for-byte with vpn-rs/crates/dvpn-voucher so client/node signatures verify
 *         deterministically on-chain for both native DVPN (address(0)) and ERC-20 USDC.
 */
library Vouchers {
    string internal constant DOMAIN_NAME = "AvaxL1DVPN";
    string internal constant DOMAIN_VERSION = "1";

    bytes32 internal constant EIP712_DOMAIN_TYPEHASH = keccak256(
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
    );

    bytes32 internal constant VOUCHER_CLAIM_TYPEHASH = keccak256(
        "VoucherClaim(bytes32 sessionId,address provider,address token,uint64 nonce,uint64 bytesUsed,uint256 cumulativeAmount,uint64 expiry,uint16 pricingVersion)"
    );

    struct VoucherClaim {
        bytes32 sessionId;
        address provider;
        address token;
        uint64 nonce;
        uint64 bytesUsed;
        uint256 cumulativeAmount;
        uint64 expiry;
        uint16 pricingVersion;
        bytes signature;
    }

    function domainSeparator(address verifyingContract) internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                EIP712_DOMAIN_TYPEHASH,
                keccak256(bytes(DOMAIN_NAME)),
                keccak256(bytes(DOMAIN_VERSION)),
                block.chainid,
                verifyingContract
            )
        );
    }

    function structHash(VoucherClaim calldata c) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                VOUCHER_CLAIM_TYPEHASH,
                c.sessionId,
                c.provider,
                c.token,
                c.nonce,
                c.bytesUsed,
                c.cumulativeAmount,
                c.expiry,
                c.pricingVersion
            )
        );
    }

    function digest(bytes32 domainSep, VoucherClaim calldata c) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", domainSep, structHash(c)));
    }
}
