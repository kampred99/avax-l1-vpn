// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Ownable2Step} from "../common/Ownable2Step.sol";
import {ProviderStaking} from "./ProviderStaking.sol";

/**
 * @title ProviderRegistry
 * @notice On-chain directory of staked VPN nodes supporting dual-rail pricing (DVPN & USDC),
 *         multi-hop roles (ENTRY / MIDDLE / EXIT), WireGuard keys, and PQ ML-DSA/ML-KEM key hashes.
 */
contract ProviderRegistry is Ownable2Step {
    uint8 public constant ROLE_ENTRY = 1;
    uint8 public constant ROLE_MIDDLE = 2;
    uint8 public constant ROLE_EXIT = 4;

    struct ProviderInfo {
        address operator;
        bytes32 wgPublicKey;
        bytes32 pqIdentityHash;
        string endpoint;
        bytes2 countryCode;
        uint32 asn;
        uint8 roleMask;
        uint32 maxPeers;
        uint64 registeredAt;
        bool active;
    }

    struct TokenPricing {
        uint256 pricePerGb;
        uint256 minEscrow;
        bool accepted;
    }

    ProviderStaking public immutable staking;

    mapping(address => ProviderInfo) public providers;
    mapping(address => mapping(address => TokenPricing)) public tokenPricing;
    address[] public providerList;
    mapping(address => bool) private _listed;

    event ProviderRegistered(
        address indexed operator,
        bytes32 wgPublicKey,
        bytes32 pqIdentityHash,
        string endpoint,
        bytes2 countryCode,
        uint32 asn,
        uint8 roleMask
    );
    event ProviderUpdated(address indexed operator, string endpoint, uint8 roleMask, uint32 maxPeers);
    event ProviderActiveChanged(address indexed operator, bool active);
    event ProviderPricingSet(
        address indexed operator, address indexed token, uint256 pricePerGb, uint256 minEscrow, bool accepted
    );

    error Registry__ZeroStaking();
    error Registry__NotStaked(address operator);
    error Registry__InvalidRoleMask(uint8 roleMask);
    error Registry__EmptyEndpoint();
    error Registry__ZeroWgKey();
    error Registry__NotRegistered(address operator);

    constructor(address initialOwner, address staking_) Ownable2Step(initialOwner) {
        if (staking_ == address(0)) revert Registry__ZeroStaking();
        staking = ProviderStaking(staking_);
    }

    function registerProvider(
        bytes32 wgPublicKey,
        bytes32 pqIdentityHash,
        string calldata endpoint,
        bytes2 countryCode,
        uint32 asn,
        uint8 roleMask,
        uint32 maxPeers
    ) external {
        if (!staking.isStaked(msg.sender)) revert Registry__NotStaked(msg.sender);
        if (wgPublicKey == bytes32(0)) revert Registry__ZeroWgKey();
        if (bytes(endpoint).length == 0) revert Registry__EmptyEndpoint();
        if (roleMask == 0 || roleMask > 7) revert Registry__InvalidRoleMask(roleMask);

        if (!_listed[msg.sender]) {
            _listed[msg.sender] = true;
            providerList.push(msg.sender);
        }

        providers[msg.sender] = ProviderInfo({
            operator: msg.sender,
            wgPublicKey: wgPublicKey,
            pqIdentityHash: pqIdentityHash,
            endpoint: endpoint,
            countryCode: countryCode,
            asn: asn,
            roleMask: roleMask,
            maxPeers: maxPeers,
            registeredAt: uint64(block.timestamp),
            active: true
        });

        emit ProviderRegistered(msg.sender, wgPublicKey, pqIdentityHash, endpoint, countryCode, asn, roleMask);
    }

    function setTokenPricing(address token, uint256 pricePerGb, uint256 minEscrow, bool accepted) external {
        if (providers[msg.sender].operator == address(0)) revert Registry__NotRegistered(msg.sender);
        tokenPricing[msg.sender][token] =
            TokenPricing({pricePerGb: pricePerGb, minEscrow: minEscrow, accepted: accepted});
        emit ProviderPricingSet(msg.sender, token, pricePerGb, minEscrow, accepted);
    }

    function updateProvider(string calldata endpoint, uint8 roleMask, uint32 maxPeers) external {
        ProviderInfo storage p = providers[msg.sender];
        if (p.operator == address(0)) revert Registry__NotRegistered(msg.sender);
        if (bytes(endpoint).length == 0) revert Registry__EmptyEndpoint();
        if (roleMask == 0 || roleMask > 7) revert Registry__InvalidRoleMask(roleMask);

        p.endpoint = endpoint;
        p.roleMask = roleMask;
        p.maxPeers = maxPeers;
        emit ProviderUpdated(msg.sender, endpoint, roleMask, maxPeers);
    }

    function setActive(bool active_) external {
        ProviderInfo storage p = providers[msg.sender];
        if (p.operator == address(0)) revert Registry__NotRegistered(msg.sender);
        p.active = active_;
        emit ProviderActiveChanged(msg.sender, active_);
    }

    function isRegisteredProvider(address operator) external view returns (bool) {
        return providers[operator].operator != address(0);
    }

    function isEligibleProvider(address operator) external view returns (bool) {
        return providers[operator].active && staking.isStaked(operator);
    }

    function providerCount() external view returns (uint256) {
        return providerList.length;
    }

    function getProvider(address operator) external view returns (ProviderInfo memory) {
        return providers[operator];
    }
}
