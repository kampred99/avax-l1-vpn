// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Ownable2Step} from "../common/Ownable2Step.sol";
import {ReentrancyGuard} from "../common/ReentrancyGuard.sol";
import {SafeTransferLib} from "../common/SafeTransferLib.sol";

/**
 * @title RewardsDistributor
 * @notice Multi-token (native DVPN + ERC-20 USDC) pull-based payout vault.
 *         Isolates operator and protocol pool withdrawals from Settlement execution.
 */
contract RewardsDistributor is Ownable2Step, ReentrancyGuard {
    address public settlement;

    mapping(address => mapping(address => uint256)) public claimable;
    mapping(address => uint256) public totalClaimableByToken;

    event SettlementWired(address indexed settlement);
    event RewardCredited(address indexed account, address indexed token, uint256 amount, bytes32 indexed batchId);
    event RewardClaimed(address indexed account, address indexed token, uint256 amount);

    error Rewards__ZeroAddress();
    error Rewards__SettlementAlreadyWired();
    error Rewards__NotSettlement(address caller);
    error Rewards__NothingToClaim(address account, address token);

    constructor(address initialOwner) Ownable2Step(initialOwner) {}

    receive() external payable {}

    function setSettlement(address settlement_) external onlyOwner {
        if (settlement_ == address(0)) revert Rewards__ZeroAddress();
        if (settlement != address(0)) revert Rewards__SettlementAlreadyWired();
        settlement = settlement_;
        emit SettlementWired(settlement_);
    }

    function credit(address account, address token, uint256 amount, bytes32 batchId) external {
        if (msg.sender != settlement) revert Rewards__NotSettlement(msg.sender);
        if (account == address(0)) revert Rewards__ZeroAddress();
        if (amount == 0) return;

        claimable[account][token] += amount;
        totalClaimableByToken[token] += amount;
        emit RewardCredited(account, token, amount, batchId);
    }

    function claimRewards(address token) external nonReentrant returns (uint256 amount) {
        amount = claimable[msg.sender][token];
        if (amount == 0) revert Rewards__NothingToClaim(msg.sender, token);

        claimable[msg.sender][token] = 0;
        totalClaimableByToken[token] -= amount;
        SafeTransferLib.safeTransfer(token, msg.sender, amount);
        emit RewardClaimed(msg.sender, token, amount);
    }
}
