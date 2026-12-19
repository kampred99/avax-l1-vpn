// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Ownable2Step} from "../common/Ownable2Step.sol";
import {ReentrancyGuard} from "../common/ReentrancyGuard.sol";
import {SafeTransferLib} from "../common/SafeTransferLib.sol";

/**
 * @title ProviderStaking
 * @notice Native DVPN collateral staking for VPN node operators.
 *         Completely isolated from Avalanche L1 ValidatorManager staking.
 * @dev Invariant: UNBOND_DELAY >= Settlement.DISPUTE_WINDOW so operators cannot
 *      withdraw collateral before pending batch disputes conclude.
 */
contract ProviderStaking is Ownable2Step, ReentrancyGuard {
    uint64 public constant UNBOND_DELAY = 7 days;

    uint256 public minProviderStake;
    address public settlement;
    address public slashTreasury;

    struct StakeRecord {
        uint256 activeStake;
        uint256 unbondingAmount;
        uint64 unbondReadyAt;
    }

    mapping(address => StakeRecord) public stakes;
    uint256 public totalStaked;

    event Staked(address indexed operator, uint256 amount, uint256 newActiveStake);
    event UnstakeRequested(address indexed operator, uint256 amount, uint64 readyAt);
    event UnstakeWithdrawn(address indexed operator, uint256 amount);
    event Slashed(address indexed operator, uint256 amount, address indexed recipient, bytes32 reason);
    event SettlementWired(address indexed settlement);
    event MinStakeUpdated(uint256 newMinStake);

    error Staking__ZeroAmount();
    error Staking__ZeroAddress();
    error Staking__BelowMinStake(uint256 remaining, uint256 minRequired);
    error Staking__InsufficientStake(uint256 requested, uint256 available);
    error Staking__UnbondNotReady(uint64 readyAt, uint256 current);
    error Staking__NothingToWithdraw();
    error Staking__UnauthorizedSlash(address caller);
    error Staking__SettlementAlreadyWired();

    constructor(address initialOwner, uint256 initialMinStake, address initialSlashTreasury)
        Ownable2Step(initialOwner)
    {
        if (initialSlashTreasury == address(0)) revert Staking__ZeroAddress();
        minProviderStake = initialMinStake;
        slashTreasury = initialSlashTreasury;
    }

    function setSettlement(address settlement_) external onlyOwner {
        if (settlement_ == address(0)) revert Staking__ZeroAddress();
        if (settlement != address(0)) revert Staking__SettlementAlreadyWired();
        settlement = settlement_;
        emit SettlementWired(settlement_);
    }

    function setMinProviderStake(uint256 newMinStake) external onlyOwner {
        minProviderStake = newMinStake;
        emit MinStakeUpdated(newMinStake);
    }

    function stake() external payable nonReentrant {
        if (msg.value == 0) revert Staking__ZeroAmount();
        StakeRecord storage rec = stakes[msg.sender];
        rec.activeStake += msg.value;
        totalStaked += msg.value;
        emit Staked(msg.sender, msg.value, rec.activeStake);
    }

    function requestUnstake(uint256 amount) external nonReentrant {
        if (amount == 0) revert Staking__ZeroAmount();
        StakeRecord storage rec = stakes[msg.sender];
        if (amount > rec.activeStake) revert Staking__InsufficientStake(amount, rec.activeStake);

        uint256 rem = rec.activeStake - amount;
        if (rem != 0 && rem < minProviderStake) {
            revert Staking__BelowMinStake(rem, minProviderStake);
        }

        rec.activeStake = rem;
        rec.unbondingAmount += amount;
        rec.unbondReadyAt = uint64(block.timestamp) + UNBOND_DELAY;
        emit UnstakeRequested(msg.sender, amount, rec.unbondReadyAt);
    }

    function withdrawUnstaked() external nonReentrant {
        StakeRecord storage rec = stakes[msg.sender];
        uint256 amt = rec.unbondingAmount;
        if (amt == 0) revert Staking__NothingToWithdraw();
        if (block.timestamp < rec.unbondReadyAt) {
            revert Staking__UnbondNotReady(rec.unbondReadyAt, block.timestamp);
        }
        rec.unbondingAmount = 0;
        rec.unbondReadyAt = 0;
        totalStaked -= amt;
        SafeTransferLib.safeTransfer(SafeTransferLib.NATIVE, msg.sender, amt);
        emit UnstakeWithdrawn(msg.sender, amt);
    }

    function slash(address operator, uint256 amount, bytes32 reason) external nonReentrant returns (uint256 slashed) {
        if (msg.sender != settlement && msg.sender != owner) {
            revert Staking__UnauthorizedSlash(msg.sender);
        }
        if (amount == 0) revert Staking__ZeroAmount();

        StakeRecord storage rec = stakes[operator];
        uint256 available = rec.activeStake + rec.unbondingAmount;
        slashed = amount > available ? available : amount;
        if (slashed == 0) return 0;

        if (rec.activeStake >= slashed) {
            rec.activeStake -= slashed;
        } else {
            uint256 rem = slashed - rec.activeStake;
            rec.activeStake = 0;
            rec.unbondingAmount -= rem;
        }
        totalStaked -= slashed;
        SafeTransferLib.safeTransfer(SafeTransferLib.NATIVE, slashTreasury, slashed);
        emit Slashed(operator, slashed, slashTreasury, reason);
    }

    function isStaked(address operator) external view returns (bool) {
        return stakes[operator].activeStake >= minProviderStake;
    }
}
