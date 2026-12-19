// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ProviderStaking} from "../src/registry/ProviderStaking.sol";
import {ProviderRegistry} from "../src/registry/ProviderRegistry.sol";
import {SafeTransferLib} from "../src/common/SafeTransferLib.sol";

contract ProviderStakingTest is Test {
    ProviderStaking internal staking;
    ProviderRegistry internal registry;
    address internal treasury = makeAddr("treasury");
    address internal op = makeAddr("operator");

    function setUp() public {
        staking = new ProviderStaking(address(this), 10 ether, treasury);
        registry = new ProviderRegistry(address(this), address(staking));
        vm.deal(op, 100 ether);
    }

    function test_StakeRegisterUnbondAndSlash() public {
        vm.startPrank(op);
        vm.expectRevert(abi.encodeWithSelector(ProviderRegistry.Registry__NotStaked.selector, op));
        registry.registerProvider(bytes32(uint256(1)), bytes32(uint256(2)), "1.1.1.1:51820", "SG", 13335, 7, 100);

        staking.stake{value: 15 ether}();
        assertTrue(staking.isStaked(op));

        registry.registerProvider(bytes32(uint256(1)), bytes32(uint256(2)), "1.1.1.1:51820", "SG", 13335, 7, 100);
        registry.setTokenPricing(SafeTransferLib.NATIVE, 0.05 ether, 0.1 ether, true);
        assertTrue(registry.isEligibleProvider(op));

        // Partial unstake below minStake reverts
        vm.expectRevert(abi.encodeWithSelector(ProviderStaking.Staking__BelowMinStake.selector, 9 ether, 10 ether));
        staking.requestUnstake(6 ether);

        // Full unstake allowed, triggers 7-day unbonding
        staking.requestUnstake(15 ether);
        assertFalse(registry.isEligibleProvider(op));

        vm.expectRevert();
        staking.withdrawUnstaked();
        vm.stopPrank();

        // Owner slashes 4 DVPN while operator is still unbonding
        uint256 slashed = staking.slash(op, 4 ether, keccak256("misbehavior"));
        assertEq(slashed, 4 ether);
        assertEq(treasury.balance, 4 ether);

        // After 7 days, operator withdraws remaining 11 DVPN
        vm.warp(block.timestamp + staking.UNBOND_DELAY() + 1);
        uint256 opBefore = op.balance;
        vm.prank(op);
        staking.withdrawUnstaked();
        assertEq(op.balance - opBefore, 11 ether);
    }
}
