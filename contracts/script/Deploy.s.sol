// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {ERC1271Adapter} from "../src/account/ERC1271Adapter.sol";
import {ProviderStaking} from "../src/registry/ProviderStaking.sol";
import {ProviderRegistry} from "../src/registry/ProviderRegistry.sol";
import {ProviderReputation} from "../src/registry/ProviderReputation.sol";
import {EscrowVault} from "../src/payments/EscrowVault.sol";
import {RewardsDistributor} from "../src/payments/RewardsDistributor.sol";
import {Settlement} from "../src/payments/Settlement.sol";
import {MockUSDC} from "../src/mocks/MockUSDC.sol";

contract DeployScript is Script {
    function run() external {
        uint256 deployerKey = vm.envOr(
            "DEPLOYER_PRIVATE_KEY",
            uint256(0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80)
        );
        address deployer = vm.addr(deployerKey);
        address treasury = vm.envOr("TREASURY_POOL", deployer);
        address validatorPool = vm.envOr("VALIDATOR_POOL", deployer);
        address securityPool = vm.envOr("SECURITY_POOL", deployer);
        uint256 minStake = vm.envOr("MIN_PROVIDER_STAKE", uint256(1 ether));
        uint64 disputeWindow = uint64(vm.envOr("DISPUTE_WINDOW_SEC", uint256(600)));
        address usdcAddress = vm.envOr("USDC_ADDRESS", address(0));
        uint8 reputationQuorum = uint8(vm.envOr("REPUTATION_QUORUM", uint256(2)));

        vm.startBroadcast(deployerKey);

        if (usdcAddress == address(0)) {
            MockUSDC mockUsdc = new MockUSDC();
            usdcAddress = address(mockUsdc);
            mockUsdc.mint(deployer, 1_000_000 * 1e6);
        }

        ERC1271Adapter adapter = new ERC1271Adapter();
        ProviderStaking staking = new ProviderStaking(deployer, minStake, treasury);
        ProviderRegistry registry = new ProviderRegistry(deployer, address(staking));
        ProviderReputation reputation = new ProviderReputation(deployer, reputationQuorum);
        EscrowVault escrow = new EscrowVault(deployer);
        RewardsDistributor rewards = new RewardsDistributor(deployer);
        Settlement settlement = new Settlement(
            deployer,
            address(registry),
            address(staking),
            address(escrow),
            address(rewards),
            address(adapter),
            treasury,
            validatorPool,
            securityPool,
            disputeWindow
        );

        staking.setSettlement(address(settlement));
        escrow.setSettlement(address(settlement));
        escrow.setRewardsDistributor(address(rewards));
        escrow.setSupportedToken(usdcAddress, true);
        rewards.setSettlement(address(settlement));

        vm.stopBroadcast();

        console2.log("USDC              :", usdcAddress);
        console2.log("ERC1271Adapter    :", address(adapter));
        console2.log("ProviderStaking   :", address(staking));
        console2.log("ProviderRegistry  :", address(registry));
        console2.log("ProviderReputation:", address(reputation));
        console2.log("EscrowVault       :", address(escrow));
        console2.log("RewardsDistributor:", address(rewards));
        console2.log("Settlement        :", address(settlement));
    }
}
