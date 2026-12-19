// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ERC1271Adapter} from "../src/account/ERC1271Adapter.sol";
import {ProviderStaking} from "../src/registry/ProviderStaking.sol";
import {ProviderRegistry} from "../src/registry/ProviderRegistry.sol";
import {EscrowVault} from "../src/payments/EscrowVault.sol";
import {RewardsDistributor} from "../src/payments/RewardsDistributor.sol";
import {Settlement} from "../src/payments/Settlement.sol";
import {Vouchers} from "../src/payments/Vouchers.sol";
import {MockUSDC} from "../src/mocks/MockUSDC.sol";
import {SafeTransferLib} from "../src/common/SafeTransferLib.sol";

contract EscrowInvariantHandler is Test {
    EscrowVault public escrow;
    Settlement public settlement;
    RewardsDistributor public rewards;
    MockUSDC public usdc;

    address public provider;
    address public payer;
    uint256 public signerKey;
    address public sessionSigner;

    uint256[] public escrowIds;
    bytes32[] public batchIds;
    uint256 public seq;

    constructor(
        EscrowVault escrow_,
        Settlement settlement_,
        RewardsDistributor rewards_,
        MockUSDC usdc_,
        address provider_,
        address payer_,
        uint256 signerKey_
    ) {
        escrow = escrow_;
        settlement = settlement_;
        rewards = rewards_;
        usdc = usdc_;
        provider = provider_;
        payer = payer_;
        signerKey = signerKey_;
        sessionSigner = vm.addr(signerKey_);
    }

    function lockDVPN(uint96 amt) external {
        uint256 amount = bound(amt, 0.01 ether, 2 ether);
        vm.deal(payer, payer.balance + amount);
        bytes32 circuit = keccak256(abi.encodePacked("inv-dvpn", ++seq));
        address[] memory hops = new address[](1);
        hops[0] = provider;
        uint256[] memory caps = new uint256[](1);
        caps[0] = amount;

        vm.prank(payer);
        uint256 id = escrow.lockEscrow{value: amount}(
            circuit, keccak256("q"), SafeTransferLib.NATIVE, sessionSigner, hops, caps, 1 hours
        );
        escrowIds.push(id);
    }

    function lockUSDC(uint64 amt) external {
        uint256 amount = bound(amt, 100_000, 5_000_000);
        usdc.mint(payer, amount);
        bytes32 circuit = keccak256(abi.encodePacked("inv-usdc", ++seq));
        address[] memory hops = new address[](1);
        hops[0] = provider;
        uint256[] memory caps = new uint256[](1);
        caps[0] = amount;

        vm.startPrank(payer);
        usdc.approve(address(escrow), amount);
        uint256 id = escrow.lockEscrow(circuit, keccak256("q"), address(usdc), sessionSigner, hops, caps, 1 hours);
        vm.stopPrank();
        escrowIds.push(id);
    }

    function settleEscrow(uint256 idxSeed, uint256 pctSeed) external {
        if (escrowIds.length == 0) return;
        uint256 id = escrowIds[idxSeed % escrowIds.length];
        EscrowVault.EscrowRecord memory rec = escrow.getEscrow(id);
        uint256 rem = escrow.remaining(id);
        if (rem == 0 || settlement.sessionSettled(rec.circuitHash, provider)) return;

        uint256 claimAmt = bound(pctSeed, 1, rem);
        Vouchers.VoucherClaim[] memory claims = new Vouchers.VoucherClaim[](1);
        claims[0] = Vouchers.VoucherClaim({
            sessionId: rec.circuitHash,
            provider: provider,
            token: rec.token,
            nonce: 1,
            bytesUsed: 10_000_000,
            cumulativeAmount: claimAmt,
            expiry: uint64(block.timestamp + 1 hours),
            pricingVersion: 1,
            signature: ""
        });
        bytes32 digest = settlement.voucherDigest(claims[0]);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerKey, digest);
        claims[0].signature = abi.encodePacked(r, s, v);

        vm.prank(provider);
        bytes32 batchId = settlement.submitBatch(claims, keccak256(abi.encodePacked("r", id)));
        batchIds.push(batchId);
    }

    function warpAndFinalize(uint256 idxSeed) external {
        if (batchIds.length == 0) return;
        bytes32 batchId = batchIds[idxSeed % batchIds.length];
        (,,,, uint64 settledAt, bool disputed,, bool cancelled, bool finalized,) = settlement.batches(batchId);
        if (settledAt == 0 || disputed || cancelled || finalized) return;
        vm.warp(uint256(settledAt) + settlement.disputeWindow() + 1);
        settlement.finalizeBatch(batchId);
    }

    function warpAndRefund(uint256 idxSeed) external {
        if (escrowIds.length == 0) return;
        uint256 id = escrowIds[idxSeed % escrowIds.length];
        EscrowVault.EscrowRecord memory rec = escrow.getEscrow(id);
        if (escrow.remaining(id) == 0) return;
        if (block.timestamp < rec.expiresAt) {
            vm.warp(rec.expiresAt + 1);
        }
        escrow.refund(id);
    }

    function escrowCount() external view returns (uint256) {
        return escrowIds.length;
    }
}

contract EscrowInvariantTest is Test {
    EscrowVault internal escrow;
    Settlement internal settlement;
    RewardsDistributor internal rewards;
    MockUSDC internal usdc;
    EscrowInvariantHandler internal handler;

    function setUp() public {
        usdc = new MockUSDC();
        ERC1271Adapter adapter = new ERC1271Adapter();
        address treasury = makeAddr("treasury");
        ProviderStaking staking = new ProviderStaking(address(this), 1 ether, treasury);
        ProviderRegistry registry = new ProviderRegistry(address(this), address(staking));
        escrow = new EscrowVault(address(this));
        rewards = new RewardsDistributor(address(this));
        settlement = new Settlement(
            address(this),
            address(registry),
            address(staking),
            address(escrow),
            address(rewards),
            address(adapter),
            treasury,
            makeAddr("val"),
            makeAddr("sec"),
            600
        );

        staking.setSettlement(address(settlement));
        escrow.setSettlement(address(settlement));
        escrow.setRewardsDistributor(address(rewards));
        escrow.setSupportedToken(address(usdc), true);
        rewards.setSettlement(address(settlement));

        address provider = makeAddr("invProvider");
        vm.deal(provider, 10 ether);
        vm.startPrank(provider);
        staking.stake{value: 5 ether}();
        registry.registerProvider(bytes32(uint256(99)), bytes32(uint256(88)), "1.2.3.4:51820", "SG", 13335, 7, 100);
        vm.stopPrank();

        handler = new EscrowInvariantHandler(escrow, settlement, rewards, usdc, provider, makeAddr("invPayer"), 0xA11CE);
        targetContract(address(handler));
    }

    function invariant_GlobalAndPerEscrowConservation() public view {
        uint256 expectedDvpn = escrow.totalLockedByToken(SafeTransferLib.NATIVE)
            - escrow.totalPaidOutByToken(SafeTransferLib.NATIVE) - escrow.totalRefundedByToken(SafeTransferLib.NATIVE);
        assertEq(address(escrow).balance, expectedDvpn, "DVPN conservation violated");

        uint256 expectedUsdc = escrow.totalLockedByToken(address(usdc)) - escrow.totalPaidOutByToken(address(usdc))
            - escrow.totalRefundedByToken(address(usdc));
        assertEq(usdc.balanceOf(address(escrow)), expectedUsdc, "USDC conservation violated");

        uint256 count = handler.escrowCount();
        for (uint256 i = 1; i <= count; i++) {
            EscrowVault.EscrowRecord memory rec = escrow.getEscrow(i);
            uint256 rem = escrow.remaining(i);
            assertEq(rec.amountWei, rec.claimedTotalWei + rec.refundedWei + rec.heldWei + rem, "Per-escrow sum mismatch");
            assertLe(rec.paidOutWei, rec.claimedTotalWei, "Paid out exceeds claimed");
        }
    }
}
