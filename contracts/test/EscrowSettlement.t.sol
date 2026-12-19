// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ERC1271Adapter, IERC1271} from "../src/account/ERC1271Adapter.sol";
import {ProviderStaking} from "../src/registry/ProviderStaking.sol";
import {ProviderRegistry} from "../src/registry/ProviderRegistry.sol";
import {EscrowVault} from "../src/payments/EscrowVault.sol";
import {RewardsDistributor} from "../src/payments/RewardsDistributor.sol";
import {Settlement} from "../src/payments/Settlement.sol";
import {Vouchers} from "../src/payments/Vouchers.sol";
import {MockUSDC} from "../src/mocks/MockUSDC.sol";
import {SafeTransferLib} from "../src/common/SafeTransferLib.sol";

/// @notice Simulates a Safe / future Avalanche Quill ML-DSA Smart Account implementing ERC-1271.
contract MockERC1271SmartAccount is IERC1271 {
    bytes32 public immutable authorizedSecretHash;

    constructor(bytes memory secret) {
        authorizedSecretHash = keccak256(secret);
    }

    function isValidSignature(bytes32 hash, bytes memory signature) external view override returns (bytes4) {
        // Simulates smart-account verification binding digest + authorized credential.
        if (signature.length < 32) return 0xffffffff;
        bytes32 expected = keccak256(abi.encodePacked(hash, authorizedSecretHash));
        bytes32 got;
        assembly {
            got := mload(add(signature, 32))
        }
        return got == expected ? bytes4(0x1626ba7e) : bytes4(0xffffffff);
    }
}

contract EscrowSettlementTest is Test {
    ERC1271Adapter internal adapter;
    ProviderStaking internal staking;
    ProviderRegistry internal registry;
    EscrowVault internal escrow;
    RewardsDistributor internal rewards;
    Settlement internal settlement;
    MockUSDC internal usdc;

    address internal treasury = makeAddr("treasury");
    address internal validatorPool = makeAddr("validatorPool");
    address internal securityPool = makeAddr("securityPool");

    address internal pEntry = makeAddr("pEntry");
    address internal pMiddle = makeAddr("pMiddle");
    address internal pExit = makeAddr("pExit");

    address internal payer = makeAddr("payer");
    uint256 internal signerKey = 0xBEEF1234;
    address internal sessionSigner;

    uint64 internal constant DISPUTE_WINDOW = 3 days;

    function setUp() public {
        sessionSigner = vm.addr(signerKey);

        usdc = new MockUSDC();
        adapter = new ERC1271Adapter();
        staking = new ProviderStaking(address(this), 10 ether, treasury);
        registry = new ProviderRegistry(address(this), address(staking));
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
            validatorPool,
            securityPool,
            DISPUTE_WINDOW
        );

        staking.setSettlement(address(settlement));
        escrow.setSettlement(address(settlement));
        escrow.setRewardsDistributor(address(rewards));
        escrow.setSupportedToken(address(usdc), true);
        rewards.setSettlement(address(settlement));

        // Fund & register 3 providers (Entry, Middle, Exit)
        _setupProvider(pEntry, bytes32(uint256(1)), "10.0.0.1:51820", "SG", 13335, 1);
        _setupProvider(pMiddle, bytes32(uint256(2)), "10.0.0.2:51820", "CH", 24940, 2);
        _setupProvider(pExit, bytes32(uint256(3)), "10.0.0.3:51820", "JP", 2516, 4);

        vm.deal(payer, 100 ether);
        usdc.mint(payer, 10_000 * 1e6);
    }

    function _setupProvider(
        address op,
        bytes32 wgKey,
        string memory ep,
        bytes2 cc,
        uint32 asn,
        uint8 roleMask
    ) internal {
        vm.deal(op, 50 ether);
        vm.startPrank(op);
        staking.stake{value: 20 ether}();
        registry.registerProvider(wgKey, keccak256(abi.encodePacked("pq-", op)), ep, cc, asn, roleMask, 250);
        registry.setTokenPricing(SafeTransferLib.NATIVE, 0.05 ether, 0.1 ether, true);
        registry.setTokenPricing(address(usdc), 100_000, 250_000, true); // $0.10/GB, $0.25 min
        vm.stopPrank();
    }

    function _signVoucher(Vouchers.VoucherClaim memory c, uint256 privKey)
        internal
        view
        returns (Vouchers.VoucherClaim memory)
    {
        bytes32 digest = settlement.voucherDigest(c);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privKey, digest);
        c.signature = abi.encodePacked(r, s, v);
        return c;
    }

    function test_NativeDVPN_1Hop_BatchSettleFinalizeAndRefund() public {
        bytes32 circuit = keccak256("circuit-dvpn-1");
        address[] memory hops = new address[](1);
        hops[0] = pExit;
        uint256[] memory caps = new uint256[](1);
        caps[0] = 1 ether;

        vm.prank(payer);
        uint256 escrowId = escrow.lockEscrow{value: 1 ether}(
            circuit, keccak256("quote-1"), SafeTransferLib.NATIVE, sessionSigner, hops, caps, 1 hours
        );

        Vouchers.VoucherClaim[] memory claims = new Vouchers.VoucherClaim[](1);
        claims[0] = _signVoucher(
            Vouchers.VoucherClaim({
                sessionId: circuit,
                provider: pExit,
                token: SafeTransferLib.NATIVE,
                nonce: 3,
                bytesUsed: 500_000_000,
                cumulativeAmount: 0.4 ether,
                expiry: uint64(block.timestamp + 30 minutes),
                pricingVersion: 1,
                signature: ""
            }),
            signerKey
        );

        vm.prank(pExit);
        bytes32 batchId = settlement.submitBatch(claims, keccak256("root-1"));

        // Replay must revert (idempotent)
        vm.prank(pExit);
        vm.expectRevert(abi.encodeWithSelector(Settlement.Settlement__BatchAlreadySubmitted.selector, batchId));
        settlement.submitBatch(claims, keccak256("root-1"));

        // Finalize before dispute window reverts
        vm.expectRevert();
        settlement.finalizeBatch(batchId);

        // Advance past expiry -> refund unused 0.6 DVPN works even before finalize
        vm.warp(block.timestamp + 1 hours + 1);
        uint256 payerBefore = payer.balance;
        escrow.refund(escrowId);
        assertEq(payer.balance - payerBefore, 0.6 ether);

        // Advance past dispute window -> finalize moves 0.4 DVPN to RewardsDistributor
        vm.warp(block.timestamp + DISPUTE_WINDOW);
        settlement.finalizeBatch(batchId);

        assertEq(rewards.claimable(pExit, SafeTransferLib.NATIVE), 0.36 ether); // 90%
        assertEq(rewards.claimable(treasury, SafeTransferLib.NATIVE), 0.02 ether); // 5%
        assertEq(rewards.claimable(validatorPool, SafeTransferLib.NATIVE), 0.012 ether); // 3%
        assertEq(rewards.claimable(securityPool, SafeTransferLib.NATIVE), 0.008 ether); // 2%

        uint256 exitBefore = pExit.balance;
        vm.prank(pExit);
        rewards.claimRewards(SafeTransferLib.NATIVE);
        assertEq(pExit.balance - exitBefore, 0.36 ether);
        assertEq(address(escrow).balance, 0);
    }

    function test_USDC_3Hop_MultiProviderIndependentCapsAndBatch() public {
        bytes32 circuit = keccak256("circuit-usdc-3hop");
        address[] memory hops = new address[](3);
        hops[0] = pEntry;
        hops[1] = pMiddle;
        hops[2] = pExit;

        // Per-hop caps in 6-decimal USDC: Entry $0.20, Middle $0.25, Exit $0.55 => Total $1.00
        uint256[] memory caps = new uint256[](3);
        caps[0] = 200_000;
        caps[1] = 250_000;
        caps[2] = 550_000;

        vm.startPrank(payer);
        usdc.approve(address(escrow), 1_000_000);
        uint256 escrowId = escrow.lockEscrow(
            circuit, keccak256("quote-usdc-3hop"), address(usdc), sessionSigner, hops, caps, 2 hours
        );
        vm.stopPrank();

        assertEq(usdc.balanceOf(address(escrow)), 1_000_000);

        // Exit tries to overclaim above its hopCap (550_000) -> must revert
        Vouchers.VoucherClaim[] memory badClaims = new Vouchers.VoucherClaim[](1);
        badClaims[0] = _signVoucher(
            Vouchers.VoucherClaim({
                sessionId: circuit,
                provider: pExit,
                token: address(usdc),
                nonce: 1,
                bytesUsed: 1_000_000_000,
                cumulativeAmount: 600_000,
                expiry: uint64(block.timestamp + 1 hours),
                pricingVersion: 1,
                signature: ""
            }),
            signerKey
        );
        vm.prank(pExit);
        vm.expectRevert(
            abi.encodeWithSelector(EscrowVault.Escrow__ExceedsHopCap.selector, escrowId, pExit, 600_000, 550_000)
        );
        settlement.submitBatch(badClaims, keccak256("bad"));

        // Each of the 3 hops settles its own signed voucher in USDC
        bytes32 bEntry = _settleSingle(pEntry, circuit, address(usdc), 1, 100_000);
        bytes32 bMiddle = _settleSingle(pMiddle, circuit, address(usdc), 1, 150_000);
        bytes32 bExit = _settleSingle(pExit, circuit, address(usdc), 1, 400_000);

        // Unused USDC = 1_000_000 - (100_000 + 150_000 + 400_000) = 350_000 ($0.35)
        vm.warp(block.timestamp + DISPUTE_WINDOW + 1);
        settlement.finalizeBatch(bEntry);
        settlement.finalizeBatch(bMiddle);
        settlement.finalizeBatch(bExit);

        uint256 payerUsdcBefore = usdc.balanceOf(payer);
        escrow.refund(escrowId);
        assertEq(usdc.balanceOf(payer) - payerUsdcBefore, 350_000);

        // Providers pull USDC rewards
        vm.prank(pExit);
        rewards.claimRewards(address(usdc));
        assertEq(usdc.balanceOf(pExit), 360_000); // 90% of 400_000

        vm.prank(pEntry);
        rewards.claimRewards(address(usdc));
        assertEq(usdc.balanceOf(pEntry), 90_000);

        vm.prank(pMiddle);
        rewards.claimRewards(address(usdc));
        assertEq(usdc.balanceOf(pMiddle), 135_000);

        assertEq(usdc.balanceOf(address(escrow)), 0);
    }

    function test_ERC1271_QuillReadySmartAccount_USDC() public {
        bytes memory secret = "quill-mldsa-test-secret";
        MockERC1271SmartAccount smartAcct = new MockERC1271SmartAccount(secret);
        assertEq(uint256(adapter.walletTier(address(smartAcct))), uint256(ERC1271Adapter.WalletTier.SMART_ACCOUNT_ERC1271));
        assertEq(uint256(adapter.walletTier(sessionSigner)), uint256(ERC1271Adapter.WalletTier.CLASSICAL_EOA));

        bytes32 circuit = keccak256("circuit-quill-1271");
        address[] memory hops = new address[](1);
        hops[0] = pExit;
        uint256[] memory caps = new uint256[](1);
        caps[0] = 500_000;

        vm.startPrank(payer);
        usdc.approve(address(escrow), 500_000);
        escrow.lockEscrow(circuit, keccak256("q-1271"), address(usdc), address(smartAcct), hops, caps, 1 hours);
        vm.stopPrank();

        Vouchers.VoucherClaim[] memory claims = new Vouchers.VoucherClaim[](1);
        claims[0] = Vouchers.VoucherClaim({
            sessionId: circuit,
            provider: pExit,
            token: address(usdc),
            nonce: 1,
            bytesUsed: 250_000_000,
            cumulativeAmount: 300_000,
            expiry: uint64(block.timestamp + 30 minutes),
            pricingVersion: 1,
            signature: ""
        });
        bytes32 digest = settlement.voucherDigest(claims[0]);
        claims[0].signature = abi.encodePacked(keccak256(abi.encodePacked(digest, keccak256(secret))));

        vm.prank(pExit);
        bytes32 batchId = settlement.submitBatch(claims, keccak256("root-1271"));
        vm.warp(block.timestamp + DISPUTE_WINDOW + 1);
        settlement.finalizeBatch(batchId);
        assertEq(rewards.claimable(pExit, address(usdc)), 270_000);
    }

    function test_NonPausablePermissionlessRefund() public {
        bytes32 circuit = keccak256("circuit-paused-refund");
        address[] memory hops = new address[](1);
        hops[0] = pExit;
        uint256[] memory caps = new uint256[](1);
        caps[0] = 2 ether;

        vm.prank(payer);
        uint256 escrowId = escrow.lockEscrow{value: 2 ether}(
            circuit, keccak256("q-pause"), SafeTransferLib.NATIVE, sessionSigner, hops, caps, 1 hours
        );

        // Admin pauses EscrowVault
        escrow.pause();
        assertTrue(escrow.paused());

        // New locks are blocked while paused
        vm.prank(payer);
        vm.expectRevert();
        escrow.lockEscrow{value: 2 ether}(
            keccak256("blocked"), keccak256("q2"), SafeTransferLib.NATIVE, sessionSigner, hops, caps, 1 hours
        );

        // After expiry, ANY third party can still refund while paused -> goes directly to payer
        vm.warp(block.timestamp + 1 hours + 1);
        uint256 payerBefore = payer.balance;
        vm.prank(makeAddr("randomWatcher"));
        uint256 refunded = escrow.refund(escrowId);
        assertEq(refunded, 2 ether);
        assertEq(payer.balance - payerBefore, 2 ether);
    }

    function test_DisputeUpheldCancelsBatchSlashesAndRefundsPayer() public {
        bytes32 circuit = keccak256("circuit-fraud");
        address[] memory hops = new address[](1);
        hops[0] = pExit;
        uint256[] memory caps = new uint256[](1);
        caps[0] = 1_000_000;

        vm.startPrank(payer);
        usdc.approve(address(escrow), 1_000_000);
        uint256 escrowId = escrow.lockEscrow(
            circuit, keccak256("q-fraud"), address(usdc), sessionSigner, hops, caps, 1 hours
        );
        vm.stopPrank();

        bytes32 batchId = _settleSingle(pExit, circuit, address(usdc), 1, 800_000);

        // Payer opens dispute inside dispute window
        vm.prank(payer);
        settlement.disputeBatch(batchId, keccak256("fraud-proof-1"));

        // Owner upholds fraud and slashes 5 DVPN from provider stake
        uint256 treasuryBefore = treasury.balance;
        settlement.resolveDispute(batchId, true, 5 ether);
        assertEq(treasury.balance - treasuryBefore, 5 ether);

        // Provider cannot finalize cancelled batch
        vm.warp(block.timestamp + DISPUTE_WINDOW + 1);
        vm.expectRevert(abi.encodeWithSelector(Settlement.Settlement__BatchNotFinalizable.selector, batchId));
        settlement.finalizeBatch(batchId);

        // Full 100% USDC escrow (1_000_000) is refundable back to payer
        uint256 payerUsdcBefore = usdc.balanceOf(payer);
        escrow.refund(escrowId);
        assertEq(usdc.balanceOf(payer) - payerUsdcBefore, 1_000_000);
    }

    function test_PausedOrUnbondingProviderCanStillSettleServedSession() public {
        bytes32 circuit = keccak256("circuit-unbonding-settle");
        address[] memory hops = new address[](1);
        hops[0] = pExit;
        uint256[] memory caps = new uint256[](1);
        caps[0] = 1 ether;

        vm.prank(payer);
        escrow.lockEscrow{value: 1 ether}(
            circuit, keccak256("q-unbond"), SafeTransferLib.NATIVE, sessionSigner, hops, caps, 2 hours
        );

        // Operator pauses new sessions and begins unbonding before submitting batch
        vm.startPrank(pExit);
        registry.setActive(false);
        staking.requestUnstake(20 ether);
        vm.stopPrank();
        assertFalse(registry.isEligibleProvider(pExit));

        // Settlement of already-served session MUST still succeed
        bytes32 batchId = _settleSingle(pExit, circuit, SafeTransferLib.NATIVE, 1, 0.5 ether);
        vm.warp(block.timestamp + DISPUTE_WINDOW + 1);
        settlement.finalizeBatch(batchId);
        assertEq(rewards.claimable(pExit, SafeTransferLib.NATIVE), 0.45 ether);
    }

    function test_CannotReDisputeAfterGovernanceRejectsDispute() public {
        bytes32 circuit = keccak256("circuit-grief-dispute");
        address[] memory hops = new address[](1);
        hops[0] = pExit;
        uint256[] memory caps = new uint256[](1);
        caps[0] = 1 ether;

        vm.prank(payer);
        escrow.lockEscrow{value: 1 ether}(
            circuit, keccak256("q-grief"), SafeTransferLib.NATIVE, sessionSigner, hops, caps, 2 hours
        );

        bytes32 batchId = _settleSingle(pExit, circuit, SafeTransferLib.NATIVE, 1, 0.5 ether);

        vm.prank(payer);
        settlement.disputeBatch(batchId, keccak256("false-dispute"));

        // Governance rejects dispute while still inside DISPUTE_WINDOW
        settlement.resolveDispute(batchId, false, 0);

        // Payer cannot re-dispute the already-resolved batch
        vm.prank(payer);
        vm.expectRevert(abi.encodeWithSelector(Settlement.Settlement__BatchNotDisputable.selector, batchId));
        settlement.disputeBatch(batchId, keccak256("grief-loop"));

        // Batch finalizes cleanly once window closes
        vm.warp(block.timestamp + DISPUTE_WINDOW + 1);
        settlement.finalizeBatch(batchId);
        assertEq(rewards.claimable(pExit, SafeTransferLib.NATIVE), 0.45 ether);
    }

    function _settleSingle(address provider, bytes32 circuit, address token, uint64 nonce, uint256 amount)
        internal
        returns (bytes32)
    {
        Vouchers.VoucherClaim[] memory claims = new Vouchers.VoucherClaim[](1);
        claims[0] = _signVoucher(
            Vouchers.VoucherClaim({
                sessionId: circuit,
                provider: provider,
                token: token,
                nonce: nonce,
                bytesUsed: 100_000_000,
                cumulativeAmount: amount,
                expiry: uint64(block.timestamp + 1 hours),
                pricingVersion: 1,
                signature: ""
            }),
            signerKey
        );
        vm.prank(provider);
        return settlement.submitBatch(claims, keccak256(abi.encodePacked(provider, circuit, nonce)));
    }
}
