// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Pausable} from "../common/Pausable.sol";
import {ReentrancyGuard} from "../common/ReentrancyGuard.sol";
import {ProviderRegistry} from "../registry/ProviderRegistry.sol";
import {ProviderStaking} from "../registry/ProviderStaking.sol";
import {ISignatureGate} from "../account/ERC1271Adapter.sol";
import {EscrowVault} from "./EscrowVault.sol";
import {RewardsDistributor} from "./RewardsDistributor.sol";
import {Vouchers} from "./Vouchers.sol";

/**
 * @title Settlement
 * @notice Idempotent batch settlement (max 64 sessions/tx) supporting dual-rail DVPN & USDC,
 *         ERC-1271 (EOA / Safe / future Quill PQ Smart Account) signature verification,
 *         bounded dispute window, and pull-based fee distribution.
 */
contract Settlement is Pausable, ReentrancyGuard {
    uint256 public constant MAX_BATCH = 64;
    uint16 public constant PRICING_VERSION = 1;

    uint256 public constant BPS_DENOMINATOR = 10_000;
    uint256 public constant PROVIDER_BPS = 9_000; // 90%
    uint256 public constant TREASURY_BPS = 500; // 5% (+ rounding residue)
    uint256 public constant VALIDATOR_BPS = 300; // 3%
    uint256 public constant SECURITY_BPS = 200; // 2%

    uint64 public immutable disputeWindow;

    ProviderRegistry public immutable registry;
    ProviderStaking public immutable staking;
    EscrowVault public immutable escrow;
    RewardsDistributor public immutable rewards;
    ISignatureGate public immutable signatureGate;

    address public treasuryPool;
    address public validatorPool;
    address public securityPool;

    struct BatchItem {
        uint256 escrowId;
        bytes32 sessionId;
        uint256 amount;
    }

    struct BatchRecord {
        address provider;
        address token;
        bytes32 receiptsRoot;
        uint256 totalAmount;
        uint64 settledAt;
        bool disputed;
        bool disputeResolved;
        bool cancelled;
        bool finalized;
        bytes32 disputeRef;
    }

    mapping(bytes32 => BatchRecord) public batches;
    mapping(bytes32 => BatchItem[]) private _batchItems;
    mapping(bytes32 => mapping(address => bool)) public sessionSettled;
    mapping(bytes32 => mapping(address => uint64)) public highestNonce;

    event BatchSubmitted(
        bytes32 indexed batchId, address indexed provider, address indexed token, uint256 sessionCount, uint256 totalAmount
    );
    event SessionBooked(
        bytes32 indexed batchId,
        bytes32 indexed sessionId,
        address indexed provider,
        uint64 nonce,
        uint64 bytesUsed,
        uint256 amount
    );
    event BatchDisputed(bytes32 indexed batchId, address indexed challenger, bytes32 disputeRef);
    event BatchDisputeResolved(bytes32 indexed batchId, bool upholdFraud, uint256 slashedAmount);
    event BatchFinalized(
        bytes32 indexed batchId,
        address indexed provider,
        address indexed token,
        uint256 providerShare,
        uint256 treasuryShare,
        uint256 validatorShare,
        uint256 securityShare
    );

    error Settlement__ZeroAddress();
    error Settlement__DisputeWindowTooLong(uint64 window, uint64 maxUnbondDelay);
    error Settlement__ProviderNotEligible(address provider);
    error Settlement__InvalidBatchSize(uint256 size, uint256 max);
    error Settlement__BatchAlreadySubmitted(bytes32 batchId);
    error Settlement__ClaimProviderMismatch(address expected, address got);
    error Settlement__ClaimTokenMismatch(address expected, address got);
    error Settlement__ZeroClaimAmount();
    error Settlement__InvalidPricingVersion(uint16 got, uint16 expected);
    error Settlement__VoucherExpired(bytes32 sessionId, uint64 expiry, uint256 current);
    error Settlement__UnknownSession(bytes32 sessionId);
    error Settlement__SessionAlreadySettled(bytes32 sessionId, address provider);
    error Settlement__NonceNotIncreasing(bytes32 sessionId, uint64 got, uint64 last);
    error Settlement__InvalidSignature(bytes32 sessionId, address signer);
    error Settlement__UnknownBatch(bytes32 batchId);
    error Settlement__BatchNotDisputable(bytes32 batchId);
    error Settlement__UnauthorizedDispute(address caller);
    error Settlement__BatchNotDisputed(bytes32 batchId);
    error Settlement__BatchNotFinalizable(bytes32 batchId);
    error Settlement__DisputeWindowOpen(bytes32 batchId, uint64 closesAt);

    constructor(
        address initialOwner,
        address registry_,
        address staking_,
        address escrow_,
        address rewards_,
        address signatureGate_,
        address treasuryPool_,
        address validatorPool_,
        address securityPool_,
        uint64 disputeWindow_
    ) Pausable(initialOwner) {
        if (
            registry_ == address(0) || staking_ == address(0) || escrow_ == address(0) || rewards_ == address(0)
                || signatureGate_ == address(0) || treasuryPool_ == address(0) || validatorPool_ == address(0)
                || securityPool_ == address(0)
        ) {
            revert Settlement__ZeroAddress();
        }
        ProviderStaking s = ProviderStaking(staking_);
        if (disputeWindow_ > s.UNBOND_DELAY()) {
            revert Settlement__DisputeWindowTooLong(disputeWindow_, s.UNBOND_DELAY());
        }

        registry = ProviderRegistry(registry_);
        staking = s;
        escrow = EscrowVault(escrow_);
        rewards = RewardsDistributor(payable(rewards_));
        signatureGate = ISignatureGate(signatureGate_);
        treasuryPool = treasuryPool_;
        validatorPool = validatorPool_;
        securityPool = securityPool_;
        disputeWindow = disputeWindow_;
    }

    function domainSeparator() public view returns (bytes32) {
        return Vouchers.domainSeparator(address(this));
    }

    function voucherDigest(Vouchers.VoucherClaim calldata claim) external view returns (bytes32) {
        return Vouchers.digest(domainSeparator(), claim);
    }

    function submitBatch(Vouchers.VoucherClaim[] calldata claims, bytes32 receiptsRoot)
        external
        whenNotPaused
        nonReentrant
        returns (bytes32 batchId)
    {
        if (!registry.isRegisteredProvider(msg.sender)) {
            revert Settlement__ProviderNotEligible(msg.sender);
        }
        uint256 len = claims.length;
        if (len == 0 || len > MAX_BATCH) {
            revert Settlement__InvalidBatchSize(len, MAX_BATCH);
        }

        batchId = keccak256(abi.encode(msg.sender, receiptsRoot, claims));
        if (batches[batchId].settledAt != 0) {
            revert Settlement__BatchAlreadySubmitted(batchId);
        }

        address batchToken = claims[0].token;
        bytes32 domSep = domainSeparator();
        uint256 totalAmount = 0;

        for (uint256 i = 0; i < len; i++) {
            Vouchers.VoucherClaim calldata c = claims[i];
            if (c.provider != msg.sender) revert Settlement__ClaimProviderMismatch(msg.sender, c.provider);
            if (c.token != batchToken) revert Settlement__ClaimTokenMismatch(batchToken, c.token);
            if (c.cumulativeAmount == 0) revert Settlement__ZeroClaimAmount();
            if (c.pricingVersion != PRICING_VERSION) {
                revert Settlement__InvalidPricingVersion(c.pricingVersion, PRICING_VERSION);
            }
            if (c.expiry < block.timestamp) {
                revert Settlement__VoucherExpired(c.sessionId, c.expiry, block.timestamp);
            }
            if (sessionSettled[c.sessionId][msg.sender]) {
                revert Settlement__SessionAlreadySettled(c.sessionId, msg.sender);
            }
            uint64 lastNonce = highestNonce[c.sessionId][msg.sender];
            if (c.nonce <= lastNonce) {
                revert Settlement__NonceNotIncreasing(c.sessionId, c.nonce, lastNonce);
            }

            uint256 escrowId = escrow.escrowByCircuit(c.sessionId);
            if (escrowId == 0) revert Settlement__UnknownSession(c.sessionId);
            EscrowVault.EscrowRecord memory rec = escrow.getEscrow(escrowId);
            if (rec.token != batchToken) revert Settlement__ClaimTokenMismatch(rec.token, batchToken);

            bytes32 digest = Vouchers.digest(domSep, c);
            if (!signatureGate.isValidSignature(rec.sessionSigner, digest, c.signature)) {
                revert Settlement__InvalidSignature(c.sessionId, rec.sessionSigner);
            }

            sessionSettled[c.sessionId][msg.sender] = true;
            highestNonce[c.sessionId][msg.sender] = c.nonce;

            escrow.bookClaim(escrowId, msg.sender, c.cumulativeAmount, batchId);
            _batchItems[batchId].push(
                BatchItem({escrowId: escrowId, sessionId: c.sessionId, amount: c.cumulativeAmount})
            );
            totalAmount += c.cumulativeAmount;

            emit SessionBooked(batchId, c.sessionId, msg.sender, c.nonce, c.bytesUsed, c.cumulativeAmount);
        }

        batches[batchId] = BatchRecord({
            provider: msg.sender,
            token: batchToken,
            receiptsRoot: receiptsRoot,
            totalAmount: totalAmount,
            settledAt: uint64(block.timestamp),
            disputed: false,
            disputeResolved: false,
            cancelled: false,
            finalized: false,
            disputeRef: bytes32(0)
        });

        emit BatchSubmitted(batchId, msg.sender, batchToken, len, totalAmount);
    }

    /// @notice Either the protocol owner or any payer of a session in the batch can open a dispute during DISPUTE_WINDOW.
    function disputeBatch(bytes32 batchId, bytes32 disputeRef) external nonReentrant {
        BatchRecord storage b = batches[batchId];
        if (b.settledAt == 0) revert Settlement__UnknownBatch(batchId);
        if (
            b.finalized || b.cancelled || b.disputed || b.disputeResolved
                || block.timestamp >= b.settledAt + disputeWindow
        ) {
            revert Settlement__BatchNotDisputable(batchId);
        }

        BatchItem[] storage items = _batchItems[batchId];
        bool authorized = (msg.sender == owner);
        if (!authorized) {
            for (uint256 i = 0; i < items.length; i++) {
                if (escrow.getEscrow(items[i].escrowId).payer == msg.sender) {
                    authorized = true;
                    break;
                }
            }
        }
        if (!authorized) revert Settlement__UnauthorizedDispute(msg.sender);

        b.disputed = true;
        b.disputeRef = disputeRef;
        for (uint256 i = 0; i < items.length; i++) {
            escrow.holdDispute(items[i].escrowId, items[i].amount, disputeRef);
        }
        emit BatchDisputed(batchId, msg.sender, disputeRef);
    }

    function resolveDispute(bytes32 batchId, bool upholdFraud, uint256 slashAmount)
        external
        onlyOwner
        nonReentrant
    {
        BatchRecord storage b = batches[batchId];
        if (b.settledAt == 0) revert Settlement__UnknownBatch(batchId);
        if (!b.disputed || b.finalized || b.cancelled) revert Settlement__BatchNotDisputed(batchId);

        BatchItem[] storage items = _batchItems[batchId];
        for (uint256 i = 0; i < items.length; i++) {
            escrow.resolveDisputeHold(items[i].escrowId, items[i].amount, upholdFraud, b.disputeRef);
        }

        uint256 slashed = 0;
        b.disputed = false;
        b.disputeResolved = true;
        if (upholdFraud) {
            b.cancelled = true;
            if (slashAmount > 0) {
                slashed = staking.slash(b.provider, slashAmount, b.disputeRef);
            }
        }
        emit BatchDisputeResolved(batchId, upholdFraud, slashed);
    }

    function finalizeBatch(bytes32 batchId) external nonReentrant {
        BatchRecord storage b = batches[batchId];
        if (b.settledAt == 0) revert Settlement__UnknownBatch(batchId);
        if (b.finalized || b.cancelled || b.disputed) revert Settlement__BatchNotFinalizable(batchId);

        uint64 closesAt = b.settledAt + disputeWindow;
        if (block.timestamp < closesAt) revert Settlement__DisputeWindowOpen(batchId, closesAt);

        b.finalized = true;

        BatchItem[] storage items = _batchItems[batchId];
        for (uint256 i = 0; i < items.length; i++) {
            escrow.payoutClaim(items[i].escrowId, items[i].amount, batchId);
        }

        uint256 total = b.totalAmount;
        uint256 providerShare = (total * PROVIDER_BPS) / BPS_DENOMINATOR;
        uint256 validatorShare = (total * VALIDATOR_BPS) / BPS_DENOMINATOR;
        uint256 securityShare = (total * SECURITY_BPS) / BPS_DENOMINATOR;
        // Deterministic rounding residue goes to treasury so sum == total exactly.
        uint256 treasuryShare = total - providerShare - validatorShare - securityShare;

        rewards.credit(b.provider, b.token, providerShare, batchId);
        rewards.credit(treasuryPool, b.token, treasuryShare, batchId);
        rewards.credit(validatorPool, b.token, validatorShare, batchId);
        rewards.credit(securityPool, b.token, securityShare, batchId);

        emit BatchFinalized(batchId, b.provider, b.token, providerShare, treasuryShare, validatorShare, securityShare);
    }

    function getBatchItems(bytes32 batchId) external view returns (BatchItem[] memory) {
        return _batchItems[batchId];
    }
}
