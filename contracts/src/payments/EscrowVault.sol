// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Pausable} from "../common/Pausable.sol";
import {ReentrancyGuard} from "../common/ReentrancyGuard.sol";
import {SafeTransferLib} from "../common/SafeTransferLib.sol";

/**
 * @title EscrowVault
 * @notice Dual-rail (native DVPN + ERC-20 ICTT USDC) session escrow custody vault.
 * @dev Security invariants:
 *      1. Per-escrow conservation:
 *         amountWei == claimedTotalWei + refundedWei + heldWei + remaining(escrowId)
 *      2. Global per-token conservation:
 *         vaultBalance(token) >= totalLockedByToken[token] - totalPaidOutByToken[token] - totalRefundedByToken[token]
 *      3. Permissionless & NON-PAUSABLE refund():
 *         After expiresAt, anyone can return unclaimed remaining funds to the exact payer.
 *         Neither admin pause nor hostile providers can strand client funds.
 */
contract EscrowVault is Pausable, ReentrancyGuard {
    uint64 public constant MIN_DURATION = 5 minutes;
    uint64 public constant MAX_DURATION = 30 days;
    uint8 public constant MAX_HOPS = 3;

    enum EscrowState {
        None,
        Locked,
        Active,
        Settled,
        Refunded,
        DisputeHold
    }

    struct EscrowRecord {
        EscrowState state;
        bool exists;
        address payer;
        address sessionSigner;
        address token;
        bytes32 circuitHash;
        bytes32 quoteHash;
        uint256 amountWei;
        uint256 claimedTotalWei;
        uint256 paidOutWei;
        uint256 refundedWei;
        uint256 heldWei;
        uint64 lockedAt;
        uint64 expiresAt;
    }

    address public settlement;
    address public rewardsDistributor;
    uint256 public nextEscrowId = 1;

    mapping(address => bool) public supportedToken;
    mapping(uint256 => EscrowRecord) public escrows;
    mapping(bytes32 => uint256) public escrowByCircuit;
    mapping(uint256 => address[]) private _escrowProviders;
    mapping(uint256 => mapping(address => uint256)) public hopCap;

    mapping(address => uint256) public totalLockedByToken;
    mapping(address => uint256) public totalPaidOutByToken;
    mapping(address => uint256) public totalRefundedByToken;

    event TokenSupportChanged(address indexed token, bool supported);
    event SettlementWired(address indexed settlement);
    event RewardsDistributorWired(address indexed distributor);
    event EscrowLocked(
        uint256 indexed escrowId,
        address indexed payer,
        address indexed token,
        address sessionSigner,
        bytes32 circuitHash,
        bytes32 quoteHash,
        uint256 amountWei,
        uint64 expiresAt
    );
    event EscrowClaimBooked(uint256 indexed escrowId, address indexed provider, bytes32 indexed batchId, uint256 amount);
    event EscrowPaidOut(uint256 indexed escrowId, bytes32 indexed batchId, uint256 amount, address indexed distributor);
    event EscrowDisputeHeld(uint256 indexed escrowId, bytes32 indexed disputeRef, uint256 amount);
    event EscrowDisputeResolved(
        uint256 indexed escrowId, bytes32 indexed disputeRef, uint256 amount, bool upholdFraud
    );
    event EscrowRefunded(uint256 indexed escrowId, address indexed payer, address indexed token, uint256 amount);

    error Escrow__ZeroAddress();
    error Escrow__UnsupportedToken(address token);
    error Escrow__InvalidHops();
    error Escrow__DuplicateOrZeroProvider(address provider);
    error Escrow__ZeroHopAmount();
    error Escrow__InvalidDuration(uint64 durationSec);
    error Escrow__InvalidMsgValue(uint256 expected, uint256 got);
    error Escrow__CircuitAlreadyFunded(bytes32 circuitHash);
    error Escrow__UnknownEscrow(uint256 escrowId);
    error Escrow__NotSettlement(address caller);
    error Escrow__AlreadyWired();
    error Escrow__ExceedsHopCap(uint256 escrowId, address provider, uint256 requested, uint256 cap);
    error Escrow__InsufficientRemaining(uint256 escrowId, uint256 requested, uint256 available);
    error Escrow__InvalidHoldAmount(uint256 escrowId, uint256 requested, uint256 available);
    error Escrow__InvalidPayoutAmount(uint256 escrowId, uint256 requested, uint256 pending);
    error Escrow__RefundNotYetEligible(uint256 escrowId, uint64 expiresAt, uint256 current);
    error Escrow__NothingToRefund(uint256 escrowId);

    constructor(address initialOwner) Pausable(initialOwner) {
        supportedToken[SafeTransferLib.NATIVE] = true;
        emit TokenSupportChanged(SafeTransferLib.NATIVE, true);
    }

    modifier onlySettlement() {
        if (msg.sender != settlement) revert Escrow__NotSettlement(msg.sender);
        _;
    }

    function setSupportedToken(address token, bool enabled) external onlyOwner {
        supportedToken[token] = enabled;
        emit TokenSupportChanged(token, enabled);
    }

    function setSettlement(address settlement_) external onlyOwner {
        if (settlement_ == address(0)) revert Escrow__ZeroAddress();
        if (settlement != address(0)) revert Escrow__AlreadyWired();
        settlement = settlement_;
        emit SettlementWired(settlement_);
    }

    function setRewardsDistributor(address distributor_) external onlyOwner {
        if (distributor_ == address(0)) revert Escrow__ZeroAddress();
        if (rewardsDistributor != address(0)) revert Escrow__AlreadyWired();
        rewardsDistributor = distributor_;
        emit RewardsDistributorWired(distributor_);
    }

    function lockEscrow(
        bytes32 circuitHash,
        bytes32 quoteHash,
        address token,
        address sessionSigner,
        address[] calldata providers,
        uint256[] calldata hopMaxAmounts,
        uint64 durationSec
    ) external payable whenNotPaused nonReentrant returns (uint256 escrowId) {
        if (!supportedToken[token]) revert Escrow__UnsupportedToken(token);
        if (sessionSigner == address(0)) revert Escrow__ZeroAddress();
        if (circuitHash == bytes32(0) || escrowByCircuit[circuitHash] != 0) {
            revert Escrow__CircuitAlreadyFunded(circuitHash);
        }
        if (durationSec < MIN_DURATION || durationSec > MAX_DURATION) {
            revert Escrow__InvalidDuration(durationSec);
        }
        uint256 hopCount = providers.length;
        if (hopCount == 0 || hopCount > MAX_HOPS || hopCount != hopMaxAmounts.length) {
            revert Escrow__InvalidHops();
        }

        escrowId = nextEscrowId++;
        uint256 totalAmount = 0;
        for (uint256 i = 0; i < hopCount; i++) {
            address p = providers[i];
            uint256 cap = hopMaxAmounts[i];
            if (p == address(0) || hopCap[escrowId][p] != 0) {
                revert Escrow__DuplicateOrZeroProvider(p);
            }
            if (cap == 0) revert Escrow__ZeroHopAmount();
            hopCap[escrowId][p] = cap;
            _escrowProviders[escrowId].push(p);
            totalAmount += cap;
        }

        if (token == SafeTransferLib.NATIVE) {
            if (msg.value != totalAmount) revert Escrow__InvalidMsgValue(totalAmount, msg.value);
        } else {
            if (msg.value != 0) revert Escrow__InvalidMsgValue(0, msg.value);
            SafeTransferLib.safeTransferFrom(token, msg.sender, address(this), totalAmount);
        }

        uint64 nowTs = uint64(block.timestamp);
        uint64 expiresAt = nowTs + durationSec;

        escrows[escrowId] = EscrowRecord({
            state: EscrowState.Locked,
            exists: true,
            payer: msg.sender,
            sessionSigner: sessionSigner,
            token: token,
            circuitHash: circuitHash,
            quoteHash: quoteHash,
            amountWei: totalAmount,
            claimedTotalWei: 0,
            paidOutWei: 0,
            refundedWei: 0,
            heldWei: 0,
            lockedAt: nowTs,
            expiresAt: expiresAt
        });
        escrowByCircuit[circuitHash] = escrowId;
        totalLockedByToken[token] += totalAmount;

        emit EscrowLocked(escrowId, msg.sender, token, sessionSigner, circuitHash, quoteHash, totalAmount, expiresAt);
    }

    function bookClaim(uint256 escrowId, address provider, uint256 amount, bytes32 batchId) external onlySettlement {
        EscrowRecord storage rec = escrows[escrowId];
        if (!rec.exists) revert Escrow__UnknownEscrow(escrowId);

        uint256 cap = hopCap[escrowId][provider];
        if (cap == 0 || amount > cap) revert Escrow__ExceedsHopCap(escrowId, provider, amount, cap);

        uint256 rem = remaining(escrowId);
        if (amount > rem) revert Escrow__InsufficientRemaining(escrowId, amount, rem);

        rec.claimedTotalWei += amount;
        if (rec.state == EscrowState.Locked) {
            rec.state = EscrowState.Active;
        }
        emit EscrowClaimBooked(escrowId, provider, batchId, amount);
    }

    function holdDispute(uint256 escrowId, uint256 amount, bytes32 disputeRef) external onlySettlement {
        EscrowRecord storage rec = escrows[escrowId];
        if (!rec.exists) revert Escrow__UnknownEscrow(escrowId);
        uint256 unpaidClaimed = rec.claimedTotalWei - rec.paidOutWei;
        if (amount == 0 || amount > unpaidClaimed) {
            revert Escrow__InvalidHoldAmount(escrowId, amount, unpaidClaimed);
        }
        rec.claimedTotalWei -= amount;
        rec.heldWei += amount;
        rec.state = EscrowState.DisputeHold;
        emit EscrowDisputeHeld(escrowId, disputeRef, amount);
    }

    function resolveDisputeHold(uint256 escrowId, uint256 amount, bool upholdFraud, bytes32 disputeRef)
        external
        onlySettlement
    {
        EscrowRecord storage rec = escrows[escrowId];
        if (!rec.exists) revert Escrow__UnknownEscrow(escrowId);
        if (amount == 0 || amount > rec.heldWei) {
            revert Escrow__InvalidHoldAmount(escrowId, amount, rec.heldWei);
        }
        rec.heldWei -= amount;
        if (!upholdFraud) {
            rec.claimedTotalWei += amount;
        }
        if (rec.heldWei == 0) {
            rec.state = EscrowState.Active;
        }
        emit EscrowDisputeResolved(escrowId, disputeRef, amount, upholdFraud);
    }

    function payoutClaim(uint256 escrowId, uint256 amount, bytes32 batchId) external onlySettlement nonReentrant {
        EscrowRecord storage rec = escrows[escrowId];
        if (!rec.exists) revert Escrow__UnknownEscrow(escrowId);
        uint256 pending = rec.claimedTotalWei - rec.paidOutWei;
        if (amount == 0 || amount > pending) {
            revert Escrow__InvalidPayoutAmount(escrowId, amount, pending);
        }

        rec.paidOutWei += amount;
        totalPaidOutByToken[rec.token] += amount;

        if (rec.paidOutWei == rec.claimedTotalWei && rec.heldWei == 0 && remaining(escrowId) == 0) {
            rec.state = EscrowState.Settled;
        }

        SafeTransferLib.safeTransfer(rec.token, rewardsDistributor, amount);
        emit EscrowPaidOut(escrowId, batchId, amount, rewardsDistributor);
    }

    /// @notice PERMISSIONLESS & DELIBERATELY NON-PAUSABLE refund of unused escrow remainder.
    function refund(uint256 escrowId) external nonReentrant returns (uint256 amount) {
        EscrowRecord storage rec = escrows[escrowId];
        if (!rec.exists) revert Escrow__UnknownEscrow(escrowId);
        if (block.timestamp < rec.expiresAt) {
            revert Escrow__RefundNotYetEligible(escrowId, rec.expiresAt, block.timestamp);
        }

        amount = remaining(escrowId);
        if (amount == 0) revert Escrow__NothingToRefund(escrowId);

        rec.refundedWei += amount;
        totalRefundedByToken[rec.token] += amount;

        if (rec.claimedTotalWei == 0 && rec.heldWei == 0) {
            rec.state = EscrowState.Refunded;
        } else if (rec.paidOutWei == rec.claimedTotalWei && rec.heldWei == 0) {
            rec.state = EscrowState.Settled;
        }

        SafeTransferLib.safeTransfer(rec.token, rec.payer, amount);
        emit EscrowRefunded(escrowId, rec.payer, rec.token, amount);
    }

    function remaining(uint256 escrowId) public view returns (uint256) {
        EscrowRecord storage rec = escrows[escrowId];
        return rec.amountWei - rec.claimedTotalWei - rec.refundedWei - rec.heldWei;
    }

    function getEscrow(uint256 escrowId) external view returns (EscrowRecord memory) {
        return escrows[escrowId];
    }

    function getEscrowProviders(uint256 escrowId) external view returns (address[] memory) {
        return _escrowProviders[escrowId];
    }
}
