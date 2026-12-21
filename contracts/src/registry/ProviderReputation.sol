// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Ownable2Step} from "../common/Ownable2Step.sol";

/**
 * @title ProviderReputation
 * @notice Quorum-attested provider reliability registry. Authorized attestors submit
 *         signed-probe metrics per provider/epoch; once quorum is reached the aggregate
 *         score (basis points 0..10000) is stored on-chain.
 * @dev MVP for verifiable probe reputation. Attestors are owner-managed in this version;
 *      stake-weighted/decentralized attestor election (VRF) is a future upgrade.
 */
contract ProviderReputation is Ownable2Step {
    struct Reputation {
        uint64 scoreBps; // 0..10000 (10000 = 100%)
        uint32 avgLatencyMs;
        uint32 successBps; // 0..10000
        uint64 updatedAt;
        uint64 epoch;
    }

    struct EpochAggregate {
        uint64 sumLatencyMs;
        uint64 sumSuccessBps;
        uint64 sumProbeCount;
        uint32 reports;
    }

    uint8 public quorum;
    mapping(address => bool) public isAttestor;
    mapping(address => Reputation) public reputations;
    mapping(address => mapping(uint64 => EpochAggregate)) private _aggregates;
    mapping(address => mapping(uint64 => mapping(address => bool))) public reported;
    mapping(address => mapping(uint64 => bool)) public finalizedEpoch;

    event AttestorUpdated(address indexed attestor, bool enabled);
    event QuorumUpdated(uint8 quorum);
    event ReportSubmitted(
        address indexed provider,
        uint64 indexed epoch,
        address indexed attestor,
        uint32 latencyMsAvg,
        uint32 successBps,
        uint32 probeCount
    );
    event ReputationUpdated(
        address indexed provider,
        uint64 indexed epoch,
        uint64 scoreBps,
        uint32 avgLatencyMs,
        uint32 successBps,
        uint64 updatedAt
    );

    error Reputation__ZeroAddress();
    error Reputation__InvalidQuorum();
    error Reputation__InvalidMetric();
    error Reputation__NotAttestor(address caller);
    error Reputation__DuplicateReport(address provider, uint64 epoch, address attestor);
    error Reputation__StaleEpoch(address provider, uint64 epoch, uint64 currentEpoch);
    error Reputation__EpochFinalized(address provider, uint64 epoch);

    constructor(address initialOwner, uint8 quorum_) Ownable2Step(initialOwner) {
        if (quorum_ == 0) revert Reputation__InvalidQuorum();
        quorum = quorum_;
    }

    function setAttestor(address attestor, bool enabled) external onlyOwner {
        if (attestor == address(0)) revert Reputation__ZeroAddress();
        isAttestor[attestor] = enabled;
        emit AttestorUpdated(attestor, enabled);
    }

    function setQuorum(uint8 newQuorum) external onlyOwner {
        if (newQuorum == 0) revert Reputation__InvalidQuorum();
        quorum = newQuorum;
        emit QuorumUpdated(newQuorum);
    }

    function submitReport(
        address provider,
        uint64 epoch,
        uint32 latencyMsAvg,
        uint32 successBps,
        uint32 probeCount
    ) external {
        if (!isAttestor[msg.sender]) revert Reputation__NotAttestor(msg.sender);
        if (provider == address(0)) revert Reputation__ZeroAddress();
        if (successBps > 10_000 || probeCount == 0 || latencyMsAvg == 0 || latencyMsAvg > 600_000) {
            revert Reputation__InvalidMetric();
        }
        if (epoch <= reputations[provider].epoch) {
            revert Reputation__StaleEpoch(provider, epoch, reputations[provider].epoch);
        }
        if (finalizedEpoch[provider][epoch]) {
            revert Reputation__EpochFinalized(provider, epoch);
        }
        if (reported[provider][epoch][msg.sender]) {
            revert Reputation__DuplicateReport(provider, epoch, msg.sender);
        }
        reported[provider][epoch][msg.sender] = true;

        EpochAggregate storage agg = _aggregates[provider][epoch];
        agg.sumLatencyMs += latencyMsAvg;
        agg.sumSuccessBps += successBps;
        agg.sumProbeCount += probeCount;
        agg.reports += 1;

        emit ReportSubmitted(provider, epoch, msg.sender, latencyMsAvg, successBps, probeCount);

        if (agg.reports >= quorum) {
            finalizedEpoch[provider][epoch] = true;
            uint32 avgLatency = uint32(agg.sumLatencyMs / agg.reports);
            uint32 avgSuccess = uint32(agg.sumSuccessBps / agg.reports);
            uint64 latencyScore = avgLatency <= 20 ? 3000 : avgLatency <= 50 ? 2000 : avgLatency <= 100 ? 1000 : 0;
            uint64 successScore = (uint64(avgSuccess) * 70) / 100;
            uint64 score = successScore + latencyScore;
            reputations[provider] = Reputation({
                scoreBps: score,
                avgLatencyMs: avgLatency,
                successBps: avgSuccess,
                updatedAt: uint64(block.timestamp),
                epoch: epoch
            });
            emit ReputationUpdated(provider, epoch, score, avgLatency, avgSuccess, uint64(block.timestamp));
        }
    }

    function getReputation(address provider) external view returns (Reputation memory) {
        return reputations[provider];
    }
}
