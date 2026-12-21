// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ProviderReputation} from "../src/registry/ProviderReputation.sol";

contract ProviderReputationTest is Test {
    ProviderReputation rep;
    address provider = makeAddr("provider");
    address a1 = makeAddr("attestor1");
    address a2 = makeAddr("attestor2");
    address a3 = makeAddr("attestor3");

    function setUp() public {
        rep = new ProviderReputation(address(this), 2);
        rep.setAttestor(a1, true);
        rep.setAttestor(a2, true);
        rep.setAttestor(a3, true);
    }

    function _report(address who, uint64 epoch, uint32 latencyMs, uint32 successBps, uint32 probes) internal {
        vm.prank(who);
        rep.submitReport(provider, epoch, latencyMs, successBps, probes);
    }

    function test_quorum_aggregates_reputation_score() public {
        _report(a1, 1, 10, 9000, 5);
        ProviderReputation.Reputation memory r = rep.getReputation(provider);
        assertEq(r.scoreBps, 0, "not finalized before quorum");
        assertEq(r.epoch, 0);

        vm.warp(1_900_000_000);
        _report(a2, 1, 30, 10000, 3);
        r = rep.getReputation(provider);
        // avg latency=20ms (3000 bonus), avg success=9500 -> 9500*70/100=6650
        assertEq(r.avgLatencyMs, 20);
        assertEq(r.successBps, 9500);
        assertEq(r.scoreBps, 9650);
        assertEq(r.epoch, 1);
        assertEq(r.updatedAt, 1_900_000_000);
        assertTrue(rep.finalizedEpoch(provider, 1));
    }

    function test_duplicate_stale_and_finalized_reports_revert() public {
        _report(a1, 1, 10, 9000, 1);
        vm.prank(a1);
        vm.expectRevert(abi.encodeWithSelector(ProviderReputation.Reputation__DuplicateReport.selector, provider, 1, a1));
        rep.submitReport(provider, 1, 10, 9000, 1);

        _report(a2, 1, 10, 9000, 1); // finalizes epoch 1
        vm.prank(a3);
        vm.expectRevert(abi.encodeWithSelector(ProviderReputation.Reputation__StaleEpoch.selector, provider, 1, 1));
        rep.submitReport(provider, 1, 10, 9000, 1);

        _report(a1, 2, 60, 8000, 2);
        vm.prank(a2);
        vm.expectRevert(abi.encodeWithSelector(ProviderReputation.Reputation__StaleEpoch.selector, provider, 1, 1));
        rep.submitReport(provider, 1, 10, 9000, 1);
    }

    function test_non_attestor_and_invalid_metrics_revert() public {
        vm.prank(provider);
        vm.expectRevert(abi.encodeWithSelector(ProviderReputation.Reputation__NotAttestor.selector, provider));
        rep.submitReport(provider, 1, 10, 9000, 1);

        vm.startPrank(a1);
        vm.expectRevert(ProviderReputation.Reputation__InvalidMetric.selector);
        rep.submitReport(provider, 1, 0, 9000, 1);
        vm.expectRevert(ProviderReputation.Reputation__InvalidMetric.selector);
        rep.submitReport(provider, 1, 10, 10_001, 1);
        vm.expectRevert(ProviderReputation.Reputation__InvalidMetric.selector);
        rep.submitReport(provider, 1, 10, 9000, 0);
        vm.expectRevert(abi.encodeWithSelector(ProviderReputation.Reputation__ZeroAddress.selector));
        rep.submitReport(address(0), 1, 10, 9000, 1);
        vm.stopPrank();
    }

    function test_owner_admin_and_quorum_change() public {
        vm.expectRevert(ProviderReputation.Reputation__InvalidQuorum.selector);
        rep.setQuorum(0);
        vm.expectRevert(abi.encodeWithSelector(ProviderReputation.Reputation__ZeroAddress.selector));
        rep.setAttestor(address(0), true);

        vm.prank(a1);
        vm.expectRevert(abi.encodeWithSelector(bytes4(keccak256("Ownable__NotOwner(address)")), a1));
        rep.setQuorum(3);

        rep.setQuorum(3);
        _report(a1, 1, 10, 9000, 1);
        _report(a2, 1, 10, 9000, 1);
        assertEq(rep.getReputation(provider).scoreBps, 0, "quorum 3 not reached");
        _report(a3, 1, 10, 9000, 1);
        assertEq(rep.getReputation(provider).epoch, 1);
    }

    function test_latency_buckets_and_success_score() public {
        // 60ms -> 1000 bonus (<=100ms), success 5000 -> 3500 => 4500
        _report(a1, 1, 60, 5000, 1);
        _report(a2, 1, 60, 5000, 1);
        ProviderReputation.Reputation memory r = rep.getReputation(provider);
        assertEq(r.scoreBps, 4500);

        // 150ms -> 0 bonus, success 10000 -> 7000
        _report(a1, 2, 150, 10000, 1);
        _report(a2, 2, 150, 10000, 1);
        r = rep.getReputation(provider);
        assertEq(r.avgLatencyMs, 150);
        assertEq(r.scoreBps, 7000);
    }
}
