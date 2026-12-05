// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {SecurityCouncil} from "../src/SecurityCouncil.sol";
import {StakeVault} from "../src/StakeVault.sol";
import {ToolRegistry} from "../src/ToolRegistry.sol";
import {GlobalRevocation} from "../src/GlobalRevocation.sol";
import {ThreatCaseManager} from "../src/ThreatCaseManager.sol";
import {CouncilArbitrator} from "../src/CouncilArbitrator.sol";
import {MockERC8257Registry} from "../src/mocks/MockERC8257Registry.sol";

contract AgentShieldTest is Test {
    SecurityCouncil council;
    StakeVault vault;
    ToolRegistry registry;
    GlobalRevocation revocation;
    ThreatCaseManager cases;
    CouncilArbitrator arbitrator;

    address c1 = makeAddr("council1");
    address c2 = makeAddr("council2");
    address c3 = makeAddr("council3");
    address publisher = makeAddr("publisher");
    address aud1 = makeAddr("auditor1");
    address aud2 = makeAddr("auditor2");
    address aud3 = makeAddr("carelessAuditor");
    address reporter = makeAddr("companyA");
    address attacker = makeAddr("attacker");

    uint256 constant MIN_STAKE = 1 ether;
    uint256 constant APPROVAL_BOND = 0.5 ether;
    uint256 constant REPORT_BOND = 0.3 ether;
    uint256 constant CHALLENGE_BOND = 0.2 ether;
    uint256 constant REWARD = 0.1 ether;
    uint64 constant VOTING = 1 days;
    uint64 constant WINDOW = 1 hours;
    uint64 constant UPDATE_DELAY = 1 hours;
    uint256 constant VOTE_BOND = 0.05 ether;
    uint256 constant VOTER_REWARD = 0.01 ether;
    uint64 constant RULING_DELAY = 2 hours;

    bytes32 toolId;
    bytes32 constant V10 = keccak256("manifest-1.0");
    bytes32 constant V11 = keccak256("manifest-1.1-poisoned");

    function setUp() public {
        address[] memory m = new address[](3);
        m[0] = c1;
        m[1] = c2;
        m[2] = c3;
        council = new SecurityCouncil(m, 2);
        vault = new StakeVault(MIN_STAKE, council);
        registry = new ToolRegistry(vault, 1, APPROVAL_BOND, UPDATE_DELAY);
        revocation = new GlobalRevocation(council, registry, 7 days);
        arbitrator = new CouncilArbitrator(council, RULING_DELAY);
        cases = new ThreatCaseManager(
            vault,
            registry,
            revocation,
            arbitrator,
            ThreatCaseManager.Params(REPORT_BOND, CHALLENGE_BOND, REWARD, VOTE_BOND, VOTER_REWARD, 2, VOTING, WINDOW)
        );
        vault.setManager(address(registry), true);
        vault.setManager(address(cases), true);
        registry.setCaseManager(address(cases));
        revocation.setCaseManager(address(cases));
        vault.fundBountyPool{value: 1 ether}();

        address[3] memory auds = [aud1, aud2, aud3];
        for (uint256 i; i < 3; ++i) {
            vm.deal(auds[i], 10 ether);
            vm.prank(auds[i]);
            vault.joinAuditors{value: 2 ether}();
            vm.prank(c1);
            vault.setAccreditation(auds[i], true);
            vm.prank(c2);
            vault.setAccreditation(auds[i], true);
        }
        vm.deal(reporter, 5 ether);
        vm.deal(attacker, 5 ether);
        vm.deal(publisher, 5 ether);

        vm.startPrank(publisher);
        toolId = registry.registerTool("web-search", "ipfs://meta");
        registry.publishVersion(toolId, V10, bytes32(0), "1.0.0", "http://mcp.local/v/1.0/mcp");
        vm.stopPrank();
        vm.prank(aud1);
        registry.approveVersion(V10, keccak256("report-1.0"), "ipfs://r10");
    }

    // ------------------------------------------------------------------ helpers

    function _publishAndCarelesslyApproveV11() internal {
        vm.prank(publisher);
        registry.publishVersion(toolId, V11, bytes32(0), "1.1.0", "http://mcp.local/v/1.1/mcp");
        vm.prank(aud3);
        registry.approveVersion(V11, keccak256("lazy-report"), "ipfs://lazy");
    }

    function _report(address who, bytes32 h) internal returns (uint256 id) {
        vm.prank(who);
        id = cases.reportThreat{value: REPORT_BOND}(toolId, h, keccak256("evidence"), "ipfs://evidence");
    }

    function _quarantine(uint256 id, bytes32 h) internal {
        vm.prank(c1);
        revocation.quarantineVersion(toolId, h, id, 1 days);
        vm.prank(c2);
        revocation.quarantineVersion(toolId, h, id, 1 days);
    }

    /// two council members back `ruling`, the timelock passes, anyone executes it
    function _arbitrate(uint256 caseId, uint256 ruling, address m1, address m2) internal {
        uint256 d = cases.disputeOfCase(caseId);
        vm.prank(m1);
        arbitrator.confirmRuling(d, ruling);
        vm.prank(m2);
        arbitrator.confirmRuling(d, ruling);
        vm.expectRevert(CouncilArbitrator.TooEarly.selector);
        arbitrator.executeRuling(d);
        vm.warp(block.timestamp + RULING_DELAY);
        arbitrator.executeRuling(d);
    }

    function _free(address a) internal view returns (uint256 f) {
        (f,) = vault.balanceOf(a);
    }

    function _locked(address a) internal view returns (uint256 l) {
        (, l) = vault.balanceOf(a);
    }

    // ------------------------------------------------------------------ registry

    function test_AuditorListIsIndexed() public view {
        address[] memory a = vault.getAuditors();
        assertEq(a.length, 3);
        assertEq(a[2], aud3);
    }

    function test_ApproveVersionLocksBondAndApproves() public view {
        assertEq(uint8(registry.getVersionStatus(V10)), uint8(ToolRegistry.VersionStatus.Approved));
        assertEq(registry.getApprovedHash(toolId), V10);
        assertEq(_locked(aud1), MIN_STAKE + APPROVAL_BOND);
        assertEq(uint8(revocation.statusOf(V10)), uint8(GlobalRevocation.EffectiveStatus.Approved));
    }

    function test_NonAuditorCannotApprove() public {
        vm.prank(publisher);
        registry.publishVersion(toolId, V11, bytes32(0), "1.1.0", "");
        vm.prank(reporter);
        vm.expectRevert(ToolRegistry.NotAuditor.selector);
        registry.approveVersion(V11, bytes32(0), "");
    }

    function test_StakeAloneIsNotEnoughToAudit() public {
        address sybil = makeAddr("sybil");
        vm.deal(sybil, 10 ether);
        vm.prank(sybil);
        vault.joinAuditors{value: 2 ether}();
        assertFalse(vault.isActiveAuditor(sybil), "not accredited");
        vm.prank(publisher);
        registry.publishVersion(toolId, V11, bytes32(0), "1.1.0", "");
        vm.prank(sybil);
        vm.expectRevert(ToolRegistry.NotAuditor.selector);
        registry.approveVersion(V11, bytes32(0), "");
        vm.prank(c1);
        vault.setAccreditation(sybil, true);
        assertFalse(vault.isActiveAuditor(sybil), "one council member is not enough");
        vm.prank(c3);
        vault.setAccreditation(sybil, true);
        assertTrue(vault.isActiveAuditor(sybil));
        // and it can be withdrawn
        vm.prank(c1);
        vault.setAccreditation(sybil, false);
        vm.prank(c2);
        vault.setAccreditation(sybil, false);
        assertFalse(vault.isActiveAuditor(sybil));
    }

    function test_PublisherCannotSelfAudit() public {
        vm.deal(publisher, 10 ether);
        vm.prank(publisher);
        vault.joinAuditors{value: 2 ether}();
        vm.prank(c1);
        vault.setAccreditation(publisher, true);
        vm.prank(c2);
        vault.setAccreditation(publisher, true);
        vm.prank(publisher);
        registry.publishVersion(toolId, V11, bytes32(0), "1.1.0", "");
        vm.prank(publisher);
        vm.expectRevert(ToolRegistry.SelfAudit.selector);
        registry.approveVersion(V11, bytes32(0), "");
    }

    function test_OnlyPublisherCanPublish() public {
        vm.prank(attacker);
        vm.expectRevert(ToolRegistry.NotPublisher.selector);
        registry.publishVersion(toolId, V11, bytes32(0), "1.1.0", "");
    }

    function test_UpdateCoolingOffWindow() public {
        _publishAndCarelesslyApproveV11();
        assertEq(uint8(registry.getVersionStatus(V11)), uint8(ToolRegistry.VersionStatus.Approved));
        assertFalse(registry.isEffective(V11), "update is not live yet");
        assertEq(uint8(revocation.statusOf(V11)), uint8(GlobalRevocation.EffectiveStatus.Pending));
        (bytes32 fb,) = revocation.safeFallback(toolId);
        assertEq(fb, V10, "fallback never points at a cooling update");
        vm.warp(block.timestamp + UPDATE_DELAY);
        assertEq(uint8(revocation.statusOf(V11)), uint8(GlobalRevocation.EffectiveStatus.Approved));
        assertTrue(registry.isEffective(V10), "first version had no delay");
    }

    function test_AuditorQuorumAutoQuarantinesWithoutCouncil() public {
        _publishAndCarelesslyApproveV11();
        uint256 id = _report(reporter, V11);
        vm.prank(aud1);
        cases.submitAuditorVote(id, ThreatCaseManager.Verdict.Upheld, true, bytes32(0));
        assertFalse(revocation.isBlocked(V11), "one auditor is not enough");
        vm.prank(aud2);
        cases.submitAuditorVote(id, ThreatCaseManager.Verdict.Upheld, true, bytes32(0));
        assertTrue(revocation.isBlocked(V11), "quorum froze it network-wide");
        assertEq(uint8(revocation.statusOf(V11)), uint8(GlobalRevocation.EffectiveStatus.Quarantined));
    }

    function test_AutoQuarantineLiftedWhenAppealWins() public {
        _publishAndCarelesslyApproveV11();
        uint256 id = _report(reporter, V11);
        vm.prank(aud1);
        cases.submitAuditorVote(id, ThreatCaseManager.Verdict.Upheld, false, bytes32(0));
        vm.prank(aud2);
        cases.submitAuditorVote(id, ThreatCaseManager.Verdict.Upheld, false, bytes32(0));
        vm.prank(publisher);
        cases.challengeCase{value: CHALLENGE_BOND}(id, bytes32(0), "");
        uint256 aud1Before = _free(aud1);
        uint256 rRej = cases.RULING_REJECTED();
        _arbitrate(id, rRej, c1, c2);
        assertFalse(revocation.isBlocked(V11));
        assertEq(_locked(aud3), MIN_STAKE + APPROVAL_BOND, "approver bond untouched by a rejected case");
        // both auditors voted Upheld, the final outcome is Rejected: they lose their vote bond
        assertEq(_locked(aud1), MIN_STAKE + APPROVAL_BOND, "vote bond gone from locked");
        assertEq(_free(aud1), aud1Before, "incoherent vote: no refund, no reward");
    }

    // ------------------------------------------------------------------ quarantine

    function test_QuarantineNeedsTwoOfThree() public {
        _publishAndCarelesslyApproveV11();
        uint256 id = _report(reporter, V11);
        vm.prank(c1);
        revocation.quarantineVersion(toolId, V11, id, 1 days);
        assertFalse(revocation.isBlocked(V11), "one signature is not enough");
        vm.prank(c2);
        revocation.quarantineVersion(toolId, V11, id, 1 days);
        assertTrue(revocation.isBlocked(V11));
        assertEq(uint8(revocation.statusOf(V11)), uint8(GlobalRevocation.EffectiveStatus.Quarantined));
        assertFalse(revocation.isBlocked(V10), "quarantine is scoped to one hash");
    }

    function test_QuarantineRequiresCouncilAndOpenCase() public {
        _publishAndCarelesslyApproveV11();
        vm.prank(attacker);
        vm.expectRevert(GlobalRevocation.NotCouncil.selector);
        revocation.quarantineVersion(toolId, V11, 1, 1 days);
        vm.prank(c1);
        vm.expectRevert(GlobalRevocation.CaseNotOpen.selector);
        revocation.quarantineVersion(toolId, V11, 1, 1 days);
    }

    function test_QuarantineExpiresAndExtensionsAreCapped() public {
        _publishAndCarelesslyApproveV11();
        uint256 id = _report(reporter, V11);
        _quarantine(id, V11);
        for (uint256 i; i < 2; ++i) {
            vm.prank(c1);
            revocation.extendQuarantine(V11, 1 days, keccak256("need more time"));
            vm.prank(c3);
            revocation.extendQuarantine(V11, 1 days, keccak256("need more time"));
        }
        vm.prank(c1);
        vm.expectRevert(GlobalRevocation.TooManyExtensions.selector);
        revocation.extendQuarantine(V11, 1 days, keccak256("need more time"));
        vm.warp(block.timestamp + 3 days + 1);
        assertFalse(revocation.isBlocked(V11), "quarantine is time-boxed");
    }

    // ------------------------------------------------------------------ demo 1

    function test_Demo1_UpheldRevokesSlashesNegligentApproverAndFallsBack() public {
        _publishAndCarelesslyApproveV11();
        assertEq(registry.getApprovedHash(toolId), V11);
        uint256 reporterFreeBefore = _free(reporter);
        uint256 id = _report(reporter, V11);
        _quarantine(id, V11);

        (bytes32 fb, string memory ep) = revocation.safeFallback(toolId);
        assertEq(fb, V10, "fallback skips the quarantined version");
        assertEq(ep, "http://mcp.local/v/1.0/mcp");

        vm.prank(aud1);
        cases.submitAuditorVote(id, ThreatCaseManager.Verdict.Upheld, true, keccak256("r1"));
        vm.prank(aud2);
        cases.submitAuditorVote(id, ThreatCaseManager.Verdict.Upheld, true, keccak256("r2"));
        assertEq(uint8(cases.getCase(id).status), uint8(ThreatCaseManager.Status.Decided));

        vm.expectRevert(ThreatCaseManager.TooEarly.selector);
        cases.resolveCase(id);
        vm.warp(block.timestamp + WINDOW);
        cases.resolveCase(id);

        assertTrue(revocation.isRevoked(V11));
        assertEq(uint8(revocation.statusOf(V11)), uint8(GlobalRevocation.EffectiveStatus.Revoked));
        // reporter: bond back + bounty + the careless approver's bond
        assertEq(_free(reporter), reporterFreeBefore + REPORT_BOND + REWARD + APPROVAL_BOND);
        assertEq(_locked(reporter), 0);
        assertEq(_locked(aud3), MIN_STAKE, "careless approver lost the approval bond only");
        assertTrue(vault.isActiveAuditor(aud3));
        assertEq(cases.activeCaseOf(V11), 0);
    }

    function test_UpheldButPayloadNotInManifestDoesNotSlashApprover() public {
        _publishAndCarelesslyApproveV11();
        uint256 id = _report(reporter, V11);
        vm.prank(aud1);
        cases.submitAuditorVote(id, ThreatCaseManager.Verdict.Upheld, false, bytes32(0));
        vm.prank(aud2);
        cases.submitAuditorVote(id, ThreatCaseManager.Verdict.Upheld, false, bytes32(0));
        vm.warp(block.timestamp + WINDOW);
        cases.resolveCase(id);
        assertTrue(revocation.isRevoked(V11));
        assertEq(_locked(aud3), MIN_STAKE, "bond released, not slashed");
        assertEq(_free(aud3), 2 ether - MIN_STAKE, "approval bond back in free balance");
    }

    function test_ConflictOfInterestRules() public {
        _publishAndCarelesslyApproveV11();
        uint256 id = _report(aud1, V11); // auditor reporting
        vm.prank(aud3); // approved V11
        vm.expectRevert(ThreatCaseManager.ConflictOfInterest.selector);
        cases.submitAuditorVote(id, ThreatCaseManager.Verdict.Rejected, false, bytes32(0));
        vm.prank(aud1); // reporter
        vm.expectRevert(ThreatCaseManager.ConflictOfInterest.selector);
        cases.submitAuditorVote(id, ThreatCaseManager.Verdict.Upheld, true, bytes32(0));
        vm.prank(reporter); // not an auditor
        vm.expectRevert(ThreatCaseManager.NotAuditor.selector);
        cases.submitAuditorVote(id, ThreatCaseManager.Verdict.Upheld, true, bytes32(0));
    }

    function test_DuplicateActiveCaseReverts() public {
        _report(reporter, V10);
        vm.prank(attacker);
        vm.expectRevert(ThreatCaseManager.CaseAlreadyActive.selector);
        cases.reportThreat{value: REPORT_BOND}(toolId, V10, bytes32(0), "");
    }

    function test_BondTooLowReverts() public {
        vm.prank(attacker);
        vm.expectRevert(ThreatCaseManager.BondTooLow.selector);
        cases.reportThreat{value: REPORT_BOND - 1}(toolId, V10, bytes32(0), "");
    }

    // ------------------------------------------------------------------ demo 2

    function test_Demo2_RejectedReportIsNotPunished() public {
        uint256 before = _free(reporter);
        uint256 id = _report(reporter, V10);
        _quarantine(id, V10);
        vm.prank(aud2);
        cases.submitAuditorVote(id, ThreatCaseManager.Verdict.Rejected, false, bytes32(0));
        vm.prank(aud3);
        cases.submitAuditorVote(id, ThreatCaseManager.Verdict.Rejected, false, bytes32(0));
        vm.warp(block.timestamp + WINDOW);
        cases.resolveCase(id);
        assertEq(_free(reporter), before + REPORT_BOND, "honest mistake: full bond back");
        assertFalse(revocation.isBlocked(V10), "tool restored");
    }

    function test_Demo2_FraudulentReportIsSlashedToPublisher() public {
        uint256 id = _report(attacker, V10);
        _quarantine(id, V10);
        assertTrue(revocation.isBlocked(V10));
        vm.prank(aud2);
        cases.submitAuditorVote(id, ThreatCaseManager.Verdict.Fraudulent, false, bytes32(0));
        vm.prank(aud3);
        cases.submitAuditorVote(id, ThreatCaseManager.Verdict.Fraudulent, false, bytes32(0));
        vm.warp(block.timestamp + WINDOW);
        cases.resolveCase(id);
        assertEq(_locked(attacker), 0);
        assertEq(_free(attacker), 0);
        assertEq(_free(publisher), REPORT_BOND, "publisher compensated");
        assertFalse(revocation.isBlocked(V10));
        assertEq(uint8(revocation.statusOf(V10)), uint8(GlobalRevocation.EffectiveStatus.Approved));
    }

    function test_Demo2_PublisherChallengeCouncilRulesFraud() public {
        uint256 id = _report(attacker, V10);
        _quarantine(id, V10);
        vm.prank(publisher);
        cases.challengeCase{value: CHALLENGE_BOND}(id, keccak256("hash recomputes to approved"), "ipfs://counter");
        assertEq(uint8(cases.getCase(id).status), uint8(ThreatCaseManager.Status.Disputed));

        // auditors can no longer vote once disputed
        vm.prank(aud2);
        vm.expectRevert(ThreatCaseManager.BadStatus.selector);
        cases.submitAuditorVote(id, ThreatCaseManager.Verdict.Upheld, false, bytes32(0));

        uint256 d = cases.disputeOfCase(id);
        uint256 rFraud = cases.RULING_FRAUDULENT();
        vm.prank(c1);
        arbitrator.confirmRuling(d, rFraud);
        vm.expectRevert(CouncilArbitrator.NothingQueued.selector);
        arbitrator.executeRuling(d);
        assertTrue(revocation.isBlocked(V10), "single arbiter is not enough");
        vm.prank(c3);
        arbitrator.confirmRuling(d, rFraud);
        assertTrue(revocation.isBlocked(V10), "queued, not executed: public timelock");
        vm.warp(block.timestamp + RULING_DELAY);
        arbitrator.executeRuling(d);

        assertFalse(revocation.isBlocked(V10));
        assertEq(_free(publisher), REPORT_BOND + CHALLENGE_BOND, "slashed bond + own challenge bond back");
        assertEq(_free(attacker), 0);
    }

    function test_PublisherLosesFrivolousAppeal() public {
        _publishAndCarelesslyApproveV11();
        uint256 id = _report(reporter, V11);
        vm.prank(aud1);
        cases.submitAuditorVote(id, ThreatCaseManager.Verdict.Upheld, true, bytes32(0));
        vm.prank(aud2);
        cases.submitAuditorVote(id, ThreatCaseManager.Verdict.Upheld, true, bytes32(0));
        vm.prank(publisher);
        cases.challengeCase{value: CHALLENGE_BOND}(id, bytes32(0), "");
        uint256 poolBefore = vault.bountyPool();
        uint256 rUp = cases.RULING_UPHELD_IN_MANIFEST();
        _arbitrate(id, rUp, c2, c3);
        assertTrue(revocation.isRevoked(V11));
        // pool: + lost appeal bond - reporter bounty - reward for the 2 coherent auditors
        assertEq(vault.bountyPool(), poolBefore + CHALLENGE_BOND - REWARD - 2 * VOTER_REWARD);
    }

    function test_ChallengeAfterWindowReverts() public {
        _publishAndCarelesslyApproveV11();
        uint256 id = _report(reporter, V11);
        vm.prank(aud1);
        cases.submitAuditorVote(id, ThreatCaseManager.Verdict.Upheld, true, bytes32(0));
        vm.prank(aud2);
        cases.submitAuditorVote(id, ThreatCaseManager.Verdict.Upheld, true, bytes32(0));
        vm.warp(block.timestamp + WINDOW);
        vm.prank(publisher);
        vm.expectRevert(ThreatCaseManager.WindowClosed.selector);
        cases.challengeCase{value: CHALLENGE_BOND}(id, bytes32(0), "");
    }

    function test_NoQuorumInTimeResolvesAsRejected() public {
        uint256 before = _free(reporter);
        uint256 id = _report(reporter, V10);
        vm.prank(aud2);
        cases.submitAuditorVote(id, ThreatCaseManager.Verdict.Upheld, false, bytes32(0));
        vm.expectRevert(ThreatCaseManager.TooEarly.selector);
        cases.resolveCase(id);
        vm.warp(block.timestamp + VOTING + 1);
        cases.resolveCase(id);
        assertEq(uint8(cases.getCase(id).outcome), uint8(ThreatCaseManager.Verdict.Rejected));
        assertEq(_free(reporter), before + REPORT_BOND);
        assertEq(_locked(aud2), MIN_STAKE, "no consensus: vote bond released, not slashed");
    }

    function test_WithdrawFreeStake() public {
        vm.prank(aud2);
        vault.leaveAuditors();
        assertFalse(vault.isActiveAuditor(aud2));
        uint256 bal = aud2.balance;
        vm.prank(aud2);
        vault.withdrawStake(2 ether);
        assertEq(aud2.balance, bal + 2 ether);
    }

    // ------------------------------------------------------------------ incentives

    function test_CoherentVotersRewardedUndisputedMinorityRefunded() public {
        uint256 id = _report(reporter, V10);
        uint256 f1 = _free(aud1);
        uint256 f2 = _free(aud2);
        uint256 pool = vault.bountyPool();
        vm.prank(aud1); // conflicted on V10 (approver) -> cannot vote
        vm.expectRevert(ThreatCaseManager.ConflictOfInterest.selector);
        cases.submitAuditorVote(id, ThreatCaseManager.Verdict.Upheld, false, bytes32(0));
        vm.prank(aud2);
        cases.submitAuditorVote(id, ThreatCaseManager.Verdict.Upheld, false, bytes32(0));
        assertEq(_free(aud2), f2 - VOTE_BOND, "vote locks a bond");
        vm.prank(aud3);
        cases.submitAuditorVote(id, ThreatCaseManager.Verdict.Rejected, false, bytes32(0));
        address aud4 = _newAuditor("auditor4");
        vm.prank(aud4);
        cases.submitAuditorVote(id, ThreatCaseManager.Verdict.Rejected, false, bytes32(0));
        vm.warp(block.timestamp + WINDOW);
        cases.resolveCase(id);
        // no appeal: the honest minority gets its bond back, without reward (dissent is not punished)
        assertEq(_free(aud2), f2, "undisputed minority: bond back, no reward");
        assertEq(_locked(aud2), MIN_STAKE);
        assertEq(_free(aud3), 2 ether - MIN_STAKE + VOTER_REWARD, "coherent: bond back + reward");
        assertEq(_free(aud1), f1);
        assertEq(vault.bountyPool(), pool - 2 * VOTER_REWARD);
        assertEq(cases.getVoters(id).length, 3);
    }

    // ------------------------------------------------------------------ council rotation (timelocked)

    function test_CouncilRotationNeedsThresholdAndPublicDelay() public {
        address newcomer = makeAddr("newcomer");
        vm.prank(c1);
        council.confirmRotation(c3, newcomer);
        vm.expectRevert(SecurityCouncil.NotScheduled.selector);
        council.executeRotation(c3, newcomer);
        vm.prank(c2);
        council.confirmRotation(c3, newcomer);
        vm.expectRevert(SecurityCouncil.TooEarly.selector);
        council.executeRotation(c3, newcomer);
        vm.warp(block.timestamp + council.ROTATION_DELAY());
        council.executeRotation(c3, newcomer);
        assertTrue(council.isMember(newcomer));
        assertFalse(council.isMember(c3));
        assertEq(council.memberCount(), 3);
        // the removed member lost its powers immediately
        uint256 id = _report(reporter, V10);
        vm.prank(c3);
        vm.expectRevert(GlobalRevocation.NotCouncil.selector);
        revocation.quarantineVersion(toolId, V10, id, 1 days);
    }

    function test_CouncilRotationRejectsOutsidersAndStaleProposals() public {
        vm.prank(attacker);
        vm.expectRevert(SecurityCouncil.NotMember.selector);
        council.confirmRotation(c1, attacker);
        vm.prank(c1);
        vm.expectRevert(SecurityCouncil.BadConfig.selector);
        council.confirmRotation(c1, c2); // cannot add an existing member
        // executing one rotation invalidates every other pending proposal (nonce bump)
        address x = makeAddr("x");
        vm.prank(c1);
        council.confirmRotation(c3, x);
        vm.prank(c2);
        council.confirmRotation(c3, x);
        vm.warp(block.timestamp + council.ROTATION_DELAY());
        council.executeRotation(c3, x);
        vm.expectRevert(SecurityCouncil.NotScheduled.selector);
        council.executeRotation(c2, makeAddr("y"));
    }

    function test_CannotVoteWithoutFreeStakeForVoteBond() public {
        address poor = makeAddr("poorAuditor");
        vm.deal(poor, 10 ether);
        vm.prank(poor);
        vault.joinAuditors{value: MIN_STAKE}(); // exactly the base stake, nothing free
        vm.prank(c1);
        vault.setAccreditation(poor, true);
        vm.prank(c2);
        vault.setAccreditation(poor, true);
        uint256 id = _report(reporter, V10);
        vm.prank(poor);
        vm.expectRevert(StakeVault.Insufficient.selector);
        cases.submitAuditorVote(id, ThreatCaseManager.Verdict.Upheld, false, bytes32(0));
    }

    // ------------------------------------------------------------------ arbitration (ERC-792)

    function test_OnlyArbitratorCanRule() public {
        uint256 id = _report(attacker, V10);
        vm.prank(publisher);
        cases.challengeCase{value: CHALLENGE_BOND}(id, bytes32(0), "");
        uint256 d = cases.disputeOfCase(id);
        uint256 r = cases.RULING_FRAUDULENT();
        vm.prank(c1);
        vm.expectRevert(ThreatCaseManager.NotArbitrator.selector);
        cases.rule(d, r);
    }

    function test_CouncilRulingCanBeWithdrawnDuringTimelock() public {
        uint256 id = _report(attacker, V10);
        vm.prank(publisher);
        cases.challengeCase{value: CHALLENGE_BOND}(id, bytes32(0), "");
        uint256 d = cases.disputeOfCase(id);
        uint256 rFraud = cases.RULING_FRAUDULENT();
        vm.prank(c1);
        arbitrator.confirmRuling(d, rFraud);
        vm.prank(c2);
        arbitrator.confirmRuling(d, rFraud);
        assertGt(arbitrator.getDispute(d).executableAt, 0);
        vm.prank(c2);
        arbitrator.withdrawConfirmation(d);
        assertEq(arbitrator.getDispute(d).executableAt, 0, "un-queued");
        vm.warp(block.timestamp + RULING_DELAY);
        vm.expectRevert(CouncilArbitrator.NothingQueued.selector);
        arbitrator.executeRuling(d);
        vm.prank(makeAddr("outsider"));
        vm.expectRevert(CouncilArbitrator.NotCouncil.selector);
        arbitrator.confirmRuling(d, rFraud);
    }

    // ------------------------------------------------------------------ no publisher onboarding

    function test_CommunityListedToolProtectedWithoutPublisher() public {
        address companyB = makeAddr("companyB");
        vm.prank(companyB);
        bytes32 tid = registry.listCommunityTool("legacy-crm", "https://crm.example/mcp");
        assertEq(registry.getTool(tid).publisher, address(0));
        bytes32 c10 = keccak256("crm-observed-good");
        bytes32 c11 = keccak256("crm-observed-poisoned");
        vm.prank(companyB);
        registry.publishVersion(tid, c10, bytes32(0), "observed", "https://crm.example/mcp");
        vm.prank(aud1);
        registry.approveVersion(c10, bytes32(0), "");
        assertTrue(registry.isEffective(c10));

        // the pinner of a version cannot audit it
        vm.prank(aud2);
        registry.publishVersion(tid, c11, bytes32(0), "observed", "https://crm.example/mcp");
        vm.prank(aud2);
        vm.expectRevert(ToolRegistry.SelfAudit.selector);
        registry.approveVersion(c11, bytes32(0), "");

        vm.prank(reporter);
        uint256 id = cases.reportThreat{value: REPORT_BOND}(tid, c11, keccak256("ev"), "");
        vm.prank(aud2); // pinned the version -> conflicted, like a publisher
        vm.expectRevert(ThreatCaseManager.ConflictOfInterest.selector);
        cases.submitAuditorVote(id, ThreatCaseManager.Verdict.Upheld, false, bytes32(0));
        address aud4 = _newAuditor("auditor4");
        vm.prank(aud4);
        cases.submitAuditorVote(id, ThreatCaseManager.Verdict.Upheld, false, bytes32(0));
        vm.prank(aud3);
        cases.submitAuditorVote(id, ThreatCaseManager.Verdict.Upheld, false, bytes32(0));
        assertTrue(revocation.isBlocked(c11), "auto-quarantined network-wide");
        (bytes32 fb,) = revocation.safeFallback(tid);
        assertEq(fb, c10);
        // nobody can impersonate the (absent) publisher to appeal
        vm.prank(attacker);
        vm.expectRevert(ThreatCaseManager.NotAllowed.selector);
        cases.challengeCase{value: CHALLENGE_BOND}(id, bytes32(0), "");
    }

    function test_Erc8257ToolImportedAndUpdatesNeedAudit() public {
        MockERC8257Registry ext = new MockERC8257Registry();
        address creator = makeAddr("erc8257creator");
        bytes32 h1 = keccak256("jcs-manifest-1");
        bytes32 h2 = keccak256("jcs-manifest-2-poisoned");
        vm.prank(creator);
        uint256 extId = ext.registerTool("ipfs://tool", h1, address(0));

        vm.prank(reporter); // anyone can import: no publisher onboarding
        bytes32 tid = registry.importErc8257Tool(ext, extId);
        assertEq(registry.getTool(tid).publisher, creator, "publisher = ERC-8257 creator");
        assertEq(uint8(registry.originOf(tid)), uint8(ToolRegistry.Origin.Erc8257));
        assertEq(uint8(registry.getVersionStatus(h1)), uint8(ToolRegistry.VersionStatus.Pending));
        vm.prank(aud1);
        registry.approveVersion(h1, bytes32(0), "");
        assertTrue(registry.isEffective(h1));

        vm.expectRevert(ToolRegistry.NothingNew.selector);
        registry.syncErc8257(tid);

        vm.prank(creator);
        ext.updateToolMetadata(extId, "ipfs://tool2", h2);
        registry.syncErc8257(tid);
        assertEq(uint8(revocation.statusOf(h2)), uint8(GlobalRevocation.EffectiveStatus.Pending), "not trusted until audited");
        vm.prank(aud2);
        registry.approveVersion(h2, bytes32(0), "");
        assertFalse(registry.isEffective(h2), "ERC-8257 update still waits out the cooling-off");
        (bytes32 fb,) = revocation.safeFallback(tid);
        assertEq(fb, h1);
    }

    function _newAuditor(string memory name) internal returns (address a) {
        a = makeAddr(name);
        vm.deal(a, 10 ether);
        vm.prank(a);
        vault.joinAuditors{value: 2 ether}();
        vm.prank(c1);
        vault.setAccreditation(a, true);
        vm.prank(c2);
        vault.setAccreditation(a, true);
    }

    // ------------------------------------------------------------------ peer accreditation (council = veto only)

    function _newbie() internal returns (address n) {
        n = makeAddr("newbie");
        vm.deal(n, 10 ether);
        vm.prank(n);
        vault.joinAuditors{value: 2 ether}();
    }

    function _sponsor(address sponsor, address candidate) internal {
        uint256 bond = vault.sponsorBond();
        vm.prank(sponsor);
        vault.depositBond{value: bond}();
        vm.prank(sponsor);
        vault.sponsorAuditor(candidate);
    }

    function test_PeerSponsorsAccreditAfterPublicDelay() public {
        address n = _newbie();
        uint256 bond = vault.sponsorBond();
        vm.prank(aud1);
        vault.depositBond{value: bond}();
        (uint256 free1, uint256 locked1) = vault.balanceOf(aud1);
        vm.prank(aud1);
        vault.sponsorAuditor(n);
        (uint256 free2, uint256 locked2) = vault.balanceOf(aud1);
        assertEq(free1 - free2, vault.sponsorBond(), "sponsor bond taken from free");
        assertEq(locked2 - locked1, vault.sponsorBond(), "and locked");
        assertEq(vault.peerAccreditAt(n), 0, "one sponsor is not enough");
        _sponsor(aud2, n);
        assertEq(vault.peerAccreditAt(n), block.timestamp + vault.ACCREDIT_DELAY());
        vm.expectRevert(StakeVault.TooEarly.selector);
        vault.finalizePeerAccreditation(n);
        vm.warp(block.timestamp + vault.ACCREDIT_DELAY());
        vault.finalizePeerAccreditation(n); // anyone can call
        assertTrue(vault.isActiveAuditor(n), "accredited without any council action");
    }

    function test_OnlyAccreditedAuditorsSponsorAndNoSelfSponsor() public {
        address n = _newbie();
        vm.prank(n);
        vm.expectRevert(StakeVault.NotAuditor.selector);
        vault.sponsorAuditor(n); // not accredited itself
        vm.prank(aud1);
        vm.expectRevert(StakeVault.BadCandidate.selector);
        vault.sponsorAuditor(aud2); // already accredited
        vm.prank(aud1);
        vm.expectRevert(StakeVault.BadCandidate.selector);
        vault.sponsorAuditor(publisher); // never staked
        _sponsor(aud1, n);
        vm.prank(aud1);
        vm.expectRevert(StakeVault.AlreadyConfirmed.selector);
        vault.sponsorAuditor(n);
    }

    function test_CouncilVetoCancelsPendingPeerAccreditation() public {
        address n = _newbie();
        _sponsor(aud1, n);
        _sponsor(aud2, n);
        vm.prank(c1);
        vault.setAccreditation(n, false);
        vm.prank(c2);
        vault.setAccreditation(n, false);
        assertEq(vault.peerAccreditAt(n), 0, "vetoed");
        vm.warp(block.timestamp + vault.ACCREDIT_DELAY());
        vm.expectRevert(StakeVault.NotPending.selector);
        vault.finalizePeerAccreditation(n);
        // honest sponsors get their bond back right away (candidate was never accredited)
        (uint256 freeBefore,) = vault.balanceOf(aud1);
        vm.prank(aud1);
        vault.releaseSponsorship(n);
        (uint256 freeAfter,) = vault.balanceOf(aud1);
        assertEq(freeAfter - freeBefore, vault.sponsorBond());
    }

    function test_SponsorsLoseBondWhenSponsoredAuditorIsSlashed() public {
        address n = _newbie();
        _sponsor(aud1, n);
        _sponsor(aud2, n);
        vm.warp(block.timestamp + vault.ACCREDIT_DELAY());
        vault.finalizePeerAccreditation(n);
        vm.prank(aud1);
        vm.expectRevert(StakeVault.TooEarly.selector);
        vault.releaseSponsorship(n); // locked while the vouched-for auditor is active
        // the newbie misbehaves and gets slashed by a manager (stand-in for a bad approval)
        vault.setManager(address(this), true);
        vault.slash(n, 0.1 ether, address(0), bytes32("BAD"));
        vm.warp(block.timestamp + vault.SPONSOR_LOCK());
        uint256 poolBefore = vault.bountyPool();
        (uint256 free1, uint256 locked1) = vault.balanceOf(aud1);
        vm.prank(aud1);
        vault.releaseSponsorship(n);
        (uint256 free2, uint256 locked2) = vault.balanceOf(aud1);
        assertEq(free2, free1, "no refund");
        assertEq(locked1 - locked2, vault.sponsorBond(), "bond gone");
        assertEq(vault.bountyPool() - poolBefore, vault.sponsorBond(), "to the bounty pool");
    }

    function test_SponsorBondReturnedAfterCleanLockPeriod() public {
        address n = _newbie();
        _sponsor(aud1, n);
        _sponsor(aud2, n);
        vm.warp(block.timestamp + vault.ACCREDIT_DELAY());
        vault.finalizePeerAccreditation(n);
        vm.warp(block.timestamp + vault.SPONSOR_LOCK());
        (uint256 free1,) = vault.balanceOf(aud2);
        vm.prank(aud2);
        vault.releaseSponsorship(n);
        (uint256 free2,) = vault.balanceOf(aud2);
        assertEq(free2 - free1, vault.sponsorBond());
        assertTrue(vault.isActiveAuditor(n), "release does not undo the accreditation");
    }

    function test_WithdrawnSponsorshipCancelsPendingAccreditation() public {
        address n = _newbie();
        _sponsor(aud1, n);
        _sponsor(aud2, n);
        vm.prank(aud2);
        vault.releaseSponsorship(n);
        assertEq(vault.peerAccreditAt(n), 0, "below the sponsor threshold again");
        vm.warp(block.timestamp + vault.ACCREDIT_DELAY());
        vm.expectRevert(StakeVault.NotPending.selector);
        vault.finalizePeerAccreditation(n);
    }
}
