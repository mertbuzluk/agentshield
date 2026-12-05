// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {StakeVault} from "./StakeVault.sol";
import {ToolRegistry} from "./ToolRegistry.sol";
import {GlobalRevocation} from "./GlobalRevocation.sol";
import {SecurityCouncil} from "./SecurityCouncil.sol";

/// @title ThreatCaseManager
/// @notice Due process for threat reports.
///
///   reportThreat (bonded) ──► auditors vote ──► Decided ──(challenge window)──► resolveCase
///                                  │                 │
///                                  │                 └─ challengeCase (bonded) ──► council arbitrate
///                                  └─ publisher challenge while Open ───────────► council arbitrate
///
///   Three outcomes, so "rejected" never implies "punished":
///     Upheld     -> version revoked, reporter bond returned + bounty, approvers slashed ONLY if the
///                   payload is inside the approved manifest bytes (objectively checkable by hash).
///     Rejected   -> bond returned, quarantine lifted, nobody slashed.
///     Fraudulent -> reporter bond slashed to the publisher, quarantine lifted.
contract ThreatCaseManager {
    enum Verdict {
        None,
        Upheld,
        Rejected,
        Fraudulent
    }

    enum Status {
        None,
        Open,
        Decided,
        Disputed,
        Resolved
    }

    struct Case {
        bytes32 toolId;
        bytes32 manifestHash;
        address reporter;
        uint256 bond;
        bytes32 evidenceHash;
        string evidenceURI;
        Status status;
        Verdict proposed;
        Verdict outcome;
        bool payloadInManifest;
        uint64 openedAt;
        uint64 votingEnds;
        uint64 challengeEnds;
        address challenger;
        uint256 challengeBond;
        uint8 upheldVotes;
        uint8 rejectedVotes;
        uint8 fraudVotes;
        uint8 inManifestVotes;
    }

    StakeVault public immutable vault;
    ToolRegistry public immutable registry;
    GlobalRevocation public immutable revocation;
    SecurityCouncil public immutable council;

    uint256 public immutable reporterBond;
    uint256 public immutable challengeBond;
    uint256 public immutable reporterReward;
    uint8 public immutable auditorQuorum;
    uint64 public immutable votingPeriod;
    uint64 public immutable challengeWindow;

    uint256 public caseCount;
    mapping(uint256 => Case) internal _cases;
    mapping(bytes32 => uint256) public activeCaseOf; // manifestHash => caseId (0 = none)
    mapping(uint256 => mapping(address => Verdict)) public voteOf;
    mapping(bytes32 => mapping(address => bool)) public arbitrationConfirmed; // actionId => member
    mapping(bytes32 => uint8) public arbitrationConfirmations;

    event ThreatReported(
        uint256 indexed caseId,
        bytes32 indexed toolId,
        bytes32 indexed manifestHash,
        address reporter,
        uint256 bond,
        bytes32 evidenceHash,
        string evidenceURI
    );
    event EvidenceSubmitted(uint256 indexed caseId, address indexed by, bytes32 evidenceHash, string uri);
    event AuditorVoted(
        uint256 indexed caseId, address indexed auditor, Verdict verdict, bool payloadInManifest, bytes32 rationaleHash
    );
    event CaseDecided(uint256 indexed caseId, Verdict proposed, uint64 challengeEnds);
    event CaseChallenged(uint256 indexed caseId, address indexed challenger, bytes32 reasonHash, string uri);
    event ArbitrationVote(uint256 indexed caseId, address indexed member, Verdict verdict, bool payloadInManifest);
    event CaseResolved(uint256 indexed caseId, Verdict outcome, bool payloadInManifest);
    event ApproverSlashed(uint256 indexed caseId, address indexed auditor, uint256 amount);

    error BondTooLow();
    error UnknownTool();
    error ToolMismatch();
    error CaseAlreadyActive();
    error BadStatus();
    error NotAuditor();
    error ConflictOfInterest();
    error AlreadyVoted();
    error VotingClosed();
    error NotAllowed();
    error TooEarly();
    error WindowClosed();
    error NotCouncil();
    error BadVerdict();

    constructor(
        StakeVault _vault,
        ToolRegistry _registry,
        GlobalRevocation _revocation,
        SecurityCouncil _council,
        uint256 _reporterBond,
        uint256 _challengeBond,
        uint256 _reporterReward,
        uint8 _auditorQuorum,
        uint64 _votingPeriod,
        uint64 _challengeWindow
    ) {
        vault = _vault;
        registry = _registry;
        revocation = _revocation;
        council = _council;
        reporterBond = _reporterBond;
        challengeBond = _challengeBond;
        reporterReward = _reporterReward;
        auditorQuorum = _auditorQuorum;
        votingPeriod = _votingPeriod;
        challengeWindow = _challengeWindow;
    }

    // ---------------------------------------------------------------- report

    function reportThreat(bytes32 toolId, bytes32 manifestHash, bytes32 evidenceHash, string calldata evidenceURI)
        external
        payable
        returns (uint256 caseId)
    {
        if (msg.value < reporterBond) revert BondTooLow();
        if (!registry.getTool(toolId).exists) revert UnknownTool();
        ToolRegistry.Version memory v = registry.getVersion(manifestHash);
        if (v.toolId != bytes32(0) && v.toolId != toolId) revert ToolMismatch();
        if (activeCaseOf[manifestHash] != 0) revert CaseAlreadyActive();

        caseId = ++caseCount;
        Case storage c = _cases[caseId];
        c.toolId = toolId;
        c.manifestHash = manifestHash;
        c.reporter = msg.sender;
        c.bond = reporterBond;
        c.evidenceHash = evidenceHash;
        c.evidenceURI = evidenceURI;
        c.status = Status.Open;
        c.openedAt = uint64(block.timestamp);
        c.votingEnds = uint64(block.timestamp) + votingPeriod;
        activeCaseOf[manifestHash] = caseId;

        vault.depositFor{value: msg.value}(msg.sender);
        vault.lockStake(msg.sender, reporterBond, _ref(caseId, "REPORT"));
        emit ThreatReported(caseId, toolId, manifestHash, msg.sender, reporterBond, evidenceHash, evidenceURI);
    }

    function submitEvidence(uint256 caseId, bytes32 evidenceHash, string calldata uri) external {
        Status s = _cases[caseId].status;
        if (s == Status.None || s == Status.Resolved) revert BadStatus();
        emit EvidenceSubmitted(caseId, msg.sender, evidenceHash, uri);
    }

    // ---------------------------------------------------------------- auditor review

    function submitAuditorVote(uint256 caseId, Verdict verdict, bool payloadInManifest, bytes32 rationaleHash)
        external
    {
        Case storage c = _cases[caseId];
        if (c.status != Status.Open) revert BadStatus();
        if (block.timestamp > c.votingEnds) revert VotingClosed();
        if (verdict == Verdict.None) revert BadVerdict();
        if (!vault.isActiveAuditor(msg.sender)) revert NotAuditor();
        // Conflict-of-interest rules: no judging your own report, your own tool, or your own approval.
        if (
            msg.sender == c.reporter || msg.sender == registry.getTool(c.toolId).publisher
                || registry.isApprover(c.manifestHash, msg.sender)
        ) revert ConflictOfInterest();
        if (voteOf[caseId][msg.sender] != Verdict.None) revert AlreadyVoted();

        voteOf[caseId][msg.sender] = verdict;
        uint8 tally;
        if (verdict == Verdict.Upheld) {
            tally = ++c.upheldVotes;
            if (payloadInManifest) c.inManifestVotes += 1;
        } else if (verdict == Verdict.Rejected) {
            tally = ++c.rejectedVotes;
        } else {
            tally = ++c.fraudVotes;
        }
        emit AuditorVoted(caseId, msg.sender, verdict, payloadInManifest, rationaleHash);

        if (tally >= auditorQuorum) {
            c.status = Status.Decided;
            c.proposed = verdict;
            c.payloadInManifest = verdict == Verdict.Upheld && c.inManifestVotes * 2 > c.upheldVotes;
            c.challengeEnds = uint64(block.timestamp) + challengeWindow;
            emit CaseDecided(caseId, verdict, c.challengeEnds);
            if (verdict == Verdict.Upheld) {
                // auditor quorum is enough to freeze the version network-wide during the appeal window
                revocation.caseQuarantine(c.toolId, c.manifestHash, caseId, challengeWindow + 1 days);
            }
        }
    }

    // ---------------------------------------------------------------- appeal

    /// @notice Publisher may object while the case is open or after an Upheld decision.
    ///         Reporter may appeal a Rejected/Fraudulent decision. Escalates to the council.
    function challengeCase(uint256 caseId, bytes32 reasonHash, string calldata uri) external payable {
        Case storage c = _cases[caseId];
        if (msg.value < challengeBond) revert BondTooLow();
        address publisher = registry.getTool(c.toolId).publisher;
        bool publisherOk = msg.sender == publisher
            && (c.status == Status.Open || (c.status == Status.Decided && c.proposed == Verdict.Upheld));
        bool reporterOk = msg.sender == c.reporter && c.status == Status.Decided && c.proposed != Verdict.Upheld;
        if (!publisherOk && !reporterOk) revert NotAllowed();
        if (c.status == Status.Decided && block.timestamp >= c.challengeEnds) revert WindowClosed();

        c.status = Status.Disputed;
        c.challenger = msg.sender;
        c.challengeBond = challengeBond;
        vault.depositFor{value: msg.value}(msg.sender);
        vault.lockStake(msg.sender, challengeBond, _ref(caseId, "CHALLENGE"));
        emit CaseChallenged(caseId, msg.sender, reasonHash, uri);
    }

    /// @notice Council members vote on a disputed case; executes once `threshold` agree on the same ruling.
    function arbitrate(uint256 caseId, Verdict verdict, bool payloadInManifest) external {
        if (!council.isMember(msg.sender)) revert NotCouncil();
        Case storage c = _cases[caseId];
        if (c.status != Status.Disputed) revert BadStatus();
        if (verdict == Verdict.None) revert BadVerdict();
        bool flag = verdict == Verdict.Upheld && payloadInManifest;
        bytes32 actionId = keccak256(abi.encode(caseId, verdict, flag));
        if (arbitrationConfirmed[actionId][msg.sender]) revert AlreadyVoted();
        arbitrationConfirmed[actionId][msg.sender] = true;
        uint8 n = ++arbitrationConfirmations[actionId];
        emit ArbitrationVote(caseId, msg.sender, verdict, flag);
        if (n < council.threshold()) return;

        // settle the appeal bond: the challenger gets it back only if the ruling went their way
        bool challengerWon = c.challenger == c.reporter ? verdict == Verdict.Upheld : verdict != Verdict.Upheld;
        if (challengerWon) {
            vault.releaseStake(c.challenger, c.challengeBond, _ref(caseId, "CHALLENGE"));
        } else {
            vault.slash(c.challenger, c.challengeBond, address(0), _ref(caseId, "CHALLENGE"));
        }
        _finalize(caseId, verdict, flag);
    }

    // ---------------------------------------------------------------- resolution

    function resolveCase(uint256 caseId) external {
        Case storage c = _cases[caseId];
        if (c.status == Status.Decided) {
            if (block.timestamp < c.challengeEnds) revert TooEarly();
            _finalize(caseId, c.proposed, c.payloadInManifest);
        } else if (c.status == Status.Open) {
            // no auditor quorum in time: not enough support, but NOT evidence of bad faith
            if (block.timestamp <= c.votingEnds) revert TooEarly();
            _finalize(caseId, Verdict.Rejected, false);
        } else {
            revert BadStatus();
        }
    }

    function _finalize(uint256 caseId, Verdict verdict, bool payloadInManifest) internal {
        Case storage c = _cases[caseId];
        c.status = Status.Resolved;
        c.outcome = verdict;
        c.payloadInManifest = payloadInManifest;
        activeCaseOf[c.manifestHash] = 0;
        bytes32 ref = _ref(caseId, "REPORT");

        if (verdict == Verdict.Upheld) {
            revocation.revokeVersion(c.toolId, c.manifestHash, caseId);
            vault.releaseStake(c.reporter, c.bond, ref);
            vault.payBounty(c.reporter, reporterReward, ref);
            _settleApprovers(caseId, c, payloadInManifest);
        } else {
            if (verdict == Verdict.Fraudulent) {
                address publisher = registry.getTool(c.toolId).publisher;
                vault.slash(c.reporter, c.bond, publisher, ref);
            } else {
                vault.releaseStake(c.reporter, c.bond, ref);
            }
            revocation.restoreVersion(c.toolId, c.manifestHash, caseId);
        }
        emit CaseResolved(caseId, verdict, payloadInManifest);
    }

    /// @dev Auditors who approved the exact bytes that carry the payload lose their approval bond
    ///      to the reporter. If the payload is NOT in the approved manifest (e.g. server-side change
    ///      after approval), approvers are not at fault and their bond is released.
    function _settleApprovers(uint256 caseId, Case storage c, bool payloadInManifest) internal {
        ToolRegistry.Approval[] memory apps = registry.getApprovals(c.manifestHash);
        uint256 bond = registry.approvalBond();
        for (uint256 i; i < apps.length; ++i) {
            address a = apps[i].auditor;
            if (!registry.approvalBondLocked(c.manifestHash, a)) continue;
            if (payloadInManifest) {
                registry.consumeApprovalBond(c.manifestHash, a);
                uint256 s = vault.slash(a, bond, c.reporter, keccak256(abi.encodePacked("APPROVAL", c.manifestHash)));
                emit ApproverSlashed(caseId, a, s);
            } else {
                registry.releaseApprovalBond(c.manifestHash, a);
            }
        }
    }

    // ---------------------------------------------------------------- views

    function getCase(uint256 caseId) external view returns (Case memory) {
        return _cases[caseId];
    }

    function isOpenCaseFor(uint256 caseId, bytes32 manifestHash) external view returns (bool) {
        Case storage c = _cases[caseId];
        return c.manifestHash == manifestHash && c.status != Status.None && c.status != Status.Resolved;
    }

    function _ref(uint256 caseId, string memory kind) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(kind, caseId));
    }
}
