// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {StakeVault} from "./StakeVault.sol";
import {ToolRegistry} from "./ToolRegistry.sol";
import {GlobalRevocation} from "./GlobalRevocation.sol";
import {IArbitrator, IArbitrable} from "./interfaces/IArbitration.sol";

/// @title ThreatCaseManager
/// @notice Due process for threat reports.
///
///   reportThreat (bonded) ──► auditors vote ──► Decided ──(challenge window)──► resolveCase
///                                  │                 │
///                                  │                 └─ challengeCase (bonded) ──► ERC-792 arbitrator
///                                  └─ publisher challenge while Open ───────────► ERC-792 arbitrator
///
///   Three outcomes, so "rejected" never implies "punished":
///     Upheld     -> version revoked, reporter bond returned + bounty, approvers slashed ONLY if the
///                   payload is inside the approved manifest bytes (objectively checkable by hash).
///     Rejected   -> bond returned, quarantine lifted, nobody slashed.
///     Fraudulent -> reporter bond slashed to the publisher, quarantine lifted.
///
///   Auditor incentives (Schelling-style, like Kleros jurors): every vote locks `voteBond`.
///   Voters who match the FINAL outcome get their bond back plus `voterReward` from the bounty
///   pool. Voters overturned on appeal lose the bond to the pool; an undisputed minority only gets
///   its bond back (no reward, no penalty), so honest dissent is never punished. Appeals go to a pluggable ERC-792
///   arbitrator (CouncilArbitrator with a public timelock by default, Kleros-compatible).
contract ThreatCaseManager is IArbitrable {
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

    struct Params {
        uint256 reporterBond;
        uint256 challengeBond;
        uint256 reporterReward;
        uint256 voteBond;
        uint256 voterReward;
        uint8 auditorQuorum;
        uint64 votingPeriod;
        uint64 challengeWindow;
    }

    /// @notice ERC-792 ruling codes (0 = arbitrator refused to rule -> treated as Rejected).
    uint256 public constant RULING_UPHELD = 1;
    uint256 public constant RULING_UPHELD_IN_MANIFEST = 2;
    uint256 public constant RULING_REJECTED = 3;
    uint256 public constant RULING_FRAUDULENT = 4;
    uint256 public constant RULING_CHOICES = 4;

    StakeVault public immutable vault;
    ToolRegistry public immutable registry;
    GlobalRevocation public immutable revocation;
    IArbitrator public immutable arbitrator;

    uint256 public immutable reporterBond;
    uint256 public immutable challengeBond;
    uint256 public immutable reporterReward;
    uint256 public immutable voteBond;
    uint256 public immutable voterReward;
    uint8 public immutable auditorQuorum;
    uint64 public immutable votingPeriod;
    uint64 public immutable challengeWindow;

    uint256 public caseCount;
    mapping(uint256 => Case) internal _cases;
    mapping(bytes32 => uint256) public activeCaseOf; // manifestHash => caseId (0 = none)
    mapping(uint256 => mapping(address => Verdict)) public voteOf;
    mapping(uint256 => address[]) internal _voters; // caseId => auditors who voted
    mapping(uint256 => uint256) public caseOfDispute; // arbitrator disputeID => caseId
    mapping(uint256 => uint256) public disputeOfCase; // caseId => disputeID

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
    event DisputeOpened(uint256 indexed caseId, uint256 indexed disputeID);
    event VoterSettled(uint256 indexed caseId, address indexed auditor, bool coherent, uint256 amount);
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
    error NotArbitrator();
    error BadVerdict();

    constructor(
        StakeVault _vault,
        ToolRegistry _registry,
        GlobalRevocation _revocation,
        IArbitrator _arbitrator,
        Params memory p
    ) {
        vault = _vault;
        registry = _registry;
        revocation = _revocation;
        arbitrator = _arbitrator;
        reporterBond = p.reporterBond;
        challengeBond = p.challengeBond;
        reporterReward = p.reporterReward;
        voteBond = p.voteBond;
        voterReward = p.voterReward;
        auditorQuorum = p.auditorQuorum;
        votingPeriod = p.votingPeriod;
        challengeWindow = p.challengeWindow;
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
                || registry.isApprover(c.manifestHash, msg.sender) || registry.publishedBy(c.manifestHash) == msg.sender
        ) revert ConflictOfInterest();
        if (voteOf[caseId][msg.sender] != Verdict.None) revert AlreadyVoted();

        voteOf[caseId][msg.sender] = verdict;
        _voters[caseId].push(msg.sender);
        if (voteBond > 0) vault.lockStake(msg.sender, voteBond, _ref(caseId, "VOTE"));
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
    ///         Reporter may appeal a Rejected/Fraudulent decision. Escalates to the ERC-792 arbitrator.
    ///         msg.value = challengeBond + arbitrator.arbitrationCost("").
    function challengeCase(uint256 caseId, bytes32 reasonHash, string calldata uri) external payable {
        Case storage c = _cases[caseId];
        uint256 cost = arbitrator.arbitrationCost("");
        if (msg.value < challengeBond + cost) revert BondTooLow();
        address publisher = registry.getTool(c.toolId).publisher;
        bool publisherOk = publisher != address(0) && msg.sender == publisher
            && (c.status == Status.Open || (c.status == Status.Decided && c.proposed == Verdict.Upheld));
        bool reporterOk = msg.sender == c.reporter && c.status == Status.Decided && c.proposed != Verdict.Upheld;
        if (!publisherOk && !reporterOk) revert NotAllowed();
        if (c.status == Status.Decided && block.timestamp >= c.challengeEnds) revert WindowClosed();

        c.status = Status.Disputed;
        c.challenger = msg.sender;
        c.challengeBond = challengeBond;
        vault.depositFor{value: msg.value - cost}(msg.sender);
        vault.lockStake(msg.sender, challengeBond, _ref(caseId, "CHALLENGE"));
        uint256 disputeID = arbitrator.createDispute{value: cost}(RULING_CHOICES, abi.encode(caseId));
        caseOfDispute[disputeID] = caseId;
        disputeOfCase[caseId] = disputeID;
        emit CaseChallenged(caseId, msg.sender, reasonHash, uri);
        emit DisputeOpened(caseId, disputeID);
    }

    /// @notice ERC-792 callback. Only the configured arbitrator can rule.
    function rule(uint256 disputeID, uint256 ruling) external {
        if (msg.sender != address(arbitrator)) revert NotArbitrator();
        uint256 caseId = caseOfDispute[disputeID];
        Case storage c = _cases[caseId];
        if (c.status != Status.Disputed || disputeOfCase[caseId] != disputeID) revert BadStatus();
        emit Ruling(msg.sender, disputeID, ruling);

        Verdict verdict;
        if (ruling == RULING_UPHELD || ruling == RULING_UPHELD_IN_MANIFEST) verdict = Verdict.Upheld;
        else if (ruling == RULING_FRAUDULENT) verdict = Verdict.Fraudulent;
        else verdict = Verdict.Rejected; // RULING_REJECTED, or 0 = refused to arbitrate
        bool flag = ruling == RULING_UPHELD_IN_MANIFEST;

        // settle the appeal bond: the challenger gets it back only if the ruling went their way
        bool challengerWon = c.challenger == c.reporter ? verdict == Verdict.Upheld : verdict != Verdict.Upheld;
        if (challengerWon) {
            vault.releaseStake(c.challenger, c.challengeBond, _ref(caseId, "CHALLENGE"));
        } else {
            vault.slash(c.challenger, c.challengeBond, address(0), _ref(caseId, "CHALLENGE"));
        }
        _finalize(caseId, verdict, flag, true, true);
    }

    // ---------------------------------------------------------------- resolution

    function resolveCase(uint256 caseId) external {
        Case storage c = _cases[caseId];
        if (c.status == Status.Decided) {
            if (block.timestamp < c.challengeEnds) revert TooEarly();
            _finalize(caseId, c.proposed, c.payloadInManifest, true, false);
        } else if (c.status == Status.Open) {
            // no auditor quorum in time: not enough support, but NOT evidence of bad faith
            if (block.timestamp <= c.votingEnds) revert TooEarly();
            _finalize(caseId, Verdict.Rejected, false, false, false);
        } else {
            revert BadStatus();
        }
    }

    /// @param consensus false when the case timed out without auditor quorum: votes are then
    ///        released without reward or penalty (no reference outcome to be coherent with).
    /// @param appealed true when the outcome is an arbitrator ruling on an appeal (see _settleVoters).
    function _finalize(uint256 caseId, Verdict verdict, bool payloadInManifest, bool consensus, bool appealed)
        internal
    {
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
        _settleVoters(caseId, verdict, consensus, appealed);
        emit CaseResolved(caseId, verdict, payloadInManifest);
    }

    /// @dev Coherent voters: bond back + voterReward from the bounty pool.
    ///      Incoherent voters are slashed ONLY when an appeal overturned them (the arbitrator ruled
    ///      against their vote). In an undisputed case an honest minority just gets the bond back,
    ///      without reward: dissent is not punished, so auditors have no reason to herd.
    function _settleVoters(uint256 caseId, Verdict outcome, bool consensus, bool appealed) internal {
        address[] storage vs = _voters[caseId];
        bytes32 ref = _ref(caseId, "VOTE");
        for (uint256 i; i < vs.length; ++i) {
            address a = vs[i];
            if (!consensus || voteOf[caseId][a] == outcome) {
                if (voteBond > 0) vault.releaseStake(a, voteBond, ref);
                uint256 paid = consensus && voterReward > 0 ? vault.payBounty(a, voterReward, ref) : 0;
                emit VoterSettled(caseId, a, true, paid);
            } else if (!appealed) {
                if (voteBond > 0) vault.releaseStake(a, voteBond, ref);
                emit VoterSettled(caseId, a, false, 0);
            } else {
                uint256 s = voteBond > 0 ? vault.slash(a, voteBond, address(0), ref) : 0;
                emit VoterSettled(caseId, a, false, s);
            }
        }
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

    function getVoters(uint256 caseId) external view returns (address[] memory) {
        return _voters[caseId];
    }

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
