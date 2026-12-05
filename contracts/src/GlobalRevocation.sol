// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {SecurityCouncil} from "./SecurityCouncil.sol";
import {ToolRegistry} from "./ToolRegistry.sol";

/// @title GlobalRevocation
/// @notice The shared kill-switch. Proxies of every connected organisation subscribe to the events
///         of this contract (read-only, so their tool usage never touches the chain).
///         - Emergency quarantine: M-of-N council, time-boxed, at most MAX_EXTENSIONS extensions,
///           must reference an open threat case (no case => no quarantine).
///         - Final revocation / restoration: only the ThreatCaseManager, after due process.
///         Everything is scoped to one exact manifest hash, never to a whole tool or publisher.
contract GlobalRevocation {
    enum State {
        None,
        Quarantined,
        Revoked
    }

    enum EffectiveStatus {
        Unknown,
        Pending,
        Approved,
        Quarantined,
        Revoked
    }

    struct Record {
        State state;
        bytes32 toolId;
        uint256 caseId;
        uint64 quarantinedAt;
        uint64 quarantineUntil;
        uint64 revokedAt;
        uint8 extensions;
        bytes32 reasonHash;
    }

    uint8 public constant MAX_EXTENSIONS = 2;

    SecurityCouncil public immutable council;
    ToolRegistry public immutable registry;
    uint64 public immutable maxQuarantine;
    address public caseManager;
    address public immutable deployer;

    mapping(bytes32 => Record) internal _records; // manifestHash => record
    mapping(bytes32 => mapping(address => bool)) public confirmed; // actionId => member => confirmed
    mapping(bytes32 => uint8) public confirmations; // actionId => count
    mapping(bytes32 => bool) public executed; // actionId => executed
    mapping(bytes32 => uint256) public actionNonce; // manifestHash => nonce (actions can repeat)

    event QuarantineConfirmed(bytes32 indexed manifestHash, address indexed member, uint8 confirmations);
    event VersionQuarantined(
        bytes32 indexed toolId, bytes32 indexed manifestHash, uint256 indexed caseId, uint64 until
    );
    event QuarantineExtended(bytes32 indexed manifestHash, uint64 until, bytes32 reasonHash);
    event VersionRevoked(bytes32 indexed toolId, bytes32 indexed manifestHash, uint256 indexed caseId);
    event VersionRestored(bytes32 indexed toolId, bytes32 indexed manifestHash, uint256 indexed caseId);

    error NotCouncil();
    error NotCaseManager();
    error AlreadyConfirmed();
    error AlreadyRevoked();
    error NotQuarantined();
    error TooManyExtensions();
    error BadDuration();
    error AlreadySet();
    error CaseNotOpen();

    modifier onlyCouncil() {
        if (!council.isMember(msg.sender)) revert NotCouncil();
        _;
    }

    modifier onlyCaseManager() {
        if (msg.sender != caseManager) revert NotCaseManager();
        _;
    }

    constructor(SecurityCouncil _council, ToolRegistry _registry, uint64 _maxQuarantine) {
        council = _council;
        registry = _registry;
        maxQuarantine = _maxQuarantine;
        deployer = msg.sender;
    }

    function setCaseManager(address _caseManager) external {
        if (msg.sender != deployer || caseManager != address(0)) revert AlreadySet();
        caseManager = _caseManager;
    }

    // ---------------------------------------------------------------- emergency quarantine

    /// @notice Council member confirms a quarantine. Executes when `threshold` members agree.
    function quarantineVersion(bytes32 toolId, bytes32 manifestHash, uint256 caseId, uint64 duration)
        external
        onlyCouncil
    {
        if (duration == 0 || duration > maxQuarantine) revert BadDuration();
        if (!ICaseView(caseManager).isOpenCaseFor(caseId, manifestHash)) revert CaseNotOpen();
        Record storage r = _records[manifestHash];
        if (r.state == State.Revoked) revert AlreadyRevoked();

        bytes32 actionId =
            keccak256(abi.encode("QUARANTINE", toolId, manifestHash, caseId, duration, actionNonce[manifestHash]));
        if (!_confirm(actionId)) {
            emit QuarantineConfirmed(manifestHash, msg.sender, confirmations[actionId]);
            return;
        }
        emit QuarantineConfirmed(manifestHash, msg.sender, confirmations[actionId]);
        actionNonce[manifestHash] += 1;

        r.state = State.Quarantined;
        r.toolId = toolId;
        r.caseId = caseId;
        r.quarantinedAt = uint64(block.timestamp);
        r.quarantineUntil = uint64(block.timestamp) + duration;
        r.extensions = 0;
        emit VersionQuarantined(toolId, manifestHash, caseId, r.quarantineUntil);
    }

    function extendQuarantine(bytes32 manifestHash, uint64 extra, bytes32 reasonHash) external onlyCouncil {
        Record storage r = _records[manifestHash];
        if (!_isQuarantined(r)) revert NotQuarantined();
        if (r.extensions >= MAX_EXTENSIONS) revert TooManyExtensions();
        if (extra == 0 || extra > maxQuarantine) revert BadDuration();

        bytes32 actionId = keccak256(abi.encode("EXTEND", manifestHash, extra, reasonHash, actionNonce[manifestHash]));
        if (!_confirm(actionId)) return;
        actionNonce[manifestHash] += 1;

        r.extensions += 1;
        r.quarantineUntil += extra;
        r.reasonHash = reasonHash;
        emit QuarantineExtended(manifestHash, r.quarantineUntil, reasonHash);
    }

    // ---------------------------------------------------------------- due-process outcomes

    /// @notice Automatic quarantine once independent staked auditors reach an Upheld quorum, so the
    ///         council is not needed on the happy path (it only handles emergencies and appeals).
    function caseQuarantine(bytes32 toolId, bytes32 manifestHash, uint256 caseId, uint64 duration)
        external
        onlyCaseManager
    {
        Record storage r = _records[manifestHash];
        if (r.state == State.Revoked) return;
        if (duration > maxQuarantine) duration = maxQuarantine;
        uint64 until = uint64(block.timestamp) + duration;
        if (_isQuarantined(r) && r.quarantineUntil >= until) return;
        if (!_isQuarantined(r)) r.quarantinedAt = uint64(block.timestamp);
        r.state = State.Quarantined;
        r.toolId = toolId;
        r.caseId = caseId;
        r.quarantineUntil = until;
        emit VersionQuarantined(toolId, manifestHash, caseId, until);
    }

    function revokeVersion(bytes32 toolId, bytes32 manifestHash, uint256 caseId) external onlyCaseManager {
        Record storage r = _records[manifestHash];
        r.state = State.Revoked;
        r.toolId = toolId;
        r.caseId = caseId;
        r.revokedAt = uint64(block.timestamp);
        emit VersionRevoked(toolId, manifestHash, caseId);
    }

    function restoreVersion(bytes32 toolId, bytes32 manifestHash, uint256 caseId) external onlyCaseManager {
        Record storage r = _records[manifestHash];
        bool wasActive = r.state == State.Revoked || _isQuarantined(r);
        r.state = State.None;
        r.quarantineUntil = 0;
        r.caseId = caseId;
        if (wasActive) emit VersionRestored(toolId, manifestHash, caseId);
    }

    // ---------------------------------------------------------------- views

    function isRevoked(bytes32 manifestHash) external view returns (bool) {
        return _records[manifestHash].state == State.Revoked;
    }

    function isQuarantined(bytes32 manifestHash) external view returns (bool) {
        return _isQuarantined(_records[manifestHash]);
    }

    /// @notice True if proxies must block this hash right now.
    function isBlocked(bytes32 manifestHash) public view returns (bool) {
        Record storage r = _records[manifestHash];
        return r.state == State.Revoked || _isQuarantined(r);
    }

    function getRevocationDetails(bytes32 manifestHash) external view returns (Record memory) {
        return _records[manifestHash];
    }

    /// @notice Single call the proxy uses: registry status merged with kill-switch state.
    function statusOf(bytes32 manifestHash) public view returns (EffectiveStatus) {
        Record storage r = _records[manifestHash];
        if (r.state == State.Revoked) return EffectiveStatus.Revoked;
        if (_isQuarantined(r)) return EffectiveStatus.Quarantined;
        ToolRegistry.VersionStatus s = registry.getVersionStatus(manifestHash);
        if (s == ToolRegistry.VersionStatus.Approved) {
            // approved update still in its cooling-off window counts as Pending
            return registry.isEffective(manifestHash) ? EffectiveStatus.Approved : EffectiveStatus.Pending;
        }
        if (s == ToolRegistry.VersionStatus.Pending) return EffectiveStatus.Pending;
        return EffectiveStatus.Unknown;
    }

    /// @notice Newest approved, not-blocked version of a tool: the proxy's automatic rollback target.
    function safeFallback(bytes32 toolId) external view returns (bytes32 manifestHash, string memory endpoint) {
        bytes32[] memory hist = registry.getApprovedHistory(toolId);
        for (uint256 i = hist.length; i > 0; --i) {
            bytes32 h = hist[i - 1];
            if (!isBlocked(h) && registry.isEffective(h)) {
                return (h, registry.getVersion(h).endpoint);
            }
        }
        return (bytes32(0), "");
    }

    function _isQuarantined(Record storage r) internal view returns (bool) {
        return r.state == State.Quarantined && r.quarantineUntil > block.timestamp;
    }

    function _confirm(bytes32 actionId) internal returns (bool ready) {
        if (executed[actionId]) revert AlreadyConfirmed();
        if (confirmed[actionId][msg.sender]) revert AlreadyConfirmed();
        confirmed[actionId][msg.sender] = true;
        confirmations[actionId] += 1;
        if (confirmations[actionId] >= council.threshold()) {
            executed[actionId] = true;
            return true;
        }
        return false;
    }
}

interface ICaseView {
    function isOpenCaseFor(uint256 caseId, bytes32 manifestHash) external view returns (bool);
}
