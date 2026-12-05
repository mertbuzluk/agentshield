// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {StakeVault} from "./StakeVault.sol";

/// @title ToolRegistry
/// @notice Content-addressed registry of MCP tool versions. A version IS its manifest hash
///         (SHA-256 of the canonical tool manifest); the human label ("1.1") is only a claim.
///         Auditors with active stake approve exact hashes and lock an approval bond that can be
///         slashed if the approved bytes are later proven to contain the malicious payload.
contract ToolRegistry {
    enum VersionStatus {
        Unknown,
        Pending,
        Approved
    }

    struct Tool {
        address publisher;
        string name;
        string metadataURI;
        bytes32 latestApproved;
        uint64 createdAt;
        bool exists;
    }

    struct Version {
        bytes32 toolId;
        bytes32 manifestHash;
        bytes32 packageHash; // optional: npm integrity / OCI digest / git commit of the artifact
        string label; // publisher-claimed version label, informational only
        string endpoint; // immutable endpoint or package ref serving exactly this manifest
        VersionStatus status;
        uint32 approvalCount;
        uint64 publishedAt;
        uint64 approvedAt;
        uint64 effectiveAt; // updates only take effect after the cooling-off window (TUF-style)
    }

    struct Approval {
        address auditor;
        bytes32 reportHash; // hash of the signed off-chain audit report
        string reportURI;
        uint64 at;
    }

    StakeVault public immutable vault;
    uint8 public immutable requiredApprovals;
    uint256 public immutable approvalBond;
    /// @notice Cooling-off window for UPDATES of a tool that already has an approved version.
    ///         A stolen publisher key + one careless auditor cannot push a new version live instantly:
    ///         during this window any connected org can report it and get it frozen first.
    uint64 public immutable updateDelay;
    address public caseManager;
    address public immutable deployer;

    mapping(bytes32 => Tool) public tools;
    bytes32[] public toolIds;
    mapping(bytes32 => Version) public versions; // manifestHash => Version
    mapping(bytes32 => bytes32[]) internal _toolVersions; // toolId => hashes
    mapping(bytes32 => bytes32[]) internal _approvedHistory; // toolId => approved hashes (oldest first)
    mapping(bytes32 => Approval[]) internal _approvals; // manifestHash => approvals
    mapping(bytes32 => mapping(address => bool)) public isApprover; // manifestHash => auditor => approved
    mapping(bytes32 => mapping(address => bool)) public approvalBondLocked; // hash => auditor => still locked

    event ToolRegistered(bytes32 indexed toolId, address indexed publisher, string name, string metadataURI);
    event VersionPublished(
        bytes32 indexed toolId, bytes32 indexed manifestHash, bytes32 packageHash, string label, string endpoint
    );
    event VersionApprovalSubmitted(
        bytes32 indexed toolId, bytes32 indexed manifestHash, address indexed auditor, bytes32 reportHash, string reportURI
    );
    event VersionApproved(bytes32 indexed toolId, bytes32 indexed manifestHash, uint32 approvals);
    event ApprovalBondReleased(bytes32 indexed manifestHash, address indexed auditor);

    error NotPublisher();
    error ToolExists();
    error UnknownTool();
    error VersionExists();
    error UnknownVersion();
    error NotAuditor();
    error AlreadyApproved();
    error SelfAudit();
    error NotCaseManager();
    error AlreadySet();

    constructor(StakeVault _vault, uint8 _requiredApprovals, uint256 _approvalBond, uint64 _updateDelay) {
        vault = _vault;
        requiredApprovals = _requiredApprovals;
        approvalBond = _approvalBond;
        updateDelay = _updateDelay;
        deployer = msg.sender;
    }

    function setCaseManager(address _caseManager) external {
        if (msg.sender != deployer || caseManager != address(0)) revert AlreadySet();
        caseManager = _caseManager;
    }

    function toolIdOf(address publisher, string memory name) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(publisher, "/", name));
    }

    // ---------------------------------------------------------------- publisher

    function registerTool(string calldata name, string calldata metadataURI) external returns (bytes32 toolId) {
        toolId = toolIdOf(msg.sender, name);
        if (tools[toolId].exists) revert ToolExists();
        tools[toolId] = Tool({
            publisher: msg.sender,
            name: name,
            metadataURI: metadataURI,
            latestApproved: bytes32(0),
            createdAt: uint64(block.timestamp),
            exists: true
        });
        toolIds.push(toolId);
        emit ToolRegistered(toolId, msg.sender, name, metadataURI);
    }

    function publishVersion(
        bytes32 toolId,
        bytes32 manifestHash,
        bytes32 packageHash,
        string calldata label,
        string calldata endpoint
    ) external {
        Tool storage t = tools[toolId];
        if (!t.exists) revert UnknownTool();
        if (t.publisher != msg.sender) revert NotPublisher();
        if (versions[manifestHash].status != VersionStatus.Unknown) revert VersionExists();
        versions[manifestHash] = Version({
            toolId: toolId,
            manifestHash: manifestHash,
            packageHash: packageHash,
            label: label,
            endpoint: endpoint,
            status: VersionStatus.Pending,
            approvalCount: 0,
            publishedAt: uint64(block.timestamp),
            approvedAt: 0,
            effectiveAt: 0
        });
        _toolVersions[toolId].push(manifestHash);
        emit VersionPublished(toolId, manifestHash, packageHash, label, endpoint);
    }

    // ---------------------------------------------------------------- auditor

    /// @notice Approve an exact manifest hash. Locks `approvalBond` of the auditor's free stake.
    function approveVersion(bytes32 manifestHash, bytes32 reportHash, string calldata reportURI) external {
        Version storage v = versions[manifestHash];
        if (v.status == VersionStatus.Unknown) revert UnknownVersion();
        if (!vault.isActiveAuditor(msg.sender)) revert NotAuditor();
        if (tools[v.toolId].publisher == msg.sender) revert SelfAudit();
        if (isApprover[manifestHash][msg.sender]) revert AlreadyApproved();

        bytes32 ref = keccak256(abi.encodePacked("APPROVAL", manifestHash));
        if (approvalBond > 0) {
            vault.lockStake(msg.sender, approvalBond, ref);
            approvalBondLocked[manifestHash][msg.sender] = true;
        }
        isApprover[manifestHash][msg.sender] = true;
        _approvals[manifestHash].push(
            Approval({auditor: msg.sender, reportHash: reportHash, reportURI: reportURI, at: uint64(block.timestamp)})
        );
        v.approvalCount += 1;
        emit VersionApprovalSubmitted(v.toolId, manifestHash, msg.sender, reportHash, reportURI);

        if (v.status == VersionStatus.Pending && v.approvalCount >= requiredApprovals) {
            v.status = VersionStatus.Approved;
            v.approvedAt = uint64(block.timestamp);
            bool isUpdate = tools[v.toolId].latestApproved != bytes32(0);
            v.effectiveAt = uint64(block.timestamp) + (isUpdate ? updateDelay : 0);
            tools[v.toolId].latestApproved = manifestHash;
            _approvedHistory[v.toolId].push(manifestHash);
            emit VersionApproved(v.toolId, manifestHash, v.approvalCount);
        }
    }

    /// @notice Called by the case manager once a case about `manifestHash` is settled, or by an
    ///         auditor after the bond period when no case is open (kept simple: case manager only).
    function releaseApprovalBond(bytes32 manifestHash, address auditor) external {
        if (msg.sender != caseManager) revert NotCaseManager();
        _releaseBond(manifestHash, auditor);
    }

    /// @notice Marks the approval bond as consumed after the case manager slashed it.
    function consumeApprovalBond(bytes32 manifestHash, address auditor) external {
        if (msg.sender != caseManager) revert NotCaseManager();
        approvalBondLocked[manifestHash][auditor] = false;
    }

    function _releaseBond(bytes32 manifestHash, address auditor) internal {
        if (!approvalBondLocked[manifestHash][auditor]) return;
        approvalBondLocked[manifestHash][auditor] = false;
        vault.releaseStake(auditor, approvalBond, keccak256(abi.encodePacked("APPROVAL", manifestHash)));
        emit ApprovalBondReleased(manifestHash, auditor);
    }

    // ---------------------------------------------------------------- views

    function getVersionStatus(bytes32 manifestHash) external view returns (VersionStatus) {
        return versions[manifestHash].status;
    }

    /// @notice Approved AND past its cooling-off window.
    function isEffective(bytes32 manifestHash) public view returns (bool) {
        Version storage v = versions[manifestHash];
        return v.status == VersionStatus.Approved && block.timestamp >= v.effectiveAt;
    }

    function getApprovedHash(bytes32 toolId) external view returns (bytes32) {
        return tools[toolId].latestApproved;
    }

    function getVersion(bytes32 manifestHash) external view returns (Version memory) {
        return versions[manifestHash];
    }

    function getTool(bytes32 toolId) external view returns (Tool memory) {
        return tools[toolId];
    }

    function getToolVersions(bytes32 toolId) external view returns (bytes32[] memory) {
        return _toolVersions[toolId];
    }

    function getApprovedHistory(bytes32 toolId) external view returns (bytes32[] memory) {
        return _approvedHistory[toolId];
    }

    function getApprovals(bytes32 manifestHash) external view returns (Approval[] memory) {
        return _approvals[manifestHash];
    }

    function toolCount() external view returns (uint256) {
        return toolIds.length;
    }

    function getToolIds() external view returns (bytes32[] memory) {
        return toolIds;
    }
}
