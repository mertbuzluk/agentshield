// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice ERC-792 (Kleros) arbitration interfaces, the subset AgentShield uses. Any ERC-792
///         arbitrator (Kleros Court, a UMA-backed adapter, or the CouncilArbitrator shipped here)
///         can settle appeals without changing ThreatCaseManager.
interface IArbitrator {
    event DisputeCreation(uint256 indexed disputeID, address indexed arbitrable);

    function createDispute(uint256 choices, bytes calldata extraData) external payable returns (uint256 disputeID);
    function arbitrationCost(bytes calldata extraData) external view returns (uint256 cost);
}

interface IArbitrable {
    event Ruling(address indexed arbitrator, uint256 indexed disputeID, uint256 ruling);

    function rule(uint256 disputeID, uint256 ruling) external;
}
