// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Read-side subset of ERC-8257 (Agent Tool Registry, interface id 0xf1dc8075).
///         manifestHash = keccak256(JCS(manifest)) per the spec.
interface IERC8257ToolRegistry {
    struct ToolConfig {
        address creator;
        string metadataURI;
        bytes32 manifestHash;
        address accessPredicate;
    }

    function getToolConfig(uint256 toolId) external view returns (ToolConfig memory);
    function toolCount() external view returns (uint256);
}
