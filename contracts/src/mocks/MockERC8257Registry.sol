// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC8257ToolRegistry} from "../interfaces/IERC8257.sol";

/// @notice Minimal ERC-8257 reference registry for local demos/tests (Monad testnet has no
///         canonical ERC-8257 deployment yet). Same storage semantics as the spec: the creator
///         registers and updates (metadataURI, manifestHash); zero hashes are rejected.
contract MockERC8257Registry is IERC8257ToolRegistry {
    mapping(uint256 => ToolConfig) internal _tools;
    uint256 internal _count;

    event ToolRegistered(
        uint256 indexed toolId, address indexed creator, address indexed accessPredicate, string metadataURI, bytes32 manifestHash
    );
    event ToolMetadataUpdated(uint256 indexed toolId, string newURI, bytes32 newHash);

    error ToolNotFound(uint256 toolId);
    error NotToolCreator(uint256 toolId, address caller);
    error InvalidManifestHash();

    function registerTool(string calldata metadataURI, bytes32 manifestHash, address accessPredicate)
        external
        returns (uint256 toolId)
    {
        if (manifestHash == bytes32(0)) revert InvalidManifestHash();
        toolId = ++_count;
        _tools[toolId] = ToolConfig(msg.sender, metadataURI, manifestHash, accessPredicate);
        emit ToolRegistered(toolId, msg.sender, accessPredicate, metadataURI, manifestHash);
    }

    function updateToolMetadata(uint256 toolId, string calldata newURI, bytes32 newHash) external {
        ToolConfig storage t = _tools[toolId];
        if (t.creator == address(0)) revert ToolNotFound(toolId);
        if (t.creator != msg.sender) revert NotToolCreator(toolId, msg.sender);
        if (newHash == bytes32(0)) revert InvalidManifestHash();
        t.metadataURI = newURI;
        t.manifestHash = newHash;
        emit ToolMetadataUpdated(toolId, newURI, newHash);
    }

    function getToolConfig(uint256 toolId) external view returns (ToolConfig memory) {
        if (_tools[toolId].creator == address(0)) revert ToolNotFound(toolId);
        return _tools[toolId];
    }

    function toolCount() external view returns (uint256) {
        return _count;
    }

    function name() external pure returns (string memory) {
        return "MockERC8257Registry";
    }

    function version() external pure returns (string memory) {
        return "1";
    }
}
