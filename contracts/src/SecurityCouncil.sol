// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title SecurityCouncil
/// @notice Minimal M-of-N council used for emergency quarantine and dispute arbitration.
///         Confirmations are tracked by the consuming contract; this contract only answers
///         "who is a member" and "what is the threshold". Swappable later for UMA/Kleros.
contract SecurityCouncil {
    address[] public members;
    mapping(address => bool) public isMember;
    uint8 public immutable threshold;

    error BadConfig();

    constructor(address[] memory _members, uint8 _threshold) {
        if (_threshold == 0 || _threshold > _members.length) revert BadConfig();
        for (uint256 i; i < _members.length; ++i) {
            address m = _members[i];
            if (m == address(0) || isMember[m]) revert BadConfig();
            isMember[m] = true;
            members.push(m);
        }
        threshold = _threshold;
    }

    function memberCount() external view returns (uint256) {
        return members.length;
    }

    function getMembers() external view returns (address[] memory) {
        return members;
    }
}
