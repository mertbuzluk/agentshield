// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title SecurityCouncil
/// @notice Minimal M-of-N council used for emergency quarantine, auditor accreditation and dispute
///         arbitration. Confirmations are tracked by the consuming contracts; this contract answers
///         "who is a member" and "what is the threshold". Swappable later for UMA/Kleros.
///
///         Membership is not frozen forever, but it cannot be changed quietly either: replacing a
///         member needs `threshold` members AND a public ROTATION_DELAY before it takes effect, so
///         auditors, publishers and connected organisations see every change coming (and can exit
///         or re-configure their proxies) before a new member can act.
contract SecurityCouncil {
    uint64 public constant ROTATION_DELAY = 2 days;

    address[] public members;
    mapping(address => bool) public isMember;
    uint8 public immutable threshold;

    struct Rotation {
        address remove;
        address add;
        uint8 confirmations;
        uint64 readyAt; // 0 until the threshold is reached
        bool executed;
    }

    uint256 public rotationNonce;
    mapping(bytes32 => Rotation) public rotations;
    mapping(bytes32 => mapping(address => bool)) public rotationConfirmed;

    event RotationConfirmed(bytes32 indexed id, address indexed member, address remove, address add, uint8 confirmations);
    event RotationScheduled(bytes32 indexed id, address remove, address add, uint64 readyAt);
    event MemberReplaced(bytes32 indexed id, address indexed removed, address indexed added);

    error BadConfig();
    error NotMember();
    error AlreadyConfirmed();
    error NotScheduled();
    error TooEarly();
    error StaleRotation();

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

    function rotationId(address remove, address add) public view returns (bytes32) {
        return keccak256(abi.encode(remove, add, rotationNonce));
    }

    /// @notice A member supports replacing `remove` with `add`. At `threshold` confirmations the
    ///         change is scheduled; it can be executed by anyone after ROTATION_DELAY.
    function confirmRotation(address remove, address add) external returns (bytes32 id) {
        if (!isMember[msg.sender]) revert NotMember();
        if (!isMember[remove] || add == address(0) || isMember[add]) revert BadConfig();
        id = rotationId(remove, add);
        Rotation storage r = rotations[id];
        if (rotationConfirmed[id][msg.sender]) revert AlreadyConfirmed();
        rotationConfirmed[id][msg.sender] = true;
        r.remove = remove;
        r.add = add;
        r.confirmations += 1;
        emit RotationConfirmed(id, msg.sender, remove, add, r.confirmations);
        if (r.readyAt == 0 && r.confirmations >= threshold) {
            r.readyAt = uint64(block.timestamp) + ROTATION_DELAY;
            emit RotationScheduled(id, remove, add, r.readyAt);
        }
    }

    /// @notice Applies a scheduled rotation after its public delay. Any executed rotation bumps the
    ///         nonce, so every other pending proposal must be re-confirmed by the new council.
    function executeRotation(address remove, address add) external {
        bytes32 id = rotationId(remove, add);
        Rotation storage r = rotations[id];
        if (r.readyAt == 0) revert NotScheduled();
        if (block.timestamp < r.readyAt) revert TooEarly();
        if (r.executed || !isMember[remove] || isMember[add]) revert StaleRotation();
        r.executed = true;
        rotationNonce += 1;
        isMember[remove] = false;
        isMember[add] = true;
        for (uint256 i; i < members.length; ++i) {
            if (members[i] == remove) {
                members[i] = add;
                break;
            }
        }
        emit MemberReplaced(id, remove, add);
    }

    function memberCount() external view returns (uint256) {
        return members.length;
    }

    function getMembers() external view returns (address[] memory) {
        return members;
    }
}
