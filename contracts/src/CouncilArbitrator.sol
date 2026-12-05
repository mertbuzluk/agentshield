// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {SecurityCouncil} from "./SecurityCouncil.sol";
import {IArbitrator, IArbitrable} from "./interfaces/IArbitration.sol";

/// @title CouncilArbitrator
/// @notice Default ERC-792 arbitrator: the security council, but behind a public timelock.
///         A ruling that reaches the council threshold is only QUEUED; it executes after
///         `rulingDelay`, so every party and observer sees it coming. During the delay a council
///         member can withdraw their confirmation, which un-queues the ruling if it drops below
///         the threshold. The council can therefore not rule instantly or in secret, and the
///         whole arbitrator can be swapped for Kleros / a UMA adapter at deployment.
contract CouncilArbitrator is IArbitrator {
    struct Dispute {
        IArbitrable arbitrable;
        uint256 choices;
        uint256 queuedRuling; // 0 = nothing queued
        uint64 executableAt;
        bool ruled;
    }

    SecurityCouncil public immutable council;
    uint64 public immutable rulingDelay;

    Dispute[] internal _disputes;
    mapping(uint256 => mapping(uint256 => uint8)) public confirmations; // dispute => ruling => count
    mapping(uint256 => mapping(address => uint256)) public confirmedRuling; // dispute => member => ruling

    event RulingConfirmed(uint256 indexed disputeID, address indexed member, uint256 ruling, uint8 confirmations);
    event RulingWithdrawn(uint256 indexed disputeID, address indexed member, uint256 ruling);
    event RulingQueued(uint256 indexed disputeID, uint256 ruling, uint64 executableAt);
    event RulingUnqueued(uint256 indexed disputeID, uint256 ruling);
    event RulingExecuted(uint256 indexed disputeID, uint256 ruling);

    error NotCouncil();
    error BadRuling();
    error AlreadyRuled();
    error AlreadyConfirmed();
    error NothingQueued();
    error TooEarly();
    error UnknownDispute();

    constructor(SecurityCouncil _council, uint64 _rulingDelay) {
        council = _council;
        rulingDelay = _rulingDelay;
    }

    function arbitrationCost(bytes calldata) external pure returns (uint256) {
        return 0;
    }

    function createDispute(uint256 choices, bytes calldata) external payable returns (uint256 disputeID) {
        disputeID = _disputes.length;
        _disputes.push(
            Dispute({arbitrable: IArbitrable(msg.sender), choices: choices, queuedRuling: 0, executableAt: 0, ruled: false})
        );
        emit DisputeCreation(disputeID, msg.sender);
    }

    /// @notice Council member backs `ruling` (1..choices; 0 = refuse to arbitrate).
    function confirmRuling(uint256 disputeID, uint256 ruling) external {
        Dispute storage d = _get(disputeID);
        if (!council.isMember(msg.sender)) revert NotCouncil();
        if (d.ruled) revert AlreadyRuled();
        if (ruling > d.choices) revert BadRuling();
        if (confirmedRuling[disputeID][msg.sender] != 0) revert AlreadyConfirmed();
        // store ruling+1 so that ruling 0 ("refuse") is distinguishable from "no confirmation"
        confirmedRuling[disputeID][msg.sender] = ruling + 1;
        uint8 n = ++confirmations[disputeID][ruling];
        emit RulingConfirmed(disputeID, msg.sender, ruling, n);
        if (n >= council.threshold() && d.executableAt == 0) {
            d.queuedRuling = ruling + 1;
            d.executableAt = uint64(block.timestamp) + rulingDelay;
            emit RulingQueued(disputeID, ruling, d.executableAt);
        }
    }

    /// @notice Change of mind during the timelock. Un-queues the ruling if support drops below threshold.
    function withdrawConfirmation(uint256 disputeID) external {
        Dispute storage d = _get(disputeID);
        if (d.ruled) revert AlreadyRuled();
        uint256 stored = confirmedRuling[disputeID][msg.sender];
        if (stored == 0) revert NothingQueued();
        uint256 ruling = stored - 1;
        confirmedRuling[disputeID][msg.sender] = 0;
        confirmations[disputeID][ruling] -= 1;
        emit RulingWithdrawn(disputeID, msg.sender, ruling);
        if (d.queuedRuling == stored && confirmations[disputeID][ruling] < council.threshold()) {
            d.queuedRuling = 0;
            d.executableAt = 0;
            emit RulingUnqueued(disputeID, ruling);
        }
    }

    /// @notice Anyone can execute a queued ruling once the timelock has passed.
    function executeRuling(uint256 disputeID) external {
        Dispute storage d = _get(disputeID);
        if (d.ruled) revert AlreadyRuled();
        if (d.queuedRuling == 0) revert NothingQueued();
        if (block.timestamp < d.executableAt) revert TooEarly();
        d.ruled = true;
        uint256 ruling = d.queuedRuling - 1;
        emit RulingExecuted(disputeID, ruling);
        d.arbitrable.rule(disputeID, ruling);
    }

    function getDispute(uint256 disputeID) external view returns (Dispute memory) {
        return _get(disputeID);
    }

    function disputeCount() external view returns (uint256) {
        return _disputes.length;
    }

    function _get(uint256 disputeID) internal view returns (Dispute storage) {
        if (disputeID >= _disputes.length) revert UnknownDispute();
        return _disputes[disputeID];
    }
}
