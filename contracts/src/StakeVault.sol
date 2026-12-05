// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {SecurityCouncil} from "./SecurityCouncil.sol";

/// @title StakeVault
/// @notice Holds auditor stakes, reporter bonds and publisher challenge bonds in native MON.
///         Balances are split into `free` (withdrawable) and `locked` (at risk in an obligation).
///         Only registered managers (ToolRegistry, ThreatCaseManager) can lock, release or slash.
contract StakeVault {
    struct Account {
        uint256 free;
        uint256 locked;
    }

    address public owner;
    uint256 public immutable minAuditorStake;
    uint256 public bountyPool;

    mapping(address => Account) public accounts;
    mapping(address => bool) public isManager;
    mapping(address => bool) public isAuditor;
    address[] internal _auditorList;
    mapping(address => bool) internal _everJoined; // every address that ever joined (for dashboards / indexers)
    /// @notice Sybil resistance: staking alone does not make you an auditor. An M-of-N council
    ///         accreditation (KYB / track record off-chain) is required, and can be withdrawn.
    SecurityCouncil public immutable council;
    mapping(address => bool) public accredited;
    mapping(bytes32 => mapping(address => bool)) public accreditConfirmed;
    mapping(bytes32 => uint8) public accreditConfirmations;
    mapping(address => uint256) public accreditNonce;

    event BondDeposited(address indexed account, uint256 amount);
    event StakeLocked(address indexed account, uint256 amount, bytes32 indexed ref);
    event StakeReleased(address indexed account, uint256 amount, bytes32 indexed ref);
    event StakeSlashed(address indexed account, uint256 amount, address indexed recipient, bytes32 indexed ref);
    event StakeWithdrawn(address indexed account, uint256 amount);
    event AuditorJoined(address indexed auditor, uint256 stake);
    event AuditorLeft(address indexed auditor);
    event BountyFunded(address indexed from, uint256 amount);
    event BountyPaid(address indexed to, uint256 amount, bytes32 indexed ref);
    event ManagerSet(address indexed manager, bool enabled);
    event AuditorAccredited(address indexed auditor, bool accredited);

    error NotOwner();
    error NotManager();
    error Insufficient();
    error AlreadyAuditor();
    error NotAuditor();
    error TransferFailed();
    error NotCouncil();
    error AlreadyConfirmed();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    modifier onlyManager() {
        if (!isManager[msg.sender]) revert NotManager();
        _;
    }

    constructor(uint256 _minAuditorStake, SecurityCouncil _council) {
        owner = msg.sender;
        minAuditorStake = _minAuditorStake;
        council = _council;
    }

    /// @notice Council member votes to (dis)accredit an auditor; applies at the council threshold.
    function setAccreditation(address auditor, bool value) external {
        if (!council.isMember(msg.sender)) revert NotCouncil();
        bytes32 id = keccak256(abi.encode(auditor, value, accreditNonce[auditor]));
        if (accreditConfirmed[id][msg.sender]) revert AlreadyConfirmed();
        accreditConfirmed[id][msg.sender] = true;
        if (++accreditConfirmations[id] < council.threshold()) return;
        accreditNonce[auditor] += 1;
        accredited[auditor] = value;
        emit AuditorAccredited(auditor, value);
    }

    function setManager(address manager, bool enabled) external onlyOwner {
        isManager[manager] = enabled;
        emit ManagerSet(manager, enabled);
    }

    /// @notice Renounce admin once managers are wired (keeps the vault ungoverned afterwards).
    function renounceOwnership() external onlyOwner {
        owner = address(0);
    }

    // ---------------------------------------------------------------- deposits

    function depositBond() external payable {
        accounts[msg.sender].free += msg.value;
        emit BondDeposited(msg.sender, msg.value);
    }

    /// @notice Used by managers to deposit `msg.value` on behalf of `account` (e.g. payable reportThreat).
    function depositFor(address account) external payable onlyManager {
        accounts[account].free += msg.value;
        emit BondDeposited(account, msg.value);
    }

    function fundBountyPool() external payable {
        bountyPool += msg.value;
        emit BountyFunded(msg.sender, msg.value);
    }

    function withdrawStake(uint256 amount) external {
        Account storage a = accounts[msg.sender];
        if (a.free < amount) revert Insufficient();
        a.free -= amount;
        emit StakeWithdrawn(msg.sender, amount);
        _send(msg.sender, amount);
    }

    // ---------------------------------------------------------------- auditors

    /// @notice Join the auditor set: deposit (optional) and lock `minAuditorStake` as base stake.
    function joinAuditors() external payable {
        if (isAuditor[msg.sender]) revert AlreadyAuditor();
        Account storage a = accounts[msg.sender];
        a.free += msg.value;
        if (a.free < minAuditorStake) revert Insufficient();
        a.free -= minAuditorStake;
        a.locked += minAuditorStake;
        isAuditor[msg.sender] = true;
        if (!_everJoined[msg.sender]) {
            _everJoined[msg.sender] = true;
            _auditorList.push(msg.sender);
        }
        emit AuditorJoined(msg.sender, minAuditorStake);
        emit StakeLocked(msg.sender, minAuditorStake, keccak256("AUDITOR_BASE"));
    }

    /// @notice Leave the auditor set. Only the base stake is released; stake locked for open
    ///         approvals stays locked until the managers release it.
    function leaveAuditors() external {
        if (!isAuditor[msg.sender]) revert NotAuditor();
        Account storage a = accounts[msg.sender];
        uint256 base = a.locked < minAuditorStake ? a.locked : minAuditorStake;
        isAuditor[msg.sender] = false;
        a.locked -= base;
        a.free += base;
        emit AuditorLeft(msg.sender);
        emit StakeReleased(msg.sender, base, keccak256("AUDITOR_BASE"));
    }

    /// @notice An auditor is active while still holding at least the minimum locked stake.
    function isActiveAuditor(address account) public view returns (bool) {
        return isAuditor[account] && accredited[account] && accounts[account].locked >= minAuditorStake;
    }

    // ---------------------------------------------------------------- manager ops

    function lockStake(address account, uint256 amount, bytes32 ref) external onlyManager {
        Account storage a = accounts[account];
        if (a.free < amount) revert Insufficient();
        a.free -= amount;
        a.locked += amount;
        emit StakeLocked(account, amount, ref);
    }

    function releaseStake(address account, uint256 amount, bytes32 ref) external onlyManager {
        Account storage a = accounts[account];
        if (a.locked < amount) revert Insufficient();
        a.locked -= amount;
        a.free += amount;
        emit StakeReleased(account, amount, ref);
    }

    /// @notice Slash up to `amount` of locked stake. `recipient == address(0)` sends it to the bounty pool.
    /// @return slashed the amount actually slashed (capped by the locked balance).
    function slash(address account, uint256 amount, address recipient, bytes32 ref)
        external
        onlyManager
        returns (uint256 slashed)
    {
        Account storage a = accounts[account];
        slashed = amount > a.locked ? a.locked : amount;
        a.locked -= slashed;
        emit StakeSlashed(account, slashed, recipient, ref);
        if (recipient == address(0)) {
            bountyPool += slashed;
        } else {
            accounts[recipient].free += slashed;
        }
    }

    /// @notice Pay up to `amount` from the bounty pool into `to`'s free balance.
    function payBounty(address to, uint256 amount, bytes32 ref) external onlyManager returns (uint256 paid) {
        paid = amount > bountyPool ? bountyPool : amount;
        bountyPool -= paid;
        accounts[to].free += paid;
        emit BountyPaid(to, paid, ref);
    }

    function getAuditors() external view returns (address[] memory) {
        return _auditorList;
    }

    function balanceOf(address account) external view returns (uint256 free, uint256 locked) {
        Account storage a = accounts[account];
        return (a.free, a.locked);
    }

    function _send(address to, uint256 amount) private {
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert TransferFailed();
    }
}
