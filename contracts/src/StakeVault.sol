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
    /// @notice Sybil resistance: staking alone does not make you an auditor. Accreditation comes
    ///         from PEERS: `SPONSORS_REQUIRED` accredited auditors vouch for a candidate by locking
    ///         `sponsorBond` each, a public `ACCREDIT_DELAY` passes, then anyone finalizes. Sponsors
    ///         lose their bond if the auditor they vouched for is slashed within `SPONSOR_LOCK`.
    ///         The council only bootstraps the first auditors and keeps a veto (M-of-N), it is no
    ///         longer the gatekeeper.
    SecurityCouncil public immutable council;
    uint8 public constant SPONSORS_REQUIRED = 2;
    uint64 public constant ACCREDIT_DELAY = 2 days;
    uint64 public constant SPONSOR_LOCK = 30 days;

    struct Sponsorship {
        uint64 since;
        uint32 epoch; // candidate's sponsorEpoch when sponsored (a veto starts a new epoch)
        uint32 slashesAtStart; // candidate's slashCount when sponsored
        bool active;
    }

    mapping(address => mapping(address => Sponsorship)) public sponsorships; // candidate => sponsor
    mapping(address => uint8) public sponsorCount; // live sponsors in the current epoch
    mapping(address => uint32) public sponsorEpoch;
    mapping(address => uint64) public peerAccreditAt; // 0 = nothing pending
    mapping(address => uint32) public slashCount;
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
    event AuditorSponsored(address indexed candidate, address indexed sponsor, uint8 sponsors);
    event PeerAccreditationQueued(address indexed candidate, uint64 executableAt);
    event SponsorshipReleased(address indexed candidate, address indexed sponsor, bool slashed);

    error NotOwner();
    error NotManager();
    error Insufficient();
    error AlreadyAuditor();
    error NotAuditor();
    error TransferFailed();
    error NotCouncil();
    error AlreadyConfirmed();
    error BadCandidate();
    error TooEarly();
    error NotPending();
    error NoSponsorship();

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
        if (!value) {
            // council veto: cancels any pending peer accreditation, sponsors may take their bond back
            peerAccreditAt[auditor] = 0;
            sponsorCount[auditor] = 0;
            sponsorEpoch[auditor] += 1;
        }
        emit AuditorAccredited(auditor, value);
    }

    // ---------------------------------------------------------------- peer accreditation

    /// @notice Bond each sponsor locks per candidate (equal to the base auditor stake).
    function sponsorBond() public view returns (uint256) {
        return minAuditorStake;
    }

    /// @notice An active accredited auditor vouches for a staked, not-yet-accredited candidate.
    function sponsorAuditor(address candidate) external {
        if (!isActiveAuditor(msg.sender)) revert NotAuditor();
        if (candidate == msg.sender || !isAuditor[candidate] || accredited[candidate]) revert BadCandidate();
        Sponsorship storage sp = sponsorships[candidate][msg.sender];
        if (sp.active) revert AlreadyConfirmed();
        uint256 bond = sponsorBond();
        Account storage a = accounts[msg.sender];
        if (a.free < bond) revert Insufficient();
        a.free -= bond;
        a.locked += bond;
        emit StakeLocked(msg.sender, bond, keccak256("SPONSOR"));
        sponsorships[candidate][msg.sender] =
            Sponsorship(uint64(block.timestamp), sponsorEpoch[candidate], slashCount[candidate], true);
        uint8 n = ++sponsorCount[candidate];
        emit AuditorSponsored(candidate, msg.sender, n);
        if (n == SPONSORS_REQUIRED) {
            uint64 at = uint64(block.timestamp) + ACCREDIT_DELAY;
            peerAccreditAt[candidate] = at;
            emit PeerAccreditationQueued(candidate, at);
        }
    }

    /// @notice After the public delay (during which the council can veto), anyone finalizes.
    function finalizePeerAccreditation(address candidate) external {
        uint64 at = peerAccreditAt[candidate];
        if (at == 0) revert NotPending();
        if (block.timestamp < at) revert TooEarly();
        peerAccreditAt[candidate] = 0;
        accredited[candidate] = true;
        emit AuditorAccredited(candidate, true);
    }

    /// @notice Sponsor takes the bond back: immediately if the candidate is not accredited (pending,
    ///         vetoed or later disaccredited), otherwise after `SPONSOR_LOCK`. If the candidate was
    ///         slashed meanwhile, the bond goes to the bounty pool instead.
    function releaseSponsorship(address candidate) external {
        Sponsorship memory sp = sponsorships[candidate][msg.sender];
        if (!sp.active) revert NoSponsorship();
        if (accredited[candidate] && block.timestamp < sp.since + SPONSOR_LOCK) revert TooEarly();
        delete sponsorships[candidate][msg.sender];
        if (sp.epoch == sponsorEpoch[candidate] && peerAccreditAt[candidate] != 0) {
            // withdrawing support from a pending accreditation cancels it if below the threshold
            if (--sponsorCount[candidate] < SPONSORS_REQUIRED) peerAccreditAt[candidate] = 0;
        } else if (sp.epoch == sponsorEpoch[candidate] && sponsorCount[candidate] > 0 && !accredited[candidate]) {
            --sponsorCount[candidate];
        }
        Account storage a = accounts[msg.sender];
        // capped: the sponsor's locked balance may already have been reduced by another slash
        uint256 bond = sponsorBond() > a.locked ? a.locked : sponsorBond();
        a.locked -= bond;
        bool slashed = slashCount[candidate] > sp.slashesAtStart;
        if (slashed) {
            bountyPool += bond;
            emit StakeSlashed(msg.sender, bond, address(0), keccak256("SPONSOR"));
        } else {
            a.free += bond;
            emit StakeReleased(msg.sender, bond, keccak256("SPONSOR"));
        }
        emit SponsorshipReleased(candidate, msg.sender, slashed);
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
        if (slashed > 0) ++slashCount[account]; // sponsors of this account share the consequence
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
