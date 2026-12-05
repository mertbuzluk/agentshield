// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {SecurityCouncil} from "../src/SecurityCouncil.sol";
import {StakeVault} from "../src/StakeVault.sol";

/// @dev Drives the vault with random sequences of deposits, locks, releases, slashes, bounty payouts
///      and withdrawals. The handler is the vault's only manager, like ToolRegistry / ThreatCaseManager.
contract VaultHandler is Test {
    StakeVault public vault;
    address[] public actors;
    uint256 public ghostDeposited;
    uint256 public ghostWithdrawn;

    constructor(StakeVault _vault) {
        vault = _vault;
        for (uint256 i; i < 4; ++i) actors.push(makeAddr(string(abi.encodePacked("actor", vm.toString(i)))));
    }

    function _actor(uint256 seed) internal view returns (address) {
        return actors[seed % actors.length];
    }

    function deposit(uint256 seed, uint256 amount) external {
        amount = bound(amount, 0, 10 ether);
        address a = _actor(seed);
        vm.deal(a, amount);
        vm.prank(a);
        vault.depositBond{value: amount}();
        ghostDeposited += amount;
    }

    function fundPool(uint256 amount) external {
        amount = bound(amount, 0, 5 ether);
        vm.deal(address(this), amount);
        vault.fundBountyPool{value: amount}();
        ghostDeposited += amount;
    }

    function lock(uint256 seed, uint256 amount) external {
        address a = _actor(seed);
        (uint256 free,) = vault.balanceOf(a);
        vault.lockStake(a, bound(amount, 0, free), "L");
    }

    function release(uint256 seed, uint256 amount) external {
        address a = _actor(seed);
        (, uint256 locked) = vault.balanceOf(a);
        vault.releaseStake(a, bound(amount, 0, locked), "R");
    }

    function slash(uint256 seed, uint256 to, uint256 amount, bool toPool) external {
        vault.slash(_actor(seed), bound(amount, 0, 20 ether), toPool ? address(0) : _actor(to), "S");
    }

    function payBounty(uint256 seed, uint256 amount) external {
        vault.payBounty(_actor(seed), bound(amount, 0, 20 ether), "B");
    }

    function withdraw(uint256 seed, uint256 amount) external {
        address a = _actor(seed);
        (uint256 free,) = vault.balanceOf(a);
        amount = bound(amount, 0, free);
        vm.prank(a);
        vault.withdrawStake(amount);
        ghostWithdrawn += amount;
    }

    function totalBooked() external view returns (uint256 sum) {
        for (uint256 i; i < actors.length; ++i) {
            (uint256 f, uint256 l) = vault.balanceOf(actors[i]);
            sum += f + l;
        }
        sum += vault.bountyPool();
    }

    receive() external payable {}
}

contract VaultInvariantTest is Test {
    StakeVault vault;
    VaultHandler handler;

    function setUp() public {
        address[] memory m = new address[](3);
        m[0] = makeAddr("c1");
        m[1] = makeAddr("c2");
        m[2] = makeAddr("c3");
        vault = new StakeVault(1 ether, new SecurityCouncil(m, 2));
        handler = new VaultHandler(vault);
        vault.setManager(address(handler), true);
        targetContract(address(handler));
    }

    /// Solvency: every wei the vault holds is booked to someone (free/locked) or to the bounty pool,
    /// and nothing is ever created or lost by slashing, bounties or releases.
    function invariant_vaultIsExactlySolvent() public view {
        assertEq(address(vault).balance, handler.totalBooked());
        assertEq(address(vault).balance, handler.ghostDeposited() - handler.ghostWithdrawn());
    }

    /// Slashing is capped by what is actually locked, and moves value instead of minting it.
    function testFuzz_SlashNeverExceedsLockedAndConservesValue(uint96 deposit, uint96 lockAmt, uint96 slashAmt) public {
        address a = makeAddr("a");
        address b = makeAddr("b");
        vm.deal(a, deposit);
        vm.prank(a);
        vault.depositBond{value: deposit}();
        vault.setManager(address(this), true);
        uint256 l = bound(lockAmt, 0, deposit);
        vault.lockStake(a, l, "L");
        uint256 s = vault.slash(a, slashAmt, b, "S");
        assertEq(s, slashAmt > l ? l : slashAmt);
        (uint256 fa, uint256 la) = vault.balanceOf(a);
        (uint256 fb,) = vault.balanceOf(b);
        assertEq(fa + la + fb, uint256(deposit));
        assertEq(address(vault).balance, uint256(deposit));
    }

    function testFuzz_BountyPaysAtMostThePool(uint96 pool, uint96 ask) public {
        vm.deal(address(this), pool);
        vault.fundBountyPool{value: pool}();
        vault.setManager(address(this), true);
        uint256 paid = vault.payBounty(makeAddr("r"), ask, "B");
        assertEq(paid, ask > pool ? pool : ask);
        assertEq(vault.bountyPool(), uint256(pool) - paid);
    }
}
