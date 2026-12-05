// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script, console2} from "forge-std/Script.sol";
import {SecurityCouncil} from "../src/SecurityCouncil.sol";
import {StakeVault} from "../src/StakeVault.sol";
import {ToolRegistry} from "../src/ToolRegistry.sol";
import {GlobalRevocation} from "../src/GlobalRevocation.sol";
import {ThreatCaseManager} from "../src/ThreatCaseManager.sol";

/// forge script script/Deploy.s.sol --rpc-url monad_testnet --broadcast --private-key $DEPLOYER_KEY
/// Required env: COUNCIL_1, COUNCIL_2, COUNCIL_3 (addresses). Optional: CHALLENGE_WINDOW, VOTING_PERIOD.
contract Deploy is Script {
    function run() external {
        address[] memory members = new address[](3);
        members[0] = vm.envAddress("COUNCIL_1");
        members[1] = vm.envAddress("COUNCIL_2");
        members[2] = vm.envAddress("COUNCIL_3");
        uint64 challengeWindow = uint64(vm.envOr("CHALLENGE_WINDOW", uint256(60)));
        uint64 votingPeriod = uint64(vm.envOr("VOTING_PERIOD", uint256(1 days)));

        vm.startBroadcast();
        SecurityCouncil council = new SecurityCouncil(members, 2);
        StakeVault vault = new StakeVault(0.02 ether, council);
        ToolRegistry registry = new ToolRegistry(vault, 1, 0.01 ether, uint64(vm.envOr("UPDATE_DELAY", uint256(600))));
        GlobalRevocation revocation = new GlobalRevocation(council, registry, 7 days);
        ThreatCaseManager cases = new ThreatCaseManager(
            vault, registry, revocation, council, 0.01 ether, 0.01 ether, 0.005 ether, 2, votingPeriod, challengeWindow
        );
        vault.setManager(address(registry), true);
        vault.setManager(address(cases), true);
        registry.setCaseManager(address(cases));
        revocation.setCaseManager(address(cases));
        vault.renounceOwnership();
        vm.stopBroadcast();

        console2.log("SecurityCouncil  ", address(council));
        console2.log("StakeVault       ", address(vault));
        console2.log("ToolRegistry     ", address(registry));
        console2.log("GlobalRevocation ", address(revocation));
        console2.log("ThreatCaseManager", address(cases));
    }
}
