// Deploys the 5 contracts and writes deployments/<NETWORK>.json.
//   NETWORK=local npx tsx scripts/deploy.ts                 (Hardhat node / anvil on :8545)
//   NETWORK=monad-testnet npx tsx scripts/deploy.ts          (needs funded role keys, see fund-roles.ts)
import { readFileSync, writeFileSync } from "node:fs";
import { type Abi, type Hex } from "viem";
import { publicClient, walletClient, StakeVaultAbi, SecurityCouncilAbi, ToolRegistryAbi, GlobalRevocationAbi, ThreatCaseManagerAbi, CouncilArbitratorAbi, MockERC8257RegistryAbi } from "../shield/index.js";
import { addr, DEP_PATH, extraRpcUrls, NETWORK, roleKeys, rpcUrl, send } from "./lib.js";

const bytecode = JSON.parse(readFileSync("shield/bytecode.json", "utf8")) as Record<string, Hex>;
import { PARAMS } from "./deploy-params.js";


const keys = roleKeys();
const base = { chainId: 0, rpcUrl: rpcUrl() };
const pub0 = publicClient(base);
base.chainId = await pub0.getChainId();
const pub = publicClient(base);
const w = walletClient(base, keys.deployer);

async function deploy(name: string, abi: Abi, args: unknown[]): Promise<Hex> {
  const tx = await w.deployContract({ abi, bytecode: bytecode[name], args } as never);
  const r = await pub.waitForTransactionReceipt({ hash: tx });
  console.log(`   ${name.padEnd(18)} ${r.contractAddress}`);
  return r.contractAddress!;
}

console.log(`Deploying AgentShield to ${NETWORK} (chain ${base.chainId}) from ${w.account.address}`);
const startBlock = await pub.getBlockNumber();
const council = await deploy("SecurityCouncil", SecurityCouncilAbi as Abi, [[addr(keys.council1), addr(keys.council2), addr(keys.council3)], 2]);
const vault = await deploy("StakeVault", StakeVaultAbi as Abi, [PARAMS.minAuditorStake, council]);
const registry = await deploy("ToolRegistry", ToolRegistryAbi as Abi, [vault, PARAMS.requiredApprovals, PARAMS.approvalBond, PARAMS.updateDelay]);
const revocation = await deploy("GlobalRevocation", GlobalRevocationAbi as Abi, [council, registry, PARAMS.maxQuarantine]);
const arbitrator = await deploy("CouncilArbitrator", CouncilArbitratorAbi as Abi, [council, PARAMS.rulingDelay]);
const cases = await deploy("ThreatCaseManager", ThreatCaseManagerAbi as Abi, [
  vault, registry, revocation, arbitrator,
  {
    reporterBond: PARAMS.reporterBond, challengeBond: PARAMS.challengeBond, reporterReward: PARAMS.reporterReward,
    voteBond: PARAMS.voteBond, voterReward: PARAMS.voterReward,
    auditorQuorum: PARAMS.auditorQuorum, votingPeriod: PARAMS.votingPeriod, challengeWindow: PARAMS.challengeWindow,
  },
]);
// reference ERC-8257 registry (no canonical deployment on Monad testnet yet) for the bridge demo
const erc8257 = await deploy("MockERC8257Registry", MockERC8257RegistryAbi as Abi, []);

const dep = {
  network: NETWORK,
  chainId: base.chainId,
  rpcUrl: base.rpcUrl,
  rpcUrls: extraRpcUrls(),
  deployBlock: startBlock.toString(),
  contracts: { SecurityCouncil: council, StakeVault: vault, ToolRegistry: registry, GlobalRevocation: revocation, ThreatCaseManager: cases, CouncilArbitrator: arbitrator, MockERC8257Registry: erc8257 },
};
const k = keys.deployer;
await send(dep, k, "vault.setManager(registry)", { address: vault, abi: StakeVaultAbi as Abi, functionName: "setManager", args: [registry, true] });
await send(dep, k, "vault.setManager(cases)", { address: vault, abi: StakeVaultAbi as Abi, functionName: "setManager", args: [cases, true] });
await send(dep, k, "registry.setCaseManager", { address: registry, abi: ToolRegistryAbi as Abi, functionName: "setCaseManager", args: [cases] });
await send(dep, k, "revocation.setCaseManager", { address: revocation, abi: GlobalRevocationAbi as Abi, functionName: "setCaseManager", args: [cases] });
await send(dep, k, "vault.renounceOwnership", { address: vault, abi: StakeVaultAbi as Abi, functionName: "renounceOwnership" });

writeFileSync(DEP_PATH, JSON.stringify(dep, null, 2));
writeFileSync("dashboard/public/deployment.json", JSON.stringify(dep, null, 2));
console.log(`wrote ${DEP_PATH} and dashboard/public/deployment.json`);
