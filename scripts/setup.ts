// Seeds the network: publisher registers acme-web-search 1.0, three auditors stake, one approves 1.0.
// Requires the demo MCP server to be running (npm run server).
import type { Abi } from "viem";
import { StakeVaultAbi, ToolRegistryAbi, publicClient } from "../shield/index.js";
import { PARAMS } from "./deploy-params.js";
import { addr, loadDep, manifestAt, mon, roleKeys, saveDemo, send, short, step } from "./lib.js";

const dep = loadDep();
const keys = roleKeys();
const pub = publicClient(dep);
const server = process.env.SERVER_URL ?? "http://127.0.0.1:4000";
const R = { address: dep.contracts.ToolRegistry, abi: ToolRegistryAbi as Abi };
const V = { address: dep.contracts.StakeVault, abi: StakeVaultAbi as Abi };

step(0, "Publisher registers acme-web-search and publishes 1.0");
const { hash: v10 } = await manifestAt(`${server}/v/1.0/mcp`);
console.log(`   canonical manifest SHA-256 of 1.0 = ${v10}`);
const toolId = (await pub.readContract({ ...R, functionName: "toolIdOf", args: [addr(keys.publisher), "acme-web-search"] })) as `0x${string}`;
const tool = (await pub.readContract({ ...R, functionName: "getTool", args: [toolId] })) as { exists: boolean };
if (!tool.exists) await send(dep, keys.publisher, "registerTool(acme-web-search)", { ...R, functionName: "registerTool", args: ["acme-web-search", `${server}/meta`] });
const st = (await pub.readContract({ ...R, functionName: "getVersionStatus", args: [v10] })) as number;
if (st === 0)
  await send(dep, keys.publisher, `publishVersion(1.0 = ${short(v10)})`, {
    ...R,
    functionName: "publishVersion",
    args: [toolId, v10, "0x" + "00".repeat(32), "1.0.0", `${server}/v/1.0/mcp`],
  });

step(0, "Auditors stake test MON and join the network");
const minStake = (await pub.readContract({ ...V, functionName: "minAuditorStake" })) as bigint;
const approvalBond = (await pub.readContract({ ...R, functionName: "approvalBond" })) as bigint;
const stake = minStake + approvalBond * 2n + PARAMS.voteBond * 6n; // base + approvals + vote bonds
for (const r of ["auditor1", "auditor2", "carelessAuditor"] as const) {
  const isAud = (await pub.readContract({ ...V, functionName: "isAuditor", args: [addr(keys[r])] })) as boolean;
  if (!isAud) await send(dep, keys[r], `${r} joinAuditors (stake ${mon(stake)})`, { ...V, functionName: "joinAuditors", value: stake });
}

step(0, "Security council accredits the auditors (2-of-3): staking alone does not make you an auditor");
for (const r of ["auditor1", "auditor2", "carelessAuditor"] as const) {
  const ok = (await pub.readContract({ ...V, functionName: "accredited", args: [addr(keys[r])] })) as boolean;
  if (ok) continue;
  for (const c of ["council1", "council2"] as const)
    await send(dep, keys[c], `${c} accredits ${r}`, { ...V, functionName: "setAccreditation", args: [addr(keys[r]), true] });
}

step(0, "Auditor1 reviews 1.0 and signs an approval (locks approval bond)");
if (st !== 2) await send(dep, keys.auditor1, "auditor1 approveVersion(1.0)", { ...R, functionName: "approveVersion", args: [v10, v10, "ipfs://audit-report-acme-1.0"] });
const pool = PARAMS.reporterReward * 4n + PARAMS.voterReward * 12n;
await send(dep, keys.deployer, `fund bounty pool ${mon(pool)}`, { ...V, functionName: "fundBountyPool", value: pool });

saveDemo({ toolId, v10, serverUrl: server });
console.log(`\ntoolId = ${toolId}\nSetup done. Start the proxies with: npm run proxies`);
