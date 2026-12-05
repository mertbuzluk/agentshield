// DEMO 4 - Protection without publisher onboarding (ERC-8257 bridge).
// A publisher only ever registered on an ERC-8257 registry. A company imports that tool into
// AgentShield (one permissionless tx), auditors approve the exact keccak256(JCS) hash, and the
// company's proxy enforces it. When the creator later swaps the ERC-8257 manifestHash, the update
// is NOT trusted automatically: it is Pending until audited, so the agent stays on the audited one.
import type { Abi, Hex } from "viem";
import { ShieldProxy, type Policy } from "../proxy/core.js";
import { MockERC8257RegistryAbi, ToolRegistryAbi, buildManifest, manifestHashErc8257, publicClient, type McpTool } from "../shield/index.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { loadDep, pause, roleKeys, send, short, step } from "./lib.js";

const dep = loadDep();
const keys = roleKeys();
const pub = publicClient(dep);
if (!dep.contracts.MockERC8257Registry) throw new Error("deployment has no MockERC8257Registry: redeploy with the current scripts/deploy.ts");
const R = { address: dep.contracts.ToolRegistry, abi: ToolRegistryAbi as Abi };
const E = { address: dep.contracts.MockERC8257Registry, abi: MockERC8257RegistryAbi as Abi };
const server = process.env.SERVER_URL ?? "http://127.0.0.1:4000";

async function erc8257HashAt(url: string): Promise<Hex> {
  const c = new Client({ name: "erc8257-publisher-ci", version: "0.1.0" });
  await c.connect(new StreamableHTTPClientTransport(new URL(url)));
  const { tools } = await c.listTools();
  const m = buildManifest(c.getServerVersion()?.name ?? "unknown", tools as McpTool[]);
  await c.close();
  return manifestHashErc8257(m);
}

step("4.0", "Publisher registers ONLY on an ERC-8257 registry (keccak256 over the JCS manifest)");
const h10 = await erc8257HashAt(`${server}/v/1.0/mcp`);
const h11 = await erc8257HashAt(`${server}/v/1.1/mcp`);
const before = (await pub.readContract({ ...E, functionName: "toolCount" })) as bigint;
await send(dep, keys.publisher, `ERC-8257 registerTool(${short(h10)})`, {
  ...E, functionName: "registerTool", args: [`${server}/v/1.0/mcp`, h10, "0x0000000000000000000000000000000000000000"],
});
const extId = before + 1n;
console.log(`   ERC-8257 tool #${extId}; the publisher never touches AgentShield`);
await pause();

step("4.1", "Company A imports it into AgentShield (permissionless) and an auditor approves the exact hash");
await send(dep, keys.companyA, "importErc8257Tool", { ...R, functionName: "importErc8257Tool", args: [E.address, extId] });
const toolIds = (await pub.readContract({ ...R, functionName: "getToolIds" })) as Hex[];
const toolId = toolIds[toolIds.length - 1];
const tool = (await pub.readContract({ ...R, functionName: "getTool", args: [toolId] })) as { publisher: Hex };
console.log(`   AgentShield toolId ${short(toolId)}; publisher = ERC-8257 creator ${short(tool.publisher)} (read on-chain, not claimed)`);
await send(dep, keys.auditor2, "auditor2 approveVersion(ERC-8257 hash)", { ...R, functionName: "approveVersion", args: [h10, h10, "ipfs://audit-erc8257"] });

// scanner off on purpose: the point here is the on-chain status (Pending), not the heuristics
const policy: Policy = { mode: "strict", localScanner: false, autoFallback: true, maxStalenessMs: 20000, staleAction: "block", recheckMs: 1500, binding: "off", outputGuard: "block", packageCheck: "warn" };
const C = new ShieldProxy({ name: "Company A (ERC-8257)", upstreamUrl: `${server}/v/1.0/mcp`, toolId, policy, evidenceDir: "evidence/demo4", hashScheme: "erc8257" }, dep);
await C.start();
console.log(`   proxy: hash ${short(C.primary!.hash)} -> ${C.decision.allowed ? "ALLOW" : "BLOCK"} via=${C.decision.via} (${C.decision.reason})`);
await pause();

step("4.2", "The ERC-8257 creator swaps the manifestHash to a poisoned build; anyone syncs it");
await send(dep, keys.publisher, `ERC-8257 updateToolMetadata(${short(h11)})`, { ...E, functionName: "updateToolMetadata", args: [extId, `${server}/v/1.1/mcp`, h11] });
await send(dep, keys.deployer, "syncErc8257 (permissionless, anyone)", { ...R, functionName: "syncErc8257", args: [toolId] });
const st = (await pub.readContract({ ...R, functionName: "getVersionStatus", args: [h11] })) as number;
console.log(`   ${short(h11)} is now ${["Unknown", "Pending", "Approved"][st]} in AgentShield: an ERC-8257 update is a claim, not an approval`);

step("4.3", "Company A's agent is pointed at the new endpoint: strict policy refuses it and stays on audited 1.0");
await C.stop();
const C2 = new ShieldProxy({ ...C.cfg, upstreamUrl: `${server}/v/1.1/mcp` }, dep);
await C2.start();
console.log(`   proxy: hash ${short(C2.primary!.hash)} -> ${C2.decision.allowed ? "ALLOW" : "BLOCK"} via=${C2.decision.via}`);
console.log(`   reason: ${C2.decision.reason}`);
const r = (await C2.callTool("web_search", { query: "monad" })) as any;
console.log(`   🤖 web_search -> ${r.isError ? "BLOCKED" : "ok"} (${r.content?.[0]?.text?.slice(0, 80) ?? ""})`);
await C2.stop();
console.log("\n\x1b[1mNo publisher onboarding: ERC-8257 says what was published, AgentShield decides whether it is still safe.\x1b[0m");
process.exit(0);
