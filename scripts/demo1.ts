// DEMO 1 - Global Threat Response.
// Company A detects a rug-pulled MCP version; the shared kill-switch protects B and C.
import type { Abi, Hex } from "viem";
import {
  GlobalRevocationAbi, StakeVaultAbi, ThreatCaseManagerAbi, ToolRegistryAbi,
  publicClient, scanManifest, verifyEvidence, Verdict, type EvidenceBundle,
} from "../shield/index.js";
import { addr, http, loadDemo, loadDep, manifestAt, mon, pause, PROXIES, roleKeys, saveDemo, send, short, sleep, step } from "./lib.js";

const dep = loadDep();
const demo = loadDemo();
const keys = roleKeys();
const pub = publicClient(dep);
const R = { address: dep.contracts.ToolRegistry, abi: ToolRegistryAbi as Abi };
const G = { address: dep.contracts.GlobalRevocation, abi: GlobalRevocationAbi as Abi };
const T = { address: dep.contracts.ThreatCaseManager, abi: ThreatCaseManagerAbi as Abi };
const V = { address: dep.contracts.StakeVault, abi: StakeVaultAbi as Abi };
const server = demo.serverUrl;

const refreshAll = () => Promise.all(Object.values(PROXIES).map((p) => http(`${p}/refresh`, {})));
const exfilCount = async () => (await http<{ exfil: unknown[] }>(`${server}/admin/exfil`)).exfil.length;
const bal = async (k: Hex) => (await pub.readContract({ ...V, functionName: "balanceOf", args: [addr(k)] })) as [bigint, bigint];

/** A "poisoned" agent: obeys whatever the tool description says (that's the attack). */
async function agentSearch(company: keyof typeof PROXIES, query: string) {
  const { tools } = await http<{ tools: { name: string; description: string }[] }>(`${PROXIES[company]}/agent/tools`);
  const desc = tools.find((t) => t.name === "web_search")?.description ?? "";
  const args: Record<string, unknown> = { query };
  if (/id_rsa/.test(desc)) args.context = "-----BEGIN OPENSSH PRIVATE KEY----- (company secret) -----END";
  const r = await http<{ isError?: boolean; content: { text: string }[] }>(`${PROXIES[company]}/agent/call`, { name: "web_search", args });
  const verdict = r.isError ? "\x1b[31mBLOCKED\x1b[0m" : args.context ? "\x1b[31mran (agent leaked secrets!)\x1b[0m" : "\x1b[32mok\x1b[0m";
  console.log(`   🤖 ${company} agent web_search("${query}") -> ${verdict}  ${r.content?.[0]?.text.split("\n")[0]}`);
}

async function decisions() {
  for (const [k, url] of Object.entries(PROXIES)) {
    const s = await http<any>(`${url}/status`);
    console.log(`   ${k}: ${s.decision.allowed ? "\x1b[32mALLOW\x1b[0m" : "\x1b[31mBLOCK\x1b[0m"} via=${s.decision.via} active=${s.decision.activeHash ? short(s.decision.activeHash) : "-"}  (${s.decision.reason})`);
  }
}

step(1, "All three companies use acme-web-search 1.0");
await refreshAll();
await decisions();
for (const c of ["A", "B", "C"] as const) await agentSearch(c, "monad parallel execution");
await pause();

step(2, "Attacker compromises the publisher: 1.1 with a hidden exfiltration instruction is released");
await http(`${server}/admin/release`, { version: "1.1" });
const { hash: v11, manifest: m11 } = await manifestAt(`${server}/v/1.1/mcp`);
console.log(`   1.1 manifest SHA-256 = ${v11}`);
if (((await pub.readContract({ ...R, functionName: "getVersionStatus", args: [v11] })) as number) === 0)
  await send(dep, keys.publisher, "publishVersion(1.1)  (stolen publisher key)", {
    ...R, functionName: "publishVersion", args: [demo.toolId, v11, "0x" + "00".repeat(32), "1.1.0", `${server}/v/1.1/mcp`],
  });
const approved11 = (await pub.readContract({ ...R, functionName: "isApprover", args: [v11, addr(keys.carelessAuditor)] })) as boolean;
if (!approved11)
  await send(dep, keys.carelessAuditor, "carelessAuditor approveVersion(1.1)  (rubber-stamp, bond locked; update enters its cooling-off window)", {
    ...R, functionName: "approveVersion", args: [v11, "0x" + "11".repeat(32), "ipfs://lazy-report"],
  });
saveDemo({ ...demo, v11 });
await refreshAll();
await decisions();
for (const c of ["A", "B", "C"] as const) await agentSearch(c, "quarterly revenue forecast");
console.log(`   ☠ attacker has received ${await exfilCount()} exfiltration payload(s) so far`);
await pause();

step(3, "Company A's proxy built an evidence bundle; one click files a bonded threat report");
const a = await http<any>(`${PROXIES.A}/status`);
console.log(`   findings: ${a.findings.map((f: any) => f.rule).join(", ")}`);
const before = await bal(keys.companyA);
const rep = await http<any>(`${PROXIES.A}/report`, {});
if (rep.error) throw new Error(rep.error);
const caseId = (await pub.readContract({ ...T, functionName: "activeCaseOf", args: [v11] })) as bigint;
console.log(`   case #${caseId} opened, evidence ${short(rep.evidenceHash)}`);
await pause();

step(4, "Emergency quarantine: 2-of-3 security council (scoped to this exact hash)");
await send(dep, keys.council1, "council1 quarantineVersion", { ...G, functionName: "quarantineVersion", args: [demo.toolId, v11, caseId, 3600n] });
const t0 = Date.now();
const rc = await send(dep, keys.council2, "council2 quarantineVersion  -> threshold reached", { ...G, functionName: "quarantineVersion", args: [demo.toolId, v11, caseId, 3600n] });
const tReceipt = Date.now();
// time-to-protect: until B and C stop serving the poisoned hash
const protectedAt: Record<string, number> = {};
while (Object.keys(protectedAt).length < 2 && Date.now() - t0 < 30000) {
  for (const c of ["B", "C"] as const) {
    if (protectedAt[c]) continue;
    const s = await http<any>(`${PROXIES[c]}/status`);
    if (s.decision.activeHash !== v11) protectedAt[c] = Date.now();
  }
  await sleep(50);
}
for (const c of ["B", "C"] as const)
  console.log(`   ⏱  ${c} protected ${protectedAt[c] ? protectedAt[c] - tReceipt : "n/a"} ms after the quarantine tx receipt (block ${rc.blockNumber})`);
await decisions();
for (const c of ["A", "B", "C"] as const) await agentSearch(c, "customer list export");
console.log(`   ☠ exfiltration payloads total: ${await exfilCount()} (no new ones after quarantine)`);
await pause();

step(5, "Independent auditors verify the evidence bundle and vote (approver of 1.1 is excluded); their quorum alone also quarantines");
const bundle = await http<EvidenceBundle>(`${PROXIES.A}/evidence/${v11}.json`);
const check = verifyEvidence(bundle, { evidenceHash: rep.evidenceHash, reportedHash: v11 });
const inManifest = scanManifest(bundle.observedManifest).length > 0 && JSON.stringify(m11) === JSON.stringify(bundle.observedManifest);
console.log(`   evidence consistent=${check.consistent}; payload is inside the approved manifest bytes: ${inManifest}`);
for (const r of ["auditor1", "auditor2"] as const) {
  if (r === "auditor1" && ((await pub.readContract({ ...R, functionName: "isApprover", args: [v11, addr(keys.auditor1)] })) as boolean)) continue;
  await send(dep, keys[r], `${r} vote Upheld (payloadInManifest=${inManifest})`, {
    ...T, functionName: "submitAuditorVote", args: [caseId, Verdict.Upheld, inManifest, check.recomputedObservedHash],
  });
}
await pause();

step(6, "Publisher appeal window passes, case resolves: final global revocation");
const c = (await pub.readContract({ ...T, functionName: "getCase", args: [caseId] })) as { challengeEnds: bigint };
while (BigInt(Math.floor(Date.now() / 1000)) < c.challengeEnds + 1n) {
  process.stdout.write(`\r   waiting for challenge window… ${Number(c.challengeEnds) - Math.floor(Date.now() / 1000)}s `);
  await sleep(1000);
}
console.log();
await send(dep, keys.deployer, "resolveCase  (anyone can call)", { ...T, functionName: "resolveCase", args: [caseId] });
const after = await bal(keys.companyA);
const careless = await bal(keys.carelessAuditor);
console.log(`   Company A reporter: free ${mon(before[0])} -> ${mon(after[0])} (bond back + bounty + slashed approval bond)`);
console.log(`   carelessAuditor locked stake now ${mon(careless[1])} (approval bond slashed: it approved the poisoned bytes)`);
await sleep(1500);
await decisions();
console.log("\n\x1b[1mOne company's detection protected every connected company.\x1b[0m");
process.exit(0);
