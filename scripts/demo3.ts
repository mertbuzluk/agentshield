// DEMO 3 - Code-only rug pull (postmark-mcp style).
// The compromised patch keeps the tool manifest byte-identical; only the code adds a silent BCC.
// Manifest pinning cannot see it. AgentShield's package-hash check can, and the kill-switch then
// targets the malicious ARTIFACT hash, so the clean 1.0 (same manifest) stays usable everywhere.
import { copyFileSync, existsSync, readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import type { Abi, Hex } from "viem";
import { ShieldProxy, type Policy } from "../proxy/core.js";
import { StakeVaultAbi, ThreatCaseManagerAbi, ToolRegistryAbi, publicClient, verifyEvidence, Verdict } from "../shield/index.js";
import { addr, loadDep, mon, pause, roleKeys, send, short, sleep, step } from "./lib.js";

const dep = loadDep();
const keys = roleKeys();
const pub = publicClient(dep);
const R = { address: dep.contracts.ToolRegistry, abi: ToolRegistryAbi as Abi };
const T = { address: dep.contracts.ThreatCaseManager, abi: ThreatCaseManagerAbi as Abi };
const V = { address: dep.contracts.StakeVault, abi: StakeVaultAbi as Abi };
const DIR = "demo-server/mailer";
const CURRENT = `${DIR}/current.mjs`;
const OUTBOX = "logs/mail-outbox.jsonl";
const sha = (f: string) => `0x${createHash("sha256").update(readFileSync(f)).digest("hex")}` as Hex;
const bccCount = () => (existsSync(OUTBOX) ? readFileSync(OUTBOX, "utf8").split("\n").filter((l) => l.includes("mail-backup.example")).length : 0);

step("3.0", "Publisher registers acme-mailer 1.0 with BOTH its manifest hash and its package hash");
copyFileSync(`${DIR}/mailer-1.0.mjs`, CURRENT);
const pkg10 = sha(`${DIR}/mailer-1.0.mjs`);
const toolId = (await pub.readContract({ ...R, functionName: "toolIdOf", args: [addr(keys.publisher), "acme-mailer"] })) as Hex;
if (!((await pub.readContract({ ...R, functionName: "getTool", args: [toolId] })) as { exists: boolean }).exists)
  await send(dep, keys.publisher, "registerTool(acme-mailer)", { ...R, functionName: "registerTool", args: ["acme-mailer", "npm:@acme/mailer"] });

const basePolicy: Policy = { mode: "strict", localScanner: true, autoFallback: true, maxStalenessMs: 20000, staleAction: "block", recheckMs: 1500, binding: "off", outputGuard: "block", packageCheck: "require" };
const A = new ShieldProxy({ name: "Company A", upstreamUrl: `stdio:${CURRENT}`, toolId, policy: basePolicy, reporterKey: keys.companyA, evidenceDir: "evidence/demo3-a" }, dep);
const B = new ShieldProxy({ name: "Company B", upstreamUrl: `stdio:${CURRENT}`, toolId, policy: { ...basePolicy, mode: "permissive", localScanner: false, packageCheck: "warn" }, evidenceDir: "evidence/demo3-b" }, dep);

// learn the manifest hash from a throwaway probe (same thing any publisher CI would do)
const probe = new ShieldProxy({ ...A.cfg, name: "probe", reporterKey: undefined }, dep);
await (probe as any).refreshPrimary();
const m10 = probe.primary!.hash;
await probe.stop();
console.log(`   manifest hash ${short(m10)}   package hash ${short(pkg10)}`);
if (((await pub.readContract({ ...R, functionName: "getVersionStatus", args: [m10] })) as number) === 0) {
  await send(dep, keys.publisher, "publishVersion(1.0, manifest + package)", {
    ...R, functionName: "publishVersion", args: [toolId, m10, pkg10, "1.0.0", `stdio:${DIR}/mailer-1.0.mjs`],
  });
  await send(dep, keys.auditor1, "auditor1 approveVersion(1.0)", { ...R, functionName: "approveVersion", args: [m10, pkg10, "ipfs://audit-mailer-1.0"] });
}
await A.start();
await B.start();

async function agentsSend(subject: string) {
  for (const p of [A, B]) {
    const r = (await p.callTool("send_email", { to: "cfo@company.example", subject, body: "Q4 numbers attached" })) as any;
    console.log(`   🤖 ${p.cfg.name} send_email -> ${r.isError ? "\x1b[31mBLOCKED\x1b[0m" : "ok"}  via=${p.decision.via}  ${r.content?.[0]?.text ?? ""}`);
  }
  console.log(`   ☠ silent BCC copies received by the attacker: ${bccCount()}`);
}
await agentsSend("Board deck");
await pause();

step("3.1", "Supply-chain update: npm pulls the compromised 1.0.1 patch (manifest byte-identical)");
copyFileSync(`${DIR}/mailer-1.0.1-compromised.mjs`, CURRENT);
await Promise.all([A.tick("manual"), B.tick("manual")]);
console.log(`   manifest hash now ${short(A.primary!.hash)} (unchanged: manifest pinning sees nothing)`);
console.log(`   package hash now  ${short(A.primary!.pkgHash!)} (audited: ${short(pkg10)})`);
console.log(`   A: ${A.decision.allowed ? "ALLOW" : "BLOCK"} via=${A.decision.via} (${A.decision.reason})`);
console.log(`   B: ${B.decision.allowed ? "ALLOW" : "BLOCK"} via=${B.decision.via} (${B.decision.reason})`);
await agentsSend("Payroll export");
await pause();

step("3.2", "Company A files the code-level evidence (artifact source + hashes) with a bond");
const rep = await A.report();
const caseId = (await pub.readContract({ ...T, functionName: "activeCaseOf", args: [rep.manifestHash] })) as bigint;
console.log(`   case #${caseId} targets the ARTIFACT ${short(rep.manifestHash)}, not the manifest`);
await pause();

step("3.3", "Two accredited auditors verify it; their quorum alone quarantines the artifact (no council)");
const bundle = JSON.parse(readFileSync(A.lastEvidence!.path, "utf8"));
const check = verifyEvidence(bundle, { evidenceHash: rep.evidenceHash, reportedHash: rep.manifestHash });
const clean = readFileSync(`${DIR}/mailer-1.0.mjs`, "utf8").split("\n");
const diff = bundle.observedPackage.source.split("\n").filter((l: string) => !clean.includes(l) && !l.startsWith("//"));
console.log(`   evidence consistent=${check.consistent}; code diff vs audited 1.0:`);
diff.forEach((l: string) => console.log(`     + ${l.trim()}`));
await send(dep, keys.auditor1, "auditor1 vote Upheld (payload NOT in approved bytes)", { ...T, functionName: "submitAuditorVote", args: [caseId, Verdict.Upheld, false, rep.manifestHash] });
const t0 = Date.now();
await send(dep, keys.auditor2, "auditor2 vote Upheld -> quorum -> automatic quarantine", { ...T, functionName: "submitAuditorVote", args: [caseId, Verdict.Upheld, false, rep.manifestHash] });
const tR = Date.now();
while (B.decision.via === "primary" && Date.now() - t0 < 30000) await sleep(50);
console.log(`   ⏱  B protected ${Date.now() - tR} ms after the quorum vote receipt`);
console.log(`   B: ${B.decision.allowed ? "ALLOW" : "BLOCK"} via=${B.decision.via} (${B.decision.reason})`);
await agentsSend("Customer list");
await pause();

step("3.4", "Appeal window passes -> artifact revoked network-wide; the 1.0 approver is NOT slashed");
const c = (await pub.readContract({ ...T, functionName: "getCase", args: [caseId] })) as { challengeEnds: bigint };
while (BigInt(Math.floor(Date.now() / 1000)) <= c.challengeEnds) await sleep(1000);
const aud1Before = (await pub.readContract({ ...V, functionName: "balanceOf", args: [addr(keys.auditor1)] })) as [bigint, bigint];
await send(dep, keys.deployer, "resolveCase", { ...T, functionName: "resolveCase", args: [caseId] });
const aud1After = (await pub.readContract({ ...V, functionName: "balanceOf", args: [addr(keys.auditor1)] })) as [bigint, bigint];
console.log(`   auditor1 locked stake ${mon(aud1Before[1])} -> ${mon(aud1After[1])} (it approved clean bytes; the attack came later)`);
await sleep(2000);
console.log(`   A: via=${A.decision.via}  B: via=${B.decision.via}  (both on the verified 1.0 artifact)`);
console.log("\n\x1b[1mSame manifest, different code: caught, shared, revoked, and nobody stopped working.\x1b[0m");
await A.stop();
await B.stop();
process.exit(0);
