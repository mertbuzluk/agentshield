// Anyone can check a threat report:  npx tsx scripts/verify-evidence.ts <caseId> [bundle URL or file]
// Reads the case on-chain, fetches the evidence bundle (default: the URI stored in the case),
// recomputes every hash and prints CONSISTENT or the exact mismatch.
import { existsSync, readFileSync } from "node:fs";
import { ThreatCaseManagerAbi, publicClient, scanManifest, verifyEvidence, CaseStatusName, VerdictName, type EvidenceBundle } from "../shield/index.js";
import { loadDep } from "./lib.js";

const [caseArg, src] = process.argv.slice(2);
if (!caseArg) throw new Error("usage: verify-evidence.ts <caseId> [bundle URL or file]");
const dep = loadDep();
const pub = publicClient(dep);
const c = (await pub.readContract({
  address: dep.contracts.ThreatCaseManager, abi: ThreatCaseManagerAbi, functionName: "getCase", args: [BigInt(caseArg)],
})) as { manifestHash: string; evidenceHash: string; evidenceURI: string; status: number; outcome: number };
const where = src ?? c.evidenceURI;
let bundle: EvidenceBundle;
if (where.startsWith("http")) bundle = (await (await fetch(where)).json()) as EvidenceBundle;
else {
  const p = where.replace(/^file:\/\//, "");
  if (!existsSync(p)) throw new Error(`bundle not found at ${where}; pass a URL or path as 2nd argument`);
  bundle = JSON.parse(readFileSync(p, "utf8"));
}
const r = verifyEvidence(bundle, { evidenceHash: c.evidenceHash, reportedHash: c.manifestHash });
console.log(`case #${caseArg}: ${CaseStatusName[c.status]} / ${VerdictName[c.outcome]}  target ${c.manifestHash}`);
console.log(`evidence kind: ${bundle.observedPackage ? "code (package artifact)" : "metadata (tool manifest)"}`);
if (!bundle.observedPackage) console.log(`scanner findings in observed manifest: ${scanManifest(bundle.observedManifest).map((f) => f.rule).join(", ") || "none"}`);
console.log(r.consistent ? "CONSISTENT: every hash recomputes" : `INCONSISTENT:\n - ${r.problems.join("\n - ")}`);
process.exit(r.consistent ? 0 : 2);
