import { canonicalJson, diffManifests, hashManifest, sha256Hex, type CanonicalManifest, type HashScheme, type ToolDiff } from "./manifest.js";
import type { Finding } from "./scanner.js";

/** Self-verifying evidence bundle. Anyone can recompute every hash in it. */
export interface EvidenceBundle {
  schema: "agentshield.evidence/v1";
  toolId: `0x${string}`;
  reportedHash: `0x${string}`;
  baselineHash: `0x${string}` | null;
  baselineManifest: CanonicalManifest | null;
  observedManifest: CanonicalManifest;
  diff: ToolDiff[];
  findings: Finding[];
  observedAt: string;
  observer: string;
  /** code-level evidence: the executed artifact differs from the audited one while the manifest is identical */
  observedPackage?: { hash: `0x${string}`; source: string; auditedHash: `0x${string}` };
  /** manifest hash scheme; absent = "agentshield" (SHA-256). "erc8257" = keccak256(JCS). */
  hashScheme?: HashScheme;
}

export function buildEvidence(args: {
  toolId: `0x${string}`;
  observed: CanonicalManifest;
  baseline: CanonicalManifest | null;
  findings: Finding[];
  observer: string;
  observedPackage?: EvidenceBundle["observedPackage"];
  hashScheme?: HashScheme;
}): EvidenceBundle {
  const h = (m: CanonicalManifest) => hashManifest(m, args.hashScheme);
  return {
    schema: "agentshield.evidence/v1",
    toolId: args.toolId,
    // a code-level report targets the artifact hash; a metadata report targets the manifest hash
    reportedHash: args.observedPackage ? args.observedPackage.hash : h(args.observed),
    baselineHash: args.baseline ? h(args.baseline) : null,
    baselineManifest: args.baseline,
    observedManifest: args.observed,
    diff: args.baseline ? diffManifests(args.baseline, args.observed) : [],
    findings: args.findings,
    observedAt: new Date().toISOString(),
    observer: args.observer,
    ...(args.observedPackage ? { observedPackage: args.observedPackage } : {}),
    ...(args.hashScheme === "erc8257" ? { hashScheme: "erc8257" as const } : {}),
  };
}

export function evidenceHash(b: EvidenceBundle): `0x${string}` {
  return sha256Hex(canonicalJson(b));
}

export interface EvidenceCheck {
  consistent: boolean;
  problems: string[];
  recomputedObservedHash: `0x${string}`;
}

/** What an auditor runs before voting. A bundle whose observed manifest does not hash to the
 *  reported hash is fabricated: it is objective proof of a false report (Demo 2). */
export function verifyEvidence(b: EvidenceBundle, expected?: { evidenceHash?: string; reportedHash?: string }): EvidenceCheck {
  const problems: string[] = [];
  const recomputed = b.observedPackage
    ? sha256Hex(b.observedPackage.source)
    : hashManifest(b.observedManifest, b.hashScheme);
  if (recomputed !== b.reportedHash)
    problems.push(`${b.observedPackage ? "observedPackage.source" : "observedManifest"} hashes to ${recomputed}, but the report targets ${b.reportedHash}`);
  if (b.observedPackage && b.observedPackage.hash !== b.reportedHash) problems.push("observedPackage.hash differs from reportedHash");
  if (expected?.reportedHash && expected.reportedHash.toLowerCase() !== b.reportedHash.toLowerCase())
    problems.push(`bundle targets ${b.reportedHash} but the on-chain case targets ${expected.reportedHash}`);
  if (b.baselineManifest && b.baselineHash && hashManifest(b.baselineManifest, b.hashScheme) !== b.baselineHash)
    problems.push("baselineManifest does not match baselineHash");
  if (expected?.evidenceHash && evidenceHash(b).toLowerCase() !== expected.evidenceHash.toLowerCase())
    problems.push("bundle does not match the on-chain evidenceHash (tampered after reporting)");
  return { consistent: problems.length === 0, problems, recomputedObservedHash: recomputed };
}
