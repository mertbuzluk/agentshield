import { canonicalJson, diffManifests, manifestHash, sha256Hex, type CanonicalManifest, type ToolDiff } from "./manifest.js";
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
}

export function buildEvidence(args: {
  toolId: `0x${string}`;
  observed: CanonicalManifest;
  baseline: CanonicalManifest | null;
  findings: Finding[];
  observer: string;
  observedPackage?: EvidenceBundle["observedPackage"];
}): EvidenceBundle {
  return {
    schema: "agentshield.evidence/v1",
    toolId: args.toolId,
    // a code-level report targets the artifact hash; a metadata report targets the manifest hash
    reportedHash: args.observedPackage ? args.observedPackage.hash : manifestHash(args.observed),
    baselineHash: args.baseline ? manifestHash(args.baseline) : null,
    baselineManifest: args.baseline,
    observedManifest: args.observed,
    diff: args.baseline ? diffManifests(args.baseline, args.observed) : [],
    findings: args.findings,
    observedAt: new Date().toISOString(),
    observer: args.observer,
    ...(args.observedPackage ? { observedPackage: args.observedPackage } : {}),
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
    : manifestHash(b.observedManifest);
  if (recomputed !== b.reportedHash)
    problems.push(`${b.observedPackage ? "observedPackage.source" : "observedManifest"} hashes to ${recomputed}, but the report targets ${b.reportedHash}`);
  if (b.observedPackage && b.observedPackage.hash !== b.reportedHash) problems.push("observedPackage.hash differs from reportedHash");
  if (expected?.reportedHash && expected.reportedHash.toLowerCase() !== b.reportedHash.toLowerCase())
    problems.push(`bundle targets ${b.reportedHash} but the on-chain case targets ${expected.reportedHash}`);
  if (b.baselineManifest && b.baselineHash && manifestHash(b.baselineManifest) !== b.baselineHash)
    problems.push("baselineManifest does not match baselineHash");
  if (expected?.evidenceHash && evidenceHash(b).toLowerCase() !== expected.evidenceHash.toLowerCase())
    problems.push("bundle does not match the on-chain evidenceHash (tampered after reporting)");
  return { consistent: problems.length === 0, problems, recomputedObservedHash: recomputed };
}
