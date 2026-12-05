import { mkdirSync, writeFileSync } from "node:fs";
import { EventEmitter } from "node:events";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { parseEther, type Hex } from "viem";
import {
  buildEvidence,
  buildManifest,
  EffectiveStatus,
  evidenceHash,
  GlobalRevocationAbi,
  manifestHash,
  publicClient,
  scanManifest,
  ThreatCaseManagerAbi,
  ToolRegistryAbi,
  walletClient,
  type CanonicalManifest,
  type Deployment,
  type EffectiveStatusName,
  type EvidenceBundle,
  type Finding,
  type McpTool,
} from "../shield/index.js";

export interface Policy {
  /** strict: only Approved versions. permissive: Approved + Pending (with a warning). */
  mode: "strict" | "permissive";
  /** run the local poisoning heuristics; high findings block locally (not globally). */
  localScanner: boolean;
  /** fail-closed if the last successful chain sync is older than this. */
  maxStalenessMs: number;
  staleAction: "block" | "warn";
  /** on block, roll back to the newest approved & non-revoked version's pinned endpoint. */
  autoFallback: boolean;
  /** how often to re-list upstream tools and re-read chain state (events are also watched). */
  recheckMs: number;
}

export interface CompanyConfig {
  name: string;
  upstreamUrl: string;
  toolId: Hex;
  policy: Policy;
  reporterKey?: Hex;
  evidenceDir: string;
}

interface Upstream {
  url: string;
  client: Client;
  serverName: string;
  tools: McpTool[];
  manifest: CanonicalManifest;
  hash: Hex;
}

export interface Decision {
  allowed: boolean;
  via: "primary" | "fallback" | "none";
  reason: string;
  activeHash: Hex | null;
  activeUrl: string | null;
}

export interface LogEntry {
  t: number;
  level: "info" | "warn" | "block" | "ok";
  msg: string;
  data?: unknown;
}

export interface Protection {
  hash: Hex;
  event: string;
  blockNumber: string;
  observedAt: number;
}

export class ShieldProxy extends EventEmitter {
  primary?: Upstream;
  fallback?: Upstream;
  primaryStatus: EffectiveStatusName = "Unknown";
  fallbackStatus: EffectiveStatusName = "Unknown";
  findings: Finding[] = [];
  baseline: CanonicalManifest | null = null;
  decision: Decision = { allowed: false, via: "none", reason: "starting", activeHash: null, activeUrl: null };
  lastSyncOk = 0;
  logs: LogEntry[] = [];
  protections: Protection[] = [];
  lastEvidence?: { bundle: EvidenceBundle; hash: Hex; path: string };
  calls = { allowed: 0, blocked: 0 };
  private pub;
  private timer?: NodeJS.Timeout;
  private unwatch?: () => void;
  private evaluating = Promise.resolve();

  constructor(
    public cfg: CompanyConfig,
    public dep: Deployment,
  ) {
    super();
    this.pub = publicClient(dep, Math.min(500, cfg.policy.recheckMs));
    mkdirSync(cfg.evidenceDir, { recursive: true });
  }

  log(level: LogEntry["level"], msg: string, data?: unknown) {
    const e = { t: Date.now(), level, msg, data };
    this.logs.push(e);
    if (this.logs.length > 300) this.logs.shift();
    this.emit("log", e);
    const tag = { info: " ", warn: "!", block: "✖", ok: "✔" }[level];
    console.log(`[${this.cfg.name}] ${tag} ${msg}`);
  }

  async start() {
    this.log("info", `proxy up: policy=${this.cfg.policy.mode} scanner=${this.cfg.policy.localScanner} fallback=${this.cfg.policy.autoFallback}`);
    this.watchKillSwitch();
    await this.tick("startup");
    this.timer = setInterval(() => void this.tick("periodic"), this.cfg.policy.recheckMs);
  }

  async stop() {
    clearInterval(this.timer);
    this.unwatch?.();
    await this.primary?.client.close().catch(() => {});
    await this.fallback?.client.close().catch(() => {});
  }

  // ------------------------------------------------------------------ upstream

  private async connect(url: string): Promise<Upstream> {
    const client = new Client({ name: `agentshield-proxy-${this.cfg.name}`, version: "0.1.0" });
    await client.connect(new StreamableHTTPClientTransport(new URL(url)));
    const serverName = client.getServerVersion()?.name ?? "unknown";
    const { tools } = await client.listTools();
    const manifest = buildManifest(serverName, tools as McpTool[]);
    return { url, client, serverName, tools: tools as McpTool[], manifest, hash: manifestHash(manifest) };
  }

  private async refreshPrimary() {
    let fresh: Upstream;
    try {
      fresh = await this.connect(this.cfg.upstreamUrl);
    } catch (e) {
      this.log("warn", `upstream unreachable: ${(e as Error).message}`);
      return;
    }
    const prev = this.primary;
    if (prev) await prev.client.close().catch(() => {});
    this.primary = fresh;
    if (!prev || prev.hash !== fresh.hash) {
      this.log(prev ? "warn" : "info", prev ? `MANIFEST CHANGED ${short(prev.hash)} -> ${short(fresh.hash)}` : `upstream manifest ${short(fresh.hash)}`);
      this.findings = this.cfg.policy.localScanner ? scanManifest(fresh.manifest) : [];
      if (this.findings.length) {
        this.log("block", `local scanner: ${this.findings.length} finding(s): ${[...new Set(this.findings.map((f) => f.rule))].join(", ")}`);
        this.writeEvidence();
      }
    }
  }

  // ------------------------------------------------------------------ chain

  private async readStatus(hash: Hex): Promise<EffectiveStatusName> {
    const s = (await this.pub.readContract({
      address: this.dep.contracts.GlobalRevocation,
      abi: GlobalRevocationAbi,
      functionName: "statusOf",
      args: [hash],
    })) as number;
    return EffectiveStatus[s];
  }

  private async syncChain() {
    try {
      if (this.primary) this.primaryStatus = await this.readStatus(this.primary.hash);
      if (this.fallback) this.fallbackStatus = await this.readStatus(this.fallback.hash);
      this.lastSyncOk = Date.now();
    } catch (e) {
      this.log("warn", `chain read failed: ${(e as Error).message.split("\n")[0]}`);
    }
  }

  private watchKillSwitch() {
    this.unwatch = this.pub.watchContractEvent({
      address: this.dep.contracts.GlobalRevocation,
      abi: GlobalRevocationAbi,
      onError: (e) => this.log("warn", `event watch error: ${e.message.split("\n")[0]}`),
      onLogs: (logs) => {
        const observedAt = Date.now();
        for (const l of logs) {
          const name = (l as { eventName?: string }).eventName ?? "";
          if (!["VersionQuarantined", "VersionRevoked", "VersionRestored", "QuarantineExtended"].includes(name)) continue;
          const hash = (l as { args: { manifestHash: Hex } }).args.manifestHash;
          const mine = hash === this.primary?.hash || hash === this.fallback?.hash;
          this.log(mine ? (name === "VersionRestored" ? "ok" : "block") : "info", `kill-switch event ${name} ${short(hash)}${mine ? " (affects us)" : ""}`);
          if (mine) this.protections.push({ hash, event: name, blockNumber: String(l.blockNumber), observedAt });
        }
        void this.tick("event");
      },
    });
  }

  // ------------------------------------------------------------------ policy

  tick(why: string) {
    this.evaluating = this.evaluating.then(async () => {
      if (why !== "event") await this.refreshPrimary();
      await this.syncChain();
      await this.evaluate();
    }).catch((e) => this.log("warn", `tick failed: ${(e as Error).message}`));
    return this.evaluating;
  }

  private primaryVerdict(): { ok: boolean; reason: string } {
    if (!this.primary) return { ok: false, reason: "upstream not connected" };
    if (this.findings.some((f) => f.severity === "high")) return { ok: false, reason: "local scanner found a poisoning payload" };
    switch (this.primaryStatus) {
      case "Approved":
        return { ok: true, reason: "approved on-chain" };
      case "Pending":
        return this.cfg.policy.mode === "permissive"
          ? { ok: true, reason: "pending (permissive policy, not yet audited)" }
          : { ok: false, reason: "version not approved (strict policy)" };
      case "Quarantined":
        return { ok: false, reason: "version QUARANTINED by the shared kill-switch" };
      case "Revoked":
        return { ok: false, reason: "version REVOKED by the shared kill-switch" };
      default:
        return { ok: false, reason: "unknown manifest hash (not in registry)" };
    }
  }

  private async evaluate() {
    const stale = Date.now() - this.lastSyncOk > this.cfg.policy.maxStalenessMs;
    if (stale && this.cfg.policy.staleAction === "block") {
      return this.setDecision({ allowed: false, via: "none", reason: "chain state stale: fail-closed", activeHash: null, activeUrl: null });
    }
    const pv = this.primaryVerdict();
    if (pv.ok && this.primary) {
      if (this.fallback) {
        await this.fallback.client.close().catch(() => {});
        this.fallback = undefined;
      }
      if (this.primaryStatus === "Approved") this.baseline = this.primary.manifest;
      return this.setDecision({ allowed: true, via: "primary", reason: pv.reason, activeHash: this.primary.hash, activeUrl: this.primary.url });
    }
    if (this.cfg.policy.autoFallback) {
      const fb = await this.tryFallback();
      if (fb) {
        return this.setDecision({
          allowed: true,
          via: "fallback",
          reason: `${pv.reason}; rolled back to last approved ${short(fb.hash)}`,
          activeHash: fb.hash,
          activeUrl: fb.url,
        });
      }
    }
    return this.setDecision({ allowed: false, via: "none", reason: pv.reason, activeHash: null, activeUrl: null });
  }

  /** Newest approved version that is not blocked on-chain and is not the version we just rejected
   *  locally. Its pinned endpoint must serve exactly the approved hash, or we refuse it. */
  private async tryFallback(): Promise<Upstream | undefined> {
    const history = (await this.pub.readContract({
      address: this.dep.contracts.ToolRegistry,
      abi: ToolRegistryAbi,
      functionName: "getApprovedHistory",
      args: [this.cfg.toolId],
    })) as Hex[];
    for (const hash of [...history].reverse()) {
      if (hash === this.primary?.hash) continue;
      const blocked = (await this.pub.readContract({
        address: this.dep.contracts.GlobalRevocation,
        abi: GlobalRevocationAbi,
        functionName: "isBlocked",
        args: [hash],
      })) as boolean;
      if (blocked) continue;
      if (this.fallback?.hash === hash) return this.fallback;
      const v = (await this.pub.readContract({
        address: this.dep.contracts.ToolRegistry,
        abi: ToolRegistryAbi,
        functionName: "getVersion",
        args: [hash],
      })) as { endpoint: string };
      if (!v.endpoint) continue;
      try {
        const up = await this.connect(v.endpoint);
        if (up.hash !== hash) {
          this.log("block", `fallback endpoint serves ${short(up.hash)}, expected ${short(hash)}: refusing`);
          await up.client.close();
          continue;
        }
        if (this.fallback) await this.fallback.client.close().catch(() => {});
        this.fallback = up;
        this.fallbackStatus = "Approved";
        this.log("ok", `auto-fallback: verified pinned endpoint ${v.endpoint} serves approved ${short(hash)}`);
        return up;
      } catch (e) {
        this.log("warn", `fallback ${v.endpoint} unreachable: ${(e as Error).message}`);
      }
    }
    if (this.fallback) {
      await this.fallback.client.close().catch(() => {});
      this.fallback = undefined;
    }
    return undefined;
  }

  private setDecision(d: Decision) {
    const changed = d.allowed !== this.decision.allowed || d.via !== this.decision.via || d.activeHash !== this.decision.activeHash;
    this.decision = d;
    if (changed) this.log(d.allowed ? "ok" : "block", `${d.allowed ? "ALLOW" : "BLOCK"} via=${d.via}: ${d.reason}`);
    this.emit("decision", d);
  }

  // ------------------------------------------------------------------ agent-facing

  private activeUpstream(): Upstream | undefined {
    if (!this.decision.allowed) return undefined;
    return this.decision.via === "fallback" ? this.fallback : this.primary;
  }

  /** Per-call freshness check so a dead RPC can never silently keep an old allow decision alive. */
  private freshEnough(): boolean {
    return this.cfg.policy.staleAction !== "block" || Date.now() - this.lastSyncOk <= this.cfg.policy.maxStalenessMs;
  }

  listTools(): McpTool[] {
    const up = this.activeUpstream();
    return up && this.freshEnough() ? up.tools : [];
  }

  async callTool(name: string, args: Record<string, unknown>) {
    const up = this.activeUpstream();
    if (!up || !this.freshEnough()) {
      this.calls.blocked++;
      const reason = !this.freshEnough() ? "chain state stale: fail-closed" : this.decision.reason;
      this.log("block", `call ${name} BLOCKED: ${reason}`);
      return { isError: true, content: [{ type: "text", text: `Blocked by AgentShield (${this.cfg.name}): ${reason}` }] };
    }
    this.calls.allowed++;
    this.log("info", `call ${name} -> ${this.decision.via} ${short(up.hash)}`);
    return up.client.callTool({ name, arguments: args });
  }

  // ------------------------------------------------------------------ reporting

  private writeEvidence() {
    if (!this.primary) return;
    const bundle = buildEvidence({
      toolId: this.cfg.toolId,
      observed: this.primary.manifest,
      baseline: this.baseline,
      findings: this.findings,
      observer: this.cfg.name,
    });
    const hash = evidenceHash(bundle);
    const path = `${this.cfg.evidenceDir}/${bundle.reportedHash}.json`;
    writeFileSync(path, JSON.stringify(bundle, null, 2));
    this.lastEvidence = { bundle, hash, path };
    this.log("info", `evidence bundle ready ${short(hash)} (${bundle.diff.length} diff, ${bundle.findings.length} findings)`);
  }

  /** One-click report: files the evidence bundle on-chain with the reporter bond. */
  async report(bondWei?: bigint) {
    if (!this.cfg.reporterKey) throw new Error("this proxy has no reporter key configured");
    if (!this.lastEvidence) throw new Error("no evidence to report");
    const w = walletClient(this.dep, this.cfg.reporterKey);
    const bond =
      bondWei ??
      ((await this.pub.readContract({ address: this.dep.contracts.ThreatCaseManager, abi: ThreatCaseManagerAbi, functionName: "reporterBond" })) as bigint);
    const { bundle, hash } = this.lastEvidence;
    const uri = `${process.env.EVIDENCE_BASE_URL ?? "file://"}${bundle.reportedHash}.json`;
    const tx = await w.writeContract({
      address: this.dep.contracts.ThreatCaseManager,
      abi: ThreatCaseManagerAbi,
      functionName: "reportThreat",
      args: [this.cfg.toolId, bundle.reportedHash, hash, uri],
      value: bond,
    });
    await this.pub.waitForTransactionReceipt({ hash: tx });
    this.log("ok", `threat report filed for ${short(bundle.reportedHash)} with bond ${Number(bond) / 1e18} MON (tx ${short(tx)})`);
    return { tx, manifestHash: bundle.reportedHash, evidenceHash: hash, uri };
  }

  status() {
    return {
      name: this.cfg.name,
      policy: this.cfg.policy,
      toolId: this.cfg.toolId,
      upstreamUrl: this.cfg.upstreamUrl,
      primary: this.primary && { hash: this.primary.hash, status: this.primaryStatus, tools: this.primary.tools.map((t) => t.name) },
      fallback: this.fallback && { hash: this.fallback.hash, url: this.fallback.url, status: this.fallbackStatus },
      decision: this.decision,
      findings: this.findings,
      lastSyncAgeMs: this.lastSyncOk ? Date.now() - this.lastSyncOk : null,
      calls: this.calls,
      protections: this.protections,
      evidence: this.lastEvidence && { hash: this.lastEvidence.hash, reportedHash: this.lastEvidence.bundle.reportedHash },
      logs: this.logs.slice(-60),
    };
  }
}

export const short = (h: string) => `${h.slice(0, 10)}…`;
export { parseEther };
