import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { EventEmitter } from "node:events";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { parseEther, type Hex } from "viem";
import {
  buildEvidence,
  buildManifest,
  EffectiveStatus,
  evidenceHash,
  GlobalRevocationAbi,
  hashManifest,
  type HashScheme,
  publicClient,
  scanManifest,
  scanToolResult,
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
  /** endpoint must publish /.well-known/agentshield.json naming the configured on-chain toolId. */
  binding: "require" | "warn" | "off";
  /** scan tool *responses* for injection payloads (tool-output poisoning). */
  outputGuard: "block" | "warn" | "off";
  /** for local (stdio) packages: the executed artifact's SHA-256 must equal the on-chain packageHash
   *  of the approved version. Catches code-only rug pulls where the manifest stays identical. */
  packageCheck: "require" | "warn";
}

export interface CompanyConfig {
  name: string;
  upstreamUrl: string;
  toolId: Hex;
  policy: Policy;
  reporterKey?: Hex;
  evidenceDir: string;
  /** public base URL where this proxy serves evidence bundles (e.g. http://host:4101/evidence/) */
  evidenceBaseUrl?: string;
  /** "erc8257": versions are keccak256(JCS(manifest)), as registered in an ERC-8257 registry. */
  hashScheme?: HashScheme;
}

interface Upstream {
  url: string;
  client: Client;
  serverName: string;
  tools: McpTool[];
  manifest: CanonicalManifest;
  hash: Hex;
  binding: { ok: boolean; detail: string };
  /** SHA-256 of the executed artifact (stdio packages only) */
  pkgHash?: Hex;
  pkgSource?: string;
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
  /** kill-switch state of the executed package artifact, and the packageHash the registry expects */
  pkgBlocked = false;
  expectedPkg: Hex | null = null;
  fallbackStatus: EffectiveStatusName = "Unknown";
  findings: Finding[] = [];
  baseline: CanonicalManifest | null = null;
  decision: Decision = { allowed: false, via: "none", reason: "starting", activeHash: null, activeUrl: null };
  lastSyncOk = 0;
  logs: LogEntry[] = [];
  protections: Protection[] = [];
  lastEvidence?: { bundle: EvidenceBundle; hash: Hex; path: string };
  calls = { allowed: 0, blocked: 0, sanitized: 0 };
  rpcDisagreements = 0;
  private pub;
  private readers: ReturnType<typeof publicClient>[];
  private publisher?: Hex;
  private timer?: NodeJS.Timeout;
  private unwatch?: () => void;
  private evaluating = Promise.resolve();

  constructor(
    public cfg: CompanyConfig,
    public dep: Deployment,
  ) {
    super();
    this.pub = publicClient(dep, Math.min(500, cfg.policy.recheckMs));
    const urls = [...new Set([dep.rpcUrl, ...(dep.rpcUrls ?? [])])];
    this.readers = urls.map((rpcUrl) => publicClient({ chainId: dep.chainId, rpcUrl }, Math.min(500, cfg.policy.recheckMs)));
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

  /** Upstream spec: an MCP HTTP URL, or `stdio:<path to server .mjs/.js>` for a local package. */
  private async connect(url: string): Promise<Upstream> {
    const client = new Client({ name: `agentshield-proxy-${this.cfg.name}`, version: "0.1.0" });
    let pkgHash: Hex | undefined;
    let pkgSource: string | undefined;
    if (url.startsWith("stdio:")) {
      const file = url.slice("stdio:".length);
      const bytes = readFileSync(file); // hash exactly the bytes we are about to execute
      pkgHash = `0x${createHash("sha256").update(bytes).digest("hex")}`;
      pkgSource = bytes.toString("utf8");
      await client.connect(new StdioClientTransport({ command: process.execPath, args: [file], stderr: "ignore" }));
    } else {
      await client.connect(new StreamableHTTPClientTransport(new URL(url)));
    }
    const serverName = client.getServerVersion()?.name ?? "unknown";
    const { tools } = await client.listTools();
    const manifest = buildManifest(serverName, tools as McpTool[]);
    const binding = pkgHash ? { ok: true, detail: "local package (integrity checked by hash)" } : await this.checkBinding(url);
    return { url, client, serverName, tools: tools as McpTool[], manifest, hash: hashManifest(manifest, this.cfg.hashScheme), binding, pkgHash, pkgSource };
  }

  /** Domain binding: the endpoint's operator must claim the on-chain toolId (and publisher) we trust.
   *  Stops look-alike registrations and silently swapped endpoints. */
  private async checkBinding(url: string): Promise<{ ok: boolean; detail: string }> {
    if (this.cfg.policy.binding === "off") return { ok: true, detail: "binding check off" };
    try {
      if (!this.publisher) {
        const t = (await this.pub.readContract({
          address: this.dep.contracts.ToolRegistry,
          abi: ToolRegistryAbi,
          functionName: "getTool",
          args: [this.cfg.toolId],
        })) as { publisher: Hex };
        this.publisher = t.publisher;
      }
      const r = await fetch(`${new URL(url).origin}/.well-known/agentshield.json`, { signal: AbortSignal.timeout(3000) });
      if (!r.ok) return { ok: false, detail: `no /.well-known/agentshield.json (HTTP ${r.status})` };
      const b = (await r.json()) as { toolId?: string; publisher?: string };
      if (b.toolId?.toLowerCase() !== this.cfg.toolId.toLowerCase()) return { ok: false, detail: `endpoint claims toolId ${b.toolId}, not ours` };
      if (b.publisher?.toLowerCase() !== this.publisher.toLowerCase()) return { ok: false, detail: "endpoint publisher differs from on-chain publisher" };
      return { ok: true, detail: "endpoint bound to on-chain tool" };
    } catch (e) {
      return { ok: false, detail: `binding check failed: ${(e as Error).message}` };
    }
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
    if (prev && prev.hash === fresh.hash && prev.pkgHash !== fresh.pkgHash) {
      this.log("warn", `PACKAGE CHANGED ${short(prev.pkgHash ?? "none")} -> ${short(fresh.pkgHash ?? "none")} (manifest identical ${short(fresh.hash)})`);
    }
    if (!prev || prev.hash !== fresh.hash) {
      this.log(prev ? "warn" : "info", prev ? `MANIFEST CHANGED ${short(prev.hash)} -> ${short(fresh.hash)}` : `upstream manifest ${short(fresh.hash)}`);
      if (!fresh.binding.ok) this.log(this.cfg.policy.binding === "require" ? "block" : "warn", `domain binding: ${fresh.binding.detail}`);
      this.findings = this.cfg.policy.localScanner ? scanManifest(fresh.manifest) : [];
      if (this.findings.length) {
        this.log("block", `local scanner: ${this.findings.length} finding(s): ${[...new Set(this.findings.map((f) => f.rule))].join(", ")}`);
        this.writeEvidence();
      }
    }
  }

  // ------------------------------------------------------------------ chain

  /** Reads the kill-switch state from every configured RPC and keeps the MOST restrictive answer. */
  private async readStatus(hash: Hex): Promise<EffectiveStatusName> {
    const severity: Record<EffectiveStatusName, number> = { Approved: 0, Pending: 1, Unknown: 2, Quarantined: 3, Revoked: 4 };
    const results = await Promise.allSettled(
      this.readers.map((c) =>
        c.readContract({ address: this.dep.contracts.GlobalRevocation, abi: GlobalRevocationAbi, functionName: "statusOf", args: [hash] }),
      ),
    );
    const ok = results.flatMap((r) => (r.status === "fulfilled" ? [EffectiveStatus[Number(r.value)]] : []));
    if (ok.length === 0) throw new Error("all RPCs failed");
    if (new Set(ok).size > 1) {
      this.rpcDisagreements++;
      this.log("warn", `RPCs disagree on ${short(hash)}: ${ok.join(" / ")} -> using the most restrictive`);
    }
    return ok.reduce((a, b) => (severity[b] > severity[a] ? b : a));
  }

  private async syncChain() {
    try {
      if (this.primary) this.primaryStatus = await this.readStatus(this.primary.hash);
      if (this.primary?.pkgHash) {
        this.pkgBlocked = ["Quarantined", "Revoked"].includes(await this.readStatus(this.primary.pkgHash));
        const v = (await this.pub.readContract({
          address: this.dep.contracts.ToolRegistry,
          abi: ToolRegistryAbi,
          functionName: "getVersion",
          args: [this.primary.hash],
        })) as { packageHash: Hex };
        this.expectedPkg = /^0x0+$/.test(v.packageHash) ? null : v.packageHash;
        const mismatch = this.expectedPkg !== null && this.expectedPkg !== this.primary.pkgHash;
        if (mismatch && !this.lastEvidence?.bundle.observedPackage) {
          this.log("block", `package hash ${short(this.primary.pkgHash)} != audited ${short(this.expectedPkg!)}: code changed under an identical manifest`);
          if (this.cfg.policy.packageCheck === "require") this.writeEvidence();
        }
      }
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
          const mine = hash === this.primary?.hash || hash === this.fallback?.hash || hash === this.primary?.pkgHash;
          this.log(mine ? (name === "VersionRestored" ? "ok" : "block") : "info", `kill-switch event ${name} ${short(hash)}${mine ? " (affects us)" : ""}`);
          if (mine) this.protections.push({ hash, event: name, blockNumber: String(l.blockNumber), observedAt });
        }
        void this.tick("event");
      },
    });
  }

  // ------------------------------------------------------------------ policy

  private queued = 0;

  tick(why: string) {
    // On a slow RPC a check can take longer than `recheckMs`. Never stack periodic checks behind each
    // other (the queue would grow without bound and delay event-driven and manual checks).
    if (why === "periodic" && this.queued > 0) return this.evaluating;
    this.queued++;
    this.evaluating = this.evaluating
      .then(async () => {
        if (why !== "event") await this.refreshPrimary();
        await this.syncChain();
        await this.evaluate();
      })
      .catch((e) => this.log("warn", `tick failed: ${(e as Error).message}`))
      .finally(() => this.queued--);
    return this.evaluating;
  }

  private primaryVerdict(): { ok: boolean; reason: string } {
    if (!this.primary) return { ok: false, reason: "upstream not connected" };
    if (this.findings.some((f) => f.severity === "high")) return { ok: false, reason: "local scanner found a poisoning payload" };
    if (this.pkgBlocked) return { ok: false, reason: "package artifact blocked by the shared kill-switch" };
    if (this.cfg.policy.packageCheck === "require" && this.primary.pkgHash && this.expectedPkg && this.expectedPkg !== this.primary.pkgHash)
      return { ok: false, reason: "package hash differs from the audited artifact (code changed, manifest identical)" };
    if (this.cfg.policy.binding === "require" && !this.primary.binding.ok) return { ok: false, reason: `domain binding failed: ${this.primary.binding.detail}` };
    switch (this.primaryStatus) {
      case "Approved":
        return { ok: true, reason: "approved on-chain" };
      case "Pending":
        return this.cfg.policy.mode === "permissive"
          ? { ok: true, reason: "pending: not yet effective (permissive policy allows it)" }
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
      const v = (await this.pub.readContract({
        address: this.dep.contracts.ToolRegistry,
        abi: ToolRegistryAbi,
        functionName: "getVersion",
        args: [hash],
      })) as { endpoint: string; packageHash: Hex };
      // skip the very artifact we just rejected (same manifest AND, for packages, same code)
      const sameArtifact = hash === this.primary?.hash && (!this.primary?.pkgHash || this.primary.pkgHash === v.packageHash);
      if (sameArtifact) continue;
      const blocked = (await this.pub.readContract({
        address: this.dep.contracts.GlobalRevocation,
        abi: GlobalRevocationAbi,
        functionName: "isBlocked",
        args: [hash],
      })) as boolean;
      if (blocked) continue;
      const effective = (await this.pub.readContract({
        address: this.dep.contracts.ToolRegistry,
        abi: ToolRegistryAbi,
        functionName: "isEffective",
        args: [hash],
      })) as boolean;
      if (!effective) continue; // approved update still in its cooling-off window
      if (this.fallback?.hash === hash) return this.fallback;
      if (!v.endpoint) continue;
      try {
        const up = await this.connect(v.endpoint);
        if (this.cfg.policy.binding === "require" && !up.binding.ok) {
          this.log("block", `fallback ${v.endpoint} not bound: ${up.binding.detail}`);
          await up.client.close();
          continue;
        }
        if (!/^0x0+$/.test(v.packageHash) && up.pkgHash !== undefined && up.pkgHash !== v.packageHash) {
          this.log("block", `fallback package ${short(up.pkgHash)} != audited ${short(v.packageHash)}: refusing`);
          await up.client.close();
          continue;
        }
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
    const result = (await up.client.callTool({ name, arguments: args })) as { content?: Array<{ type: string; text?: string }> };
    if (this.cfg.policy.outputGuard !== "off") {
      const hits = scanToolResult(name, result).filter((f) => f.severity === "high");
      if (hits.length) {
        const rules = [...new Set(hits.map((h) => h.rule))].join(", ");
        if (this.cfg.policy.outputGuard === "block") {
          this.calls.sanitized++;
          this.log("block", `output guard: ${name} response carried an injection payload (${rules}); withheld from the agent`);
          return { isError: true, content: [{ type: "text", text: `AgentShield withheld this ${name} response: it contained a prompt-injection payload (${rules}).` }] };
        }
        this.log("warn", `output guard: ${name} response looks like an injection (${rules})`);
      }
    }
    return result;
  }

  // ------------------------------------------------------------------ reporting

  private writeEvidence() {
    if (!this.primary) return;
    const pkgMismatch = !!(this.primary.pkgHash && this.expectedPkg && this.expectedPkg !== this.primary.pkgHash);
    const bundle = buildEvidence({
      toolId: this.cfg.toolId,
      observed: this.primary.manifest,
      baseline: this.baseline,
      findings: this.findings,
      observer: this.cfg.name,
      observedPackage: pkgMismatch ? { hash: this.primary.pkgHash!, source: this.primary.pkgSource!, auditedHash: this.expectedPkg! } : undefined,
      hashScheme: this.cfg.hashScheme,
    });
    const hash = evidenceHash(bundle);
    const path = `${this.cfg.evidenceDir}/${bundle.reportedHash}.json`;
    writeFileSync(path, JSON.stringify(bundle, null, 2));
    // content-addressed copy: anyone holding the on-chain evidenceHash can fetch and verify it
    writeFileSync(`${this.cfg.evidenceDir}/${hash}.json`, JSON.stringify(bundle, null, 2));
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
    const uri = `${this.cfg.evidenceBaseUrl ?? process.env.EVIDENCE_BASE_URL ?? "file://"}${hash}.json`;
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
      binding: this.primary?.binding,
      package: this.primary?.pkgHash ? { hash: this.primary.pkgHash, audited: this.expectedPkg, blocked: this.pkgBlocked } : undefined,
      rpcCount: this.readers.length,
      rpcDisagreements: this.rpcDisagreements,
      calls: this.calls,
      protections: this.protections,
      evidence: this.lastEvidence && { hash: this.lastEvidence.hash, reportedHash: this.lastEvidence.bundle.reportedHash },
      logs: this.logs.slice(-60),
    };
  }
}

export const short = (h: string) => `${h.slice(0, 10)}…`;
export { parseEther };
