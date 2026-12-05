import { useEffect, useRef, useState } from "react";
import { createPublicClient, formatEther, http, type Hex, type PublicClient } from "viem";
import { GlobalRevocationAbi, StakeVaultAbi, ThreatCaseManagerAbi, ToolRegistryAbi } from "../../shield/abi";

type Deployment = {
  network: string;
  chainId: number;
  rpcUrl: string;
  deployBlock: string;
  contracts: Record<"SecurityCouncil" | "StakeVault" | "ToolRegistry" | "GlobalRevocation" | "ThreatCaseManager", Hex>;
};
type ProxyCfg = { name: string; url: string };

const STATUS = ["Unknown", "Pending", "Approved", "Quarantined", "Revoked"] as const;
const VERDICT = ["—", "Upheld", "Rejected", "Fraudulent"] as const;
const CASE_STATUS = ["—", "Open", "Decided", "Disputed", "Resolved"] as const;
const short = (h?: string | null) => (h ? `${h.slice(0, 8)}…${h.slice(-4)}` : "—");
const mon = (v: bigint) => `${Number(formatEther(v)).toFixed(4)} MON`;
const time = (ms: number) => new Date(ms).toLocaleTimeString(undefined, { hour12: false }) + "." + String(ms % 1000).padStart(3, "0");

interface VersionRow {
  hash: Hex;
  label: string;
  endpoint: string;
  status: (typeof STATUS)[number];
  approvers: Hex[];
}
interface ToolRow {
  id: Hex;
  name: string;
  publisher: Hex;
  latestApproved: Hex;
  versions: VersionRow[];
}
interface CaseRow {
  id: number;
  manifestHash: Hex;
  reporter: Hex;
  bond: bigint;
  status: number;
  proposed: number;
  outcome: number;
  payloadInManifest: boolean;
  upheldVotes: number;
  rejectedVotes: number;
  fraudVotes: number;
  challenger: Hex;
}
interface FeedItem {
  key: string;
  block: bigint;
  idx: number;
  name: string;
  detail: string;
  tone: "bad" | "good" | "info";
}
interface Auditor {
  addr: Hex;
  free: bigint;
  locked: bigint;
  active: boolean;
  slashed: bigint;
}

const FEED_EVENTS: Record<string, FeedItem["tone"]> = {
  VersionQuarantined: "bad",
  VersionRevoked: "bad",
  VersionRestored: "good",
  QuarantineExtended: "bad",
  ThreatReported: "info",
  AuditorVoted: "info",
  CaseDecided: "info",
  CaseChallenged: "info",
  CaseResolved: "good",
  ApproverSlashed: "bad",
  StakeSlashed: "bad",
  AuditorJoined: "info",
  VersionPublished: "info",
  VersionApproved: "good",
};

function useChain(dep?: Deployment) {
  const [state, setState] = useState<{
    block?: bigint;
    tools: ToolRow[];
    cases: CaseRow[];
    feed: FeedItem[];
    auditors: Auditor[];
    pool?: bigint;
    error?: string;
  }>({ tools: [], cases: [], feed: [], auditors: [] });
  const cursor = useRef<bigint | null>(null);
  const feed = useRef<FeedItem[]>([]);
  const auditorSet = useRef(new Set<Hex>());
  const slashed = useRef(new Map<string, bigint>());

  useEffect(() => {
    if (!dep) return;
    const testnet = dep.chainId === 10143;
    // Public testnet RPCs rate-limit (429): retry with backoff there and poll less often (see interval below).
    const client = createPublicClient({
      transport: testnet ? http(dep.rpcUrl, { retryCount: 6, retryDelay: 400 }) : http(dep.rpcUrl),
    }) as PublicClient;
    const C = dep.contracts;
    const chunk = BigInt(dep.chainId === 10143 ? 100 : 5000);
    let stop = false;

    async function pullLogs(latest: bigint) {
      let from = cursor.current ?? (dep!.chainId === 10143 && latest - BigInt(dep!.deployBlock) > 3000n ? latest - 3000n : BigInt(dep!.deployBlock));
      while (from <= latest) {
        const to = from + chunk - 1n > latest ? latest : from + chunk - 1n;
        const sets = await Promise.all([
          client.getContractEvents({ address: C.GlobalRevocation, abi: GlobalRevocationAbi, fromBlock: from, toBlock: to }),
          client.getContractEvents({ address: C.ThreatCaseManager, abi: ThreatCaseManagerAbi, fromBlock: from, toBlock: to }),
          client.getContractEvents({ address: C.StakeVault, abi: StakeVaultAbi, fromBlock: from, toBlock: to }),
          client.getContractEvents({ address: C.ToolRegistry, abi: ToolRegistryAbi, fromBlock: from, toBlock: to }),
        ]);
        for (const l of sets.flat() as Array<{ eventName: string; args: Record<string, any>; blockNumber: bigint; logIndex: number; transactionHash: Hex }>) {
          const a = l.args;
          if (l.eventName === "AuditorJoined") auditorSet.current.add(a.auditor);
          if (l.eventName === "StakeSlashed") slashed.current.set(a.account, (slashed.current.get(a.account) ?? 0n) + a.amount);
          const tone = FEED_EVENTS[l.eventName];
          if (!tone) continue;
          let detail = "";
          if (a.manifestHash) detail += `version ${short(a.manifestHash)} `;
          if (a.caseId !== undefined) detail += `case #${a.caseId} `;
          if (a.verdict !== undefined) detail += `verdict ${VERDICT[a.verdict]} `;
          if (a.outcome !== undefined) detail += `outcome ${VERDICT[a.outcome]} `;
          if (a.proposed !== undefined) detail += `proposed ${VERDICT[a.proposed]} `;
          if (a.auditor) detail += `auditor ${short(a.auditor)} `;
          if (a.account) detail += `${short(a.account)} `;
          if (a.amount !== undefined) detail += mon(a.amount) + " ";
          if (a.bond !== undefined) detail += `bond ${mon(a.bond)} `;
          if (a.label) detail += `label ${a.label} `;
          feed.current.push({ key: `${l.transactionHash}-${l.logIndex}`, block: l.blockNumber, idx: l.logIndex, name: l.eventName, detail, tone });
        }
        from = to + 1n;
        cursor.current = from; // keep progress if a later chunk fails (rate limits)
      }
      cursor.current = latest + 1n;
      feed.current = feed.current.sort((a, b) => (a.block === b.block ? b.idx - a.idx : a.block > b.block ? -1 : 1)).slice(0, 80);
    }

    let busy = false;
    async function refresh() {
      if (busy) return; // never overlap refreshes (they pile up on a slow / rate-limited RPC)
      busy = true;
      try {
        const block = await client.getBlockNumber();
        await pullLogs(block);
        const ids = (await client.readContract({ address: C.ToolRegistry, abi: ToolRegistryAbi, functionName: "getToolIds" })) as Hex[];
        const tools: ToolRow[] = [];
        for (const id of ids) {
          const t = (await client.readContract({ address: C.ToolRegistry, abi: ToolRegistryAbi, functionName: "getTool", args: [id] })) as any;
          const hashes = (await client.readContract({ address: C.ToolRegistry, abi: ToolRegistryAbi, functionName: "getToolVersions", args: [id] })) as Hex[];
          const versions: VersionRow[] = [];
          for (const h of hashes) {
            const [v, s, apps] = await Promise.all([
              client.readContract({ address: C.ToolRegistry, abi: ToolRegistryAbi, functionName: "getVersion", args: [h] }) as Promise<any>,
              client.readContract({ address: C.GlobalRevocation, abi: GlobalRevocationAbi, functionName: "statusOf", args: [h] }) as Promise<number>,
              client.readContract({ address: C.ToolRegistry, abi: ToolRegistryAbi, functionName: "getApprovals", args: [h] }) as Promise<any[]>,
            ]);
            apps.forEach((x) => auditorSet.current.add(x.auditor));
            versions.push({ hash: h, label: v.label, endpoint: v.endpoint, status: STATUS[s], approvers: apps.map((x) => x.auditor) });
          }
          tools.push({ id, name: t.name, publisher: t.publisher, latestApproved: t.latestApproved, versions });
        }
        const n = Number(await client.readContract({ address: C.ThreatCaseManager, abi: ThreatCaseManagerAbi, functionName: "caseCount" }));
        const cases: CaseRow[] = [];
        for (let i = n; i >= 1; i--) {
          const c = (await client.readContract({ address: C.ThreatCaseManager, abi: ThreatCaseManagerAbi, functionName: "getCase", args: [BigInt(i)] })) as any;
          cases.push({ id: i, ...c });
        }
        // getAuditors() only exists on newer deployments; older ones fall back to AuditorJoined events
        const listed = (await client
          .readContract({ address: C.StakeVault, abi: StakeVaultAbi, functionName: "getAuditors" })
          .catch(() => [])) as Hex[];
        listed.forEach((x) => auditorSet.current.add(x));
        const auditors: Auditor[] = [];
        for (const addr of auditorSet.current) {
          const [[free, locked], active] = await Promise.all([
            client.readContract({ address: C.StakeVault, abi: StakeVaultAbi, functionName: "balanceOf", args: [addr] }) as Promise<[bigint, bigint]>,
            client.readContract({ address: C.StakeVault, abi: StakeVaultAbi, functionName: "isActiveAuditor", args: [addr] }) as Promise<boolean>,
          ]);
          auditors.push({ addr, free, locked, active, slashed: slashed.current.get(addr) ?? 0n });
        }
        const pool = (await client.readContract({ address: C.StakeVault, abi: StakeVaultAbi, functionName: "bountyPool" })) as bigint;
        if (!stop) setState({ block, tools, cases, feed: [...feed.current], auditors, pool });
      } catch (e) {
        if (!stop) setState((s) => ({ ...s, error: (e as Error).message.split("\n")[0] }));
      } finally {
        busy = false;
      }
    }
    void refresh();
    const t = setInterval(refresh, testnet ? 4000 : 1500);
    return () => {
      stop = true;
      clearInterval(t);
    };
  }, [dep]);
  return state;
}

function useProxies(cfgs: ProxyCfg[]) {
  const [st, setSt] = useState<Record<string, any>>({});
  useEffect(() => {
    let stop = false;
    async function poll() {
      const out: Record<string, any> = {};
      await Promise.all(
        cfgs.map(async (c) => {
          try {
            out[c.name] = await (await fetch(`${c.url}/status`)).json();
          } catch {
            out[c.name] = null;
          }
        }),
      );
      if (!stop) setSt(out);
    }
    void poll();
    const t = setInterval(poll, 700);
    return () => {
      stop = true;
      clearInterval(t);
    };
  }, [cfgs]);
  return st;
}

function CompanyCard({ cfg, s }: { cfg: ProxyCfg; s: any }) {
  if (!s)
    return (
      <div className="card company offline">
        <h3>{cfg.name}</h3>
        <p className="muted">proxy offline ({cfg.url})</p>
      </div>
    );
  const d = s.decision;
  const tone = !d.allowed ? "bad" : d.via === "fallback" ? "warn" : "good";
  const last = s.protections?.[s.protections.length - 1];
  return (
    <div className={`card company ${tone}`}>
      <div className="row">
        <h3>{s.name}</h3>
        <span className={`pill ${tone}`}>{!d.allowed ? "BLOCKED" : d.via === "fallback" ? "ROLLED BACK" : "PROTECTED"}</span>
      </div>
      <div className="kv">
        <span>policy</span>
        <b>
          {s.policy.mode}
          {s.policy.localScanner ? " + scanner" : ""}
        </b>
        <span>upstream serves</span>
        <code>
          {short(s.primary?.hash)} <i className={`st ${s.primary?.status}`}>{s.primary?.status}</i>
        </code>
        <span>agent routed to</span>
        <code>{d.activeHash ? short(d.activeHash) : "nothing"}</code>
        <span>chain sync</span>
        <b>{s.lastSyncAgeMs == null ? "—" : `${s.lastSyncAgeMs} ms ago`}</b>
        <span>tool calls</span>
        <b>
          {s.calls.allowed} allowed / {s.calls.blocked} blocked
        </b>
      </div>
      <p className="reason">{d.reason}</p>
      {last && (
        <p className="prot">
          🛡 {last.event} received {time(last.observedAt)} (block {last.blockNumber})
        </p>
      )}
      <ul className="log">
        {s.logs
          .slice(-7)
          .reverse()
          .map((l: any, i: number) => (
            <li key={i} className={l.level}>
              <span>{time(l.t)}</span> {l.msg}
            </li>
          ))}
      </ul>
    </div>
  );
}

export function App() {
  const [dep, setDep] = useState<Deployment>();
  const [proxies, setProxies] = useState<ProxyCfg[]>([]);
  useEffect(() => {
    fetch("/deployment.json").then((r) => r.json()).then(setDep).catch(() => {});
    fetch("/proxies.json").then((r) => r.json()).then(setProxies).catch(() => {});
  }, []);
  const chain = useChain(dep);
  const ps = useProxies(proxies);
  const explorer = dep?.chainId === 10143 ? "https://testnet.monadvision.com/address/" : null;

  return (
    <div className="app">
      <header>
        <div>
          <h1>🛡 AgentShield</h1>
          <p className="tag">One company's threat detection protects every connected company.</p>
        </div>
        <div className="net">
          <b>{dep ? (dep.chainId === 10143 ? "Monad Testnet" : `Local chain ${dep.chainId}`) : "no deployment.json"}</b>
          <span>block {chain.block?.toString() ?? "…"}</span>
          {chain.pool !== undefined && <span>bounty pool {mon(chain.pool)}</span>}
          {chain.error && <span className="err">{chain.error}</span>}
        </div>
      </header>

      <section className="companies">
        {proxies.map((p) => (
          <CompanyCard key={p.name} cfg={p} s={ps[p.name]} />
        ))}
      </section>

      <div className="grid">
        <div>
          <section className="card">
            <h2>Tool registry (content-addressed)</h2>
            {chain.tools.map((t) => (
              <div key={t.id} className="tool">
                <div className="row">
                  <b>{t.name}</b>
                  <span className="muted">publisher {short(t.publisher)}</span>
                </div>
                <table>
                  <thead>
                    <tr>
                      <th>label</th>
                      <th>manifest SHA-256</th>
                      <th>status</th>
                      <th>approved by</th>
                    </tr>
                  </thead>
                  <tbody>
                    {t.versions.map((v) => (
                      <tr key={v.hash}>
                        <td>{v.label}</td>
                        <td>
                          <code title={v.hash}>{short(v.hash)}</code>
                        </td>
                        <td>
                          <i className={`st ${v.status}`}>{v.status}</i>
                        </td>
                        <td>{v.approvers.map(short).join(", ") || "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ))}
          </section>

          <section className="card">
            <h2>Threat cases</h2>
            <table>
              <thead>
                <tr>
                  <th>#</th>
                  <th>target</th>
                  <th>reporter / bond</th>
                  <th>votes U/R/F</th>
                  <th>status</th>
                  <th>outcome</th>
                </tr>
              </thead>
              <tbody>
                {chain.cases.map((c) => (
                  <tr key={c.id}>
                    <td>{c.id}</td>
                    <td>
                      <code>{short(c.manifestHash)}</code>
                    </td>
                    <td>
                      {short(c.reporter)} · {mon(c.bond)}
                    </td>
                    <td>
                      {c.upheldVotes}/{c.rejectedVotes}/{c.fraudVotes}
                    </td>
                    <td>
                      {CASE_STATUS[c.status]}
                      {c.status === 3 ? " (council)" : ""}
                    </td>
                    <td>
                      <i className={`v v${c.outcome}`}>{VERDICT[c.outcome]}</i>
                      {c.payloadInManifest ? (c.status === 4 ? " · approvers slashed" : " · approvers at risk") : ""}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>

          <section className="card">
            <h2>Auditors (stake at risk)</h2>
            <table>
              <thead>
                <tr>
                  <th>auditor</th>
                  <th>locked</th>
                  <th>free</th>
                  <th>slashed</th>
                  <th>active</th>
                </tr>
              </thead>
              <tbody>
                {chain.auditors.map((a) => (
                  <tr key={a.addr}>
                    <td>{explorer ? <a href={explorer + a.addr}>{short(a.addr)}</a> : short(a.addr)}</td>
                    <td>{mon(a.locked)}</td>
                    <td>{mon(a.free)}</td>
                    <td className={a.slashed ? "badtxt" : ""}>{a.slashed ? mon(a.slashed) : "—"}</td>
                    <td>{a.active ? "yes" : "no"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        </div>

        <section className="card feed">
          <h2>Kill-switch & due-process feed</h2>
          <ul>
            {chain.feed.map((f) => (
              <li key={f.key} className={f.tone}>
                <span className="blk">#{f.block.toString()}</span> <b>{f.name}</b> <span className="muted">{f.detail}</span>
              </li>
            ))}
          </ul>
          {dep && (
            <div className="contracts">
              {Object.entries(dep.contracts).map(([k, v]) => (
                <div key={k}>
                  <span>{k}</span> {explorer ? <a href={explorer + v}>{short(v)}</a> : <code>{short(v)}</code>}
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
