import { useEffect, useMemo, useRef, useState } from "react";
import { createPublicClient, decodeEventLog, defineChain, formatEther, http, type Abi, type Hex, type PublicClient } from "viem";
import { CouncilArbitratorAbi, GlobalRevocationAbi, StakeVaultAbi, ThreatCaseManagerAbi, ToolRegistryAbi } from "../../shield/abi";

type ContractName = "SecurityCouncil" | "StakeVault" | "ToolRegistry" | "GlobalRevocation" | "ThreatCaseManager" | "CouncilArbitrator" | "MockERC8257Registry";
type Deployment = {
  network: string;
  chainId: number;
  rpcUrl: string;
  rpcUrls?: string[];
  deployBlock: string;
  contracts: Partial<Record<ContractName, Hex>> & Record<"StakeVault" | "ToolRegistry" | "GlobalRevocation" | "ThreatCaseManager", Hex>;
};
type ProxyCfg = { name: string; url: string };
type Tone = "ok" | "hold" | "cut" | "chain" | "idle";

// One ABI with every event we show, so a single eth_getLogs over all contracts can be decoded.
const EVENTS_ABI = [GlobalRevocationAbi, ThreatCaseManagerAbi, StakeVaultAbi, ToolRegistryAbi, CouncilArbitratorAbi]
  .flatMap((a) => a as readonly any[])
  .filter((x, i, all) => x.type === "event" && all.findIndex((y) => y.type === "event" && y.name === x.name) === i) as Abi;

const STATUS = ["Unknown", "Pending", "Approved", "Quarantined", "Revoked"] as const;
const VERDICT = ["None", "Upheld", "Rejected", "Fraudulent"] as const;
const CASE_STATUS = ["None", "Open", "Decided", "Appealed", "Resolved"] as const;
const short = (h?: string | null) => (h ? `${h.slice(0, 6)}…${h.slice(-4)}` : "none");
const mon = (v: bigint, d = 3) => `${Number(formatEther(v)).toFixed(d)} MON`;
const clock = (ms: number) => new Date(ms).toLocaleTimeString(undefined, { hour12: false });
const statusTone = (s?: string): Tone => (s === "Approved" ? "ok" : s === "Revoked" ? "cut" : s === "Quarantined" || s === "Pending" ? "hold" : "idle");

interface VersionRow { hash: Hex; label: string; endpoint: string; status: (typeof STATUS)[number]; approvers: Hex[] }
interface ToolRow { id: Hex; name: string; publisher: Hex; latestApproved: Hex; versions: VersionRow[] }
interface CaseRow {
  id: number; manifestHash: Hex; reporter: Hex; bond: bigint; status: number; proposed: number; outcome: number;
  payloadInManifest: boolean; upheldVotes: number; rejectedVotes: number; fraudVotes: number; challenger: Hex;
}
interface FeedItem { key: string; block: bigint; idx: number; tx: Hex; name: string; detail: string; tone: Tone }
interface Auditor { addr: Hex; free: bigint; locked: bigint; active: boolean; slashed: bigint }
interface Candidate { addr: Hex; sponsors: Hex[]; executableAt?: number; accredited: boolean }

// Plain-language names for the on-chain events shown in the activity feed.
const FEED: Record<string, [string, Tone]> = {
  VersionPublished: ["Version published", "idle"],
  VersionApproved: ["Version approved by an auditor", "ok"],
  ThreatReported: ["Threat reported with a bond", "hold"],
  VersionQuarantined: ["Version quarantined network-wide", "hold"],
  QuarantineExtended: ["Quarantine extended", "hold"],
  AuditorVoted: ["Auditor voted", "chain"],
  CaseDecided: ["Auditor quorum reached", "chain"],
  CaseChallenged: ["Publisher challenged the case", "chain"],
  RulingQueued: ["Appeal ruling queued behind timelock", "chain"],
  RulingExecuted: ["Appeal ruling executed", "chain"],
  CaseResolved: ["Case resolved", "ok"],
  VersionRevoked: ["Version revoked network-wide", "cut"],
  VersionRestored: ["Version restored", "ok"],
  ApproverSlashed: ["Approver's bond slashed", "cut"],
  StakeSlashed: ["Stake slashed", "cut"],
  AuditorJoined: ["Auditor staked", "idle"],
  AuditorAccredited: ["Auditor accreditation changed", "ok"],
  AuditorSponsored: ["Auditor vouched for a newcomer", "chain"],
  PeerAccreditationQueued: ["Peer accreditation queued", "chain"],
};

function useChain(dep?: Deployment) {
  const [state, setState] = useState<{
    block?: bigint; tools: ToolRow[]; cases: CaseRow[]; feed: FeedItem[]; auditors: Auditor[]; candidates: Candidate[];
    pool?: bigint; error?: string; updatedAt?: number; historyDone?: boolean;
  }>({ tools: [], cases: [], feed: [], auditors: [], candidates: [] });
  const cursor = useRef<bigint | null>(null);
  const backfill = useRef<bigint | null>(null); // next older block still to scan (walks back to the deploy block)
  const feed = useRef<FeedItem[]>([]);
  const auditorSet = useRef(new Set<Hex>());
  const slashed = useRef(new Map<string, bigint>());
  const cands = useRef(new Map<string, Candidate>());

  useEffect(() => {
    if (!dep) return;
    const testnet = dep.chainId === 10143;
    // Public testnet RPCs rate-limit (429): the proxies use the primary RPC, so the dashboard reads from
    // the secondary one when there is one, retries with backoff and polls less often.
    const url = testnet && dep.rpcUrls?.length ? dep.rpcUrls[0] : dep.rpcUrl;
    // Multicall3 is deployed on Monad testnet: concurrent reads are folded into one eth_call.
    const chainDef = defineChain({
      id: dep.chainId,
      name: dep.network,
      nativeCurrency: { name: "MON", symbol: "MON", decimals: 18 },
      rpcUrls: { default: { http: [url] } },
      ...(testnet ? { contracts: { multicall3: { address: "0xcA11bde05977b3631167028862bE2a173976CA11" as Hex } } } : {}),
    });
    const client = createPublicClient({
      chain: chainDef,
      batch: testnet ? { multicall: { wait: 20 } } : undefined,
      transport: testnet ? http(url, { retryCount: 6, retryDelay: 600 }) : http(url),
    }) as PublicClient;
    const C = dep.contracts;
    const chunk = BigInt(testnet ? 100 : 5000);
    let stop = false;

    const deployBlock = BigInt(dep.deployBlock);

    async function scan(from: bigint, to: bigint) {
        const addresses = [C.GlobalRevocation, C.ThreatCaseManager, C.StakeVault, C.ToolRegistry, C.CouncilArbitrator].filter(Boolean) as Hex[];
        const raw = await client.getLogs({ address: addresses, fromBlock: from, toBlock: to });
        for (const r of raw) {
          let ev: { eventName: string; args: Record<string, any> };
          try {
            ev = decodeEventLog({ abi: EVENTS_ABI, data: r.data, topics: r.topics }) as any;
          } catch {
            continue; // an event we do not display
          }
          const l = { ...ev, blockNumber: r.blockNumber!, logIndex: r.logIndex!, transactionHash: r.transactionHash! };
          const a = l.args;
          if (l.eventName === "AuditorJoined") auditorSet.current.add(a.auditor);
          if (l.eventName === "StakeSlashed") slashed.current.set(a.account, (slashed.current.get(a.account) ?? 0n) + a.amount);
          if (l.eventName === "AuditorSponsored" || l.eventName === "PeerAccreditationQueued" || l.eventName === "AuditorAccredited") {
            const who = (a.candidate ?? a.auditor) as Hex;
            const c = cands.current.get(who) ?? { addr: who, sponsors: [], accredited: false };
            if (l.eventName === "AuditorSponsored" && !c.sponsors.includes(a.sponsor)) c.sponsors = [...c.sponsors, a.sponsor];
            if (l.eventName === "PeerAccreditationQueued") c.executableAt = Number(a.executableAt) * 1000;
            if (l.eventName === "AuditorAccredited") c.accredited = a.accredited;
            cands.current.set(who, c);
          }
          let meta = FEED[l.eventName];
          if (!meta) continue;
          if (l.eventName === "AuditorAccredited") meta = a.accredited ? ["Auditor accredited", "ok"] : ["Auditor accreditation withdrawn", "cut"];
          const bits: string[] = [];
          if (a.caseId !== undefined) bits.push(`case ${a.caseId}`);
          if (a.manifestHash) bits.push(`version ${short(a.manifestHash)}`);
          if (a.verdict !== undefined) bits.push(VERDICT[a.verdict]);
          if (a.outcome !== undefined) bits.push(VERDICT[a.outcome]);
          if (a.candidate) bits.push(`newcomer ${short(a.candidate)}`);
          if (a.auditor) bits.push(`auditor ${short(a.auditor)}`);
          if (a.account) bits.push(short(a.account));
          if (a.amount !== undefined) bits.push(mon(a.amount));
          if (a.bond !== undefined) bits.push(`bond ${mon(a.bond)}`);
          feed.current.push({ key: `${l.transactionHash}-${l.logIndex}`, block: l.blockNumber, idx: l.logIndex, tx: l.transactionHash, name: meta[0], detail: bits.join(", "), tone: meta[1] });
        }
    }

    async function pullLogs(latest: bigint) {
      // New blocks first, so the page is live right away (small window on a rate-limited testnet RPC).
      if (cursor.current === null) {
        const start = testnet && latest - deployBlock > 1000n ? latest - 1000n : deployBlock;
        cursor.current = start;
        backfill.current = start > deployBlock ? start - 1n : null;
      }
      let from = cursor.current;
      while (from <= latest) {
        const to = from + chunk - 1n > latest ? latest : from + chunk - 1n;
        await scan(from, to);
        from = to + 1n;
        cursor.current = from; // keep progress if a later chunk fails (rate limits)
      }
      // Then history, a few chunks per refresh, back to the deploy block.
      for (let round = 0; round < 4 && backfill.current !== null; round++) {
        const ranges: [bigint, bigint][] = [];
        for (let i = 0; i < 5 && backfill.current !== null; i++) {
          const hi: bigint = backfill.current;
          const lo: bigint = hi - chunk + 1n < deployBlock ? deployBlock : hi - chunk + 1n;
          ranges.push([lo, hi]);
          backfill.current = lo > deployBlock ? lo - 1n : null;
        }
        await Promise.all(ranges.map(([lo, hi]) => scan(lo, hi)));
      }
      const seen = new Set<string>();
      feed.current = feed.current
        .filter((f) => (seen.has(f.key) ? false : (seen.add(f.key), true)))
        .sort((a, b) => (a.block === b.block ? b.idx - a.idx : a.block > b.block ? -1 : 1))
        .slice(0, 60);
    }

    let busy = false;
    async function refresh() {
      if (busy) return; // never overlap refreshes (they pile up on a slow / rate-limited RPC)
      busy = true;
      try {
        const block = await client.getBlockNumber();
        await pullLogs(block);
        const ids = (await client.readContract({ address: C.ToolRegistry, abi: ToolRegistryAbi, functionName: "getToolIds" })) as Hex[];
        const tools: ToolRow[] = await Promise.all(ids.map(async (id) => {
          const [t, hashes] = (await Promise.all([
            client.readContract({ address: C.ToolRegistry, abi: ToolRegistryAbi, functionName: "getTool", args: [id] }),
            client.readContract({ address: C.ToolRegistry, abi: ToolRegistryAbi, functionName: "getToolVersions", args: [id] }),
          ])) as [any, Hex[]];
          const versions: VersionRow[] = await Promise.all(hashes.map(async (h) => {
            const [v, s, apps] = await Promise.all([
              client.readContract({ address: C.ToolRegistry, abi: ToolRegistryAbi, functionName: "getVersion", args: [h] }) as Promise<any>,
              client.readContract({ address: C.GlobalRevocation, abi: GlobalRevocationAbi, functionName: "statusOf", args: [h] }) as Promise<number>,
              client.readContract({ address: C.ToolRegistry, abi: ToolRegistryAbi, functionName: "getApprovals", args: [h] }) as Promise<any[]>,
            ]);
            apps.forEach((x) => auditorSet.current.add(x.auditor));
            return { hash: h, label: v.label, endpoint: v.endpoint, status: STATUS[s], approvers: apps.map((x) => x.auditor) } as VersionRow;
          }));
          return { id, name: t.name || "ERC-8257 tool", publisher: t.publisher, latestApproved: t.latestApproved, versions };
        }));
        const n = Number(await client.readContract({ address: C.ThreatCaseManager, abi: ThreatCaseManagerAbi, functionName: "caseCount" }));
        const cases: CaseRow[] = await Promise.all(
          Array.from({ length: n }, (_, k) => n - k).map(async (i) => ({
            id: i,
            ...((await client.readContract({ address: C.ThreatCaseManager, abi: ThreatCaseManagerAbi, functionName: "getCase", args: [BigInt(i)] })) as any),
          })),
        );
        // getAuditors() only exists on newer deployments; older ones fall back to AuditorJoined events
        const listed = (await client.readContract({ address: C.StakeVault, abi: StakeVaultAbi, functionName: "getAuditors" }).catch(() => [])) as Hex[];
        listed.forEach((x) => auditorSet.current.add(x));
        const auditors: Auditor[] = await Promise.all([...auditorSet.current].map(async (addr) => {
          const [[free, locked], active] = await Promise.all([
            client.readContract({ address: C.StakeVault, abi: StakeVaultAbi, functionName: "balanceOf", args: [addr] }) as Promise<[bigint, bigint]>,
            client.readContract({ address: C.StakeVault, abi: StakeVaultAbi, functionName: "isActiveAuditor", args: [addr] }) as Promise<boolean>,
          ]);
          return { addr, free, locked, active, slashed: slashed.current.get(addr) ?? 0n };
        }));
        const pool = (await client.readContract({ address: C.StakeVault, abi: StakeVaultAbi, functionName: "bountyPool" })) as bigint;
        const candidates: Candidate[] = [];
        for (const c of cands.current.values()) {
          if (c.sponsors.length === 0) continue;
          // read the live state instead of trusting event order (history is loaded newest-first)
          const [acc, at] = await Promise.all([
            client.readContract({ address: C.StakeVault, abi: StakeVaultAbi, functionName: "accredited", args: [c.addr] }) as Promise<boolean>,
            client.readContract({ address: C.StakeVault, abi: StakeVaultAbi, functionName: "peerAccreditAt", args: [c.addr] }) as Promise<bigint>,
          ]);
          candidates.push({ ...c, accredited: acc, executableAt: at > 0n ? Number(at) * 1000 : undefined });
        }
        if (!stop) setState({ block, tools, cases, feed: [...feed.current], auditors, candidates, pool, updatedAt: Date.now(), historyDone: backfill.current === null });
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

type Theme = "system" | "dark" | "light";
function useTheme(): [Theme, (t: Theme) => void] {
  const [theme, setTheme] = useState<Theme>(() => {
    try {
      return (localStorage.getItem("as-theme") as Theme) || "system";
    } catch {
      return "system";
    }
  });
  useEffect(() => {
    if (theme === "system") document.documentElement.removeAttribute("data-theme");
    else document.documentElement.setAttribute("data-theme", theme);
    try {
      localStorage.setItem("as-theme", theme);
    } catch {
      /* private mode: theme just isn't remembered */
    }
  }, [theme]);
  return [theme, setTheme];
}

/** What a company's proxy is doing right now, in plain words. */
function companyState(s: any): { tone: Tone; word: string; line: string } {
  if (!s) return { tone: "idle", word: "Offline", line: "Proxy not reachable" };
  const d = s.decision;
  if (!d.allowed) return { tone: "cut", word: "Blocked", line: d.reason };
  if (d.via === "fallback") return { tone: "hold", word: "Rolled back", line: d.reason };
  if (s.primary?.status === "Pending") return { tone: "hold", word: "Unaudited update", line: d.reason };
  return { tone: "ok", word: "Protected", line: d.reason };
}

function ThreatMap({ proxies, ps, labelOf, chainOk, block }: { proxies: ProxyCfg[]; ps: Record<string, any>; labelOf: (h?: string) => string; chainOk: boolean; block?: bigint }) {
  // Fixed layout for up to three companies around the chain; extra proxies are listed in the cards below.
  const spots = [
    { x: 120, y: 78 },
    { x: 640, y: 78 },
    { x: 640, y: 262 },
  ];
  const hub = { x: 380, y: 170 };
  const nodes = proxies.slice(0, 3).map((p, i) => ({ p, ...spots[i], st: companyState(ps[p.name]), s: ps[p.name] }));
  const auditors = { x: 120, y: 262 };
  const curve = (a: { x: number; y: number }, b: { x: number; y: number }) => `M${a.x} ${a.y} C${(a.x + b.x) / 2} ${a.y} ${(a.x + b.x) / 2} ${b.y} ${b.x} ${b.y}`;
  return (
    <svg className="map" viewBox="0 0 760 340" role="img" aria-label="Live state of every connected company and the shared kill-switch on Monad">
      <path className="edge" d={curve(auditors, hub)} />
      {nodes.map((n) => (
        <g key={n.p.name}>
          <path className={`edge t-${n.st.tone}`} d={curve(n, hub)} />
          {chainOk && <path className={`edge flow t-${n.st.tone}`} d={curve(hub, n)} />}
        </g>
      ))}
      <g className="hub">
        <polygon points="380,128 416,149 416,191 380,212 344,191 344,149" />
        <text x={380} y={166} className="hub-name">Monad</text>
        <text x={380} y={182} className="hub-sub">{block ? `block ${block.toString()}` : "connecting"}</text>
      </g>
      <g className="node t-chain">
        <circle cx={auditors.x} cy={auditors.y} r={9} />
        <text x={auditors.x} y={auditors.y + 30} className="n-name">Auditors</text>
        <text x={auditors.x} y={auditors.y + 45} className="n-sub">vote with bonds</text>
      </g>
      {nodes.map((n) => (
        <g key={n.p.name + n.st.tone} className={`node t-${n.st.tone}`}>
          <circle className="pulse" cx={n.x} cy={n.y} r={9} />
          <circle cx={n.x} cy={n.y} r={9} />
          <text x={n.x} y={n.y - 22} className="n-name">{n.p.name}</text>
          <text x={n.x} y={n.y + 28} className="n-state">{n.st.word}</text>
          <text x={n.x} y={n.y + 43} className="n-sub">
            {n.s?.decision?.activeHash ? `agents on ${labelOf(n.s.decision.activeHash)}` : "agents paused"}
          </text>
        </g>
      ))}
    </svg>
  );
}

function CompanyCard({ cfg, s, labelOf }: { cfg: ProxyCfg; s: any; labelOf: (h?: string) => string }) {
  const st = companyState(s);
  if (!s)
    return (
      <article className="company t-idle">
        <header><h3>{cfg.name}</h3><span className="tag t-idle">Offline</span></header>
        <p className="muted">Start the proxies with <code>npm run proxies</code>. Expected at {cfg.url}.</p>
      </article>
    );
  const last = s.protections?.[s.protections.length - 1];
  return (
    <article className={`company t-${st.tone}`}>
      <header>
        <h3>{s.name}</h3>
        <span className={`tag t-${st.tone}`}>{st.word}</span>
      </header>
      <p className="reason">{st.line}</p>
      <dl>
        <dt>Policy</dt>
        <dd>{s.policy.mode}{s.policy.localScanner ? ", local scanner on" : ""}</dd>
        <dt>Server offers</dt>
        <dd><code title={s.primary?.hash}>{labelOf(s.primary?.hash)}</code> <span className={`dot t-${statusTone(s.primary?.status)}`} />{s.primary?.status ?? "unknown"}</dd>
        <dt>Agents use</dt>
        <dd><code title={s.decision.activeHash}>{s.decision.activeHash ? labelOf(s.decision.activeHash) : "nothing"}</code></dd>
        <dt>Tool calls</dt>
        <dd>{s.calls.allowed} allowed, {s.calls.blocked} blocked</dd>
        <dt>Chain read</dt>
        <dd>{s.lastSyncAgeMs == null ? "not yet" : s.lastSyncAgeMs < 1500 ? "just now" : `${(s.lastSyncAgeMs / 1000).toFixed(1)} s ago`}, {s.rpcCount} RPC{s.rpcCount === 1 ? "" : "s"}</dd>
      </dl>
      {last && (
        <p className={`prot ${/Restored/.test(last.event) ? "t-ok" : ""}`}>
          Kill-switch {last.event.replace(/^Version/, "version ").toLowerCase()} received at {clock(last.observedAt)} (block {last.blockNumber})
        </p>
      )}
      <ol className="log" aria-label={`${s.name} proxy log`}>
        {s.logs.slice(-5).reverse().map((l: any, i: number) => (
          <li key={i} className={`lv-${l.level}`}><time>{clock(l.t)}</time>{l.msg}</li>
        ))}
      </ol>
    </article>
  );
}

const SECTIONS = [
  ["network", "Network"],
  ["cases", "Threat cases"],
  ["registry", "Tool registry"],
  ["auditors", "Auditors and stake"],
  ["activity", "Chain activity"],
  ["contracts", "Contracts"],
] as const;

export function App() {
  const [dep, setDep] = useState<Deployment>();
  const [proxies, setProxies] = useState<ProxyCfg[]>([]);
  const [theme, setTheme] = useTheme();
  const [navOpen, setNavOpen] = useState(false);
  useEffect(() => {
    fetch("/deployment.json").then((r) => r.json()).then(setDep).catch(() => {});
    fetch("/proxies.json").then((r) => r.json()).then(setProxies).catch(() => {});
  }, []);
  const chain = useChain(dep);
  const ps = useProxies(proxies);
  const testnet = dep?.chainId === 10143;
  const addrUrl = (a: string) => (testnet ? `https://testnet.monadvision.com/address/${a}` : undefined);
  const txUrl = (t: string) => (testnet ? `https://testnet.monadvision.com/tx/${t}` : undefined);

  const labels = useMemo(() => {
    const m = new Map<string, string>();
    chain.tools.forEach((t) => t.versions.forEach((v) => m.set(v.hash.toLowerCase(), `${t.name} ${v.label}`)));
    return m;
  }, [chain.tools]);
  const labelOf = (h?: string) => (h ? labels.get(h.toLowerCase()) ?? short(h) : "none");

  const online = proxies.filter((p) => ps[p.name]).length;
  const protectedNow = proxies.filter((p) => companyState(ps[p.name]).tone !== "cut" && ps[p.name]).length;
  const openCases = chain.cases.filter((c) => c.status >= 1 && c.status <= 3).length;
  const versions = chain.tools.flatMap((t) => t.versions);
  const killed = versions.filter((v) => v.status === "Revoked" || v.status === "Quarantined").length;
  const activeAuditors = chain.auditors.filter((a) => a.active).length;
  const lockedTotal = chain.auditors.reduce((s, a) => s + a.locked, 0n);
  const maxLocked = chain.auditors.reduce((m, a) => (a.locked > m ? a.locked : m), 0n) || 1n;
  const chainOk = !!chain.block && !chain.error;
  const loading = !chain.updatedAt;
  const Loading = ({ what }: { what: string }) => <p className="empty loading">Reading {what} from {testnet ? "Monad testnet" : "the chain"}…</p>;

  return (
    <div className="shell">
      <aside className={navOpen ? "side open" : "side"}>
        <a className="brand" href="#network" onClick={() => setNavOpen(false)}>
          <svg viewBox="0 0 32 32" aria-hidden="true"><path d="M16 2 28 8v8c0 7-5 12-12 14C9 28 4 23 4 16V8z" /><path d="M10 16.5 14.5 21 22 12" /></svg>
          <span>AgentShield</span>
        </a>
        <nav aria-label="Sections">
          {SECTIONS.map(([id, name]) => (
            <a key={id} href={`#${id}`} onClick={() => setNavOpen(false)}>
              {name}
              {id === "cases" && openCases > 0 && <span className="count">{openCases} open</span>}
              {id === "network" && proxies.length > 0 && <span className="count">{protectedNow}/{proxies.length}</span>}
            </a>
          ))}
        </nav>
        <div className="side-foot">
          <div className="netcard">
            <p><span className={`dot ${chainOk ? "t-ok" : "t-cut"}`} />{dep ? (testnet ? "Monad testnet" : `Local chain ${dep.chainId}`) : "No deployment found"}</p>
            <p className="muted">{chain.error ? `RPC error: ${chain.error}` : chain.block ? `Block ${chain.block.toString()}, chain ${dep?.chainId}` : "Connecting to RPC"}</p>
            <p className="muted">Proxies only read the chain. Nothing about your tool usage is written on-chain.</p>
          </div>
          <div className="theme" role="radiogroup" aria-label="Color theme">
            {(["system", "dark", "light"] as Theme[]).map((t) => (
              <button key={t} role="radio" aria-checked={theme === t} className={theme === t ? "on" : ""} onClick={() => setTheme(t)}>
                {t[0].toUpperCase() + t.slice(1)}
              </button>
            ))}
          </div>
        </div>
      </aside>

      <main>
        <div className="topbar">
          <button className="menu" aria-label="Open sections menu" aria-expanded={navOpen} onClick={() => setNavOpen(!navOpen)}>
            <svg viewBox="0 0 20 20" aria-hidden="true"><path d="M3 5h14M3 10h14M3 15h14" /></svg>
          </button>
          <span className="live"><span className={`dot ${chainOk ? "t-ok" : "t-cut"}`} />{chainOk ? `Live, updated ${chain.updatedAt ? clock(chain.updatedAt) : ""}` : "Waiting for chain data"}</span>
          {chain.pool !== undefined && <span className="muted">Bounty pool {mon(chain.pool)}</span>}
        </div>

        <section id="network" className="hero">
          <div className="hero-copy">
            <h1>One detection protects every company.</h1>
            <p>
              Each company runs a proxy between its AI agents and their tool servers. All proxies read one kill-switch on Monad. When a poisoned tool
              version is quarantined there, every proxy moves its agents back to the last audited version within seconds.
            </p>
          </div>
          <ThreatMap proxies={proxies} ps={ps} labelOf={labelOf} chainOk={chainOk} block={chain.block} />
          <div className="legend" aria-hidden="true">
            <span><i className="dot t-ok" />Protected, on an audited version</span>
            <span><i className="dot t-hold" />Rolled back or unaudited update</span>
            <span><i className="dot t-cut" />Blocked</span>
            <span><i className="dot t-chain" />Shared state on Monad</span>
          </div>
        </section>

        <section className="figures" aria-label="Network at a glance">
          <div><b>{online}<small>/{proxies.length}</small></b><span>companies connected</span></div>
          <div><b>{loading ? "…" : activeAuditors}</b><span>accredited auditors with stake</span></div>
          <div><b>{loading ? "…" : openCases}</b><span>threat cases open</span></div>
          <div><b>{loading ? "…" : <>{killed}<small>/{versions.length}</small></>}</b><span>versions quarantined or revoked</span></div>
        </section>

        <section className="companies" aria-label="Company proxies">
          {proxies.map((p) => <CompanyCard key={p.name} cfg={p} s={ps[p.name]} labelOf={labelOf} />)}
        </section>

        <section id="cases" className="block">
          <div className="block-head">
            <h2>Threat cases</h2>
            <p>Every report locks a bond. Auditors vote with their own bond, appeals go to a timelocked arbitrator, and only provable fraud is punished.</p>
          </div>
          {loading ? <Loading what="threat cases" /> : chain.cases.length === 0 ? (
            <p className="empty">No threat has been reported yet. A company's proxy files one automatically when its scanner finds a poisoned manifest.</p>
          ) : (
            <div className="tablewrap">
              <table>
                <thead><tr><th>Case</th><th>Version</th><th>Reporter and bond</th><th>Votes</th><th>Stage</th><th>Outcome</th></tr></thead>
                <tbody>
                  {chain.cases.map((c) => {
                    const total = c.upheldVotes + c.rejectedVotes + c.fraudVotes || 1;
                    const outTone: Tone = c.outcome === 1 ? "cut" : c.outcome === 3 ? "hold" : c.outcome === 2 ? "ok" : "idle";
                    return (
                      <tr key={c.id}>
                        <td>#{c.id}</td>
                        <td>
                          <code title={c.manifestHash}>{labelOf(c.manifestHash)}</code>
                          {!labels.has(c.manifestHash.toLowerCase()) && <small className="muted block-note">package artifact hash</small>}
                        </td>
                        <td><a href={addrUrl(c.reporter)} target="_blank" rel="noreferrer"><code>{short(c.reporter)}</code></a>, {mon(c.bond, 2)}</td>
                        <td>
                          <div className="votes" aria-label={`${c.upheldVotes} upheld, ${c.rejectedVotes} rejected, ${c.fraudVotes} fraudulent`}>
                            <span className="t-cut" style={{ width: `${(c.upheldVotes / total) * 100}%` }} />
                            <span className="t-ok" style={{ width: `${(c.rejectedVotes / total) * 100}%` }} />
                            <span className="t-hold" style={{ width: `${(c.fraudVotes / total) * 100}%` }} />
                          </div>
                          <small className="muted">{c.upheldVotes} upheld, {c.rejectedVotes} rejected, {c.fraudVotes} fraud</small>
                        </td>
                        <td>{CASE_STATUS[c.status]}</td>
                        <td>
                          <span className={`tag t-${outTone}`}>{c.status === 4 ? VERDICT[c.outcome] : "Pending"}</span>
                          {c.payloadInManifest && <small className="muted block-note">{c.status === 4 ? "Approvers slashed" : "Approvers' bonds at risk"}</small>}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section id="registry" className="block">
          <div className="block-head">
            <h2>Tool registry</h2>
            <p>A version is identified by the hash of its manifest, not by the label the server claims. Agents only run hashes that auditors approved.</p>
          </div>
          {loading ? <Loading what="the tool registry" /> : chain.tools.length === 0 && <p className="empty">No tools registered yet.</p>}
          {chain.tools.map((t) => (
            <div key={t.id} className="tool">
              <h3>{t.name} <span className="muted">by <a href={addrUrl(t.publisher)} target="_blank" rel="noreferrer"><code>{short(t.publisher)}</code></a></span></h3>
              <div className="tablewrap">
                <table>
                  <thead><tr><th>Version</th><th>Manifest hash</th><th>Status</th><th>Approved by</th></tr></thead>
                  <tbody>
                    {t.versions.map((v) => (
                      <tr key={v.hash}>
                        <td>{v.label}{v.hash === t.latestApproved && v.status === "Approved" && <small className="muted"> current</small>}</td>
                        <td><code title={v.hash}>{short(v.hash)}</code></td>
                        <td><span className={`tag t-${statusTone(v.status)}`}>{v.status}</span></td>
                        <td>{v.approvers.length ? v.approvers.map((a) => <code key={a}>{short(a)} </code>) : <span className="muted">nobody yet</span>}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ))}
        </section>

        <section id="auditors" className="block">
          <div className="block-head">
            <h2>Auditors and stake</h2>
            <p>Auditors lock MON behind every approval and vote. A wrong approval is slashed by rule. New auditors are admitted by two existing auditors who vouch with their own bond.</p>
          </div>
          {loading ? <Loading what="auditor stakes" /> : <div className="split">
            <div className="tablewrap">
              <table>
                <thead><tr><th>Auditor</th><th>Locked stake</th><th>Free</th><th>Slashed</th><th>Status</th></tr></thead>
                <tbody>
                  {chain.auditors.map((a) => (
                    <tr key={a.addr}>
                      <td><a href={addrUrl(a.addr)} target="_blank" rel="noreferrer"><code>{short(a.addr)}</code></a></td>
                      <td>
                        <div className="meter"><span style={{ width: `${Number((a.locked * 100n) / maxLocked)}%` }} /></div>
                        {mon(a.locked)}
                      </td>
                      <td>{mon(a.free)}</td>
                      <td className={a.slashed ? "txt-cut" : "muted"}>{a.slashed ? mon(a.slashed) : "none"}</td>
                      <td><span className={`tag t-${a.active ? "ok" : "idle"}`}>{a.active ? "Accredited" : "Not active"}</span></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="sidepanel">
              <div className="kpi"><b>{mon(lockedTotal, 3)}</b><span>locked by auditors</span></div>
              <div className="kpi"><b>{chain.pool !== undefined ? mon(chain.pool, 3) : "…"}</b><span>bounty pool, fed by slashes</span></div>
              <h3>Peer accreditation queue</h3>
              {chain.candidates.length === 0 ? (
                <p className="muted">Nobody is waiting. Two accredited auditors can vouch for a newcomer with <code>sponsorAuditor</code>.</p>
              ) : (
                <ul className="cands">
                  {chain.candidates.map((c) => (
                    <li key={c.addr}>
                      <a href={addrUrl(c.addr)} target="_blank" rel="noreferrer"><code>{short(c.addr)}</code></a>
                      <span>{c.sponsors.length} of 2 sponsors</span>
                      <span className="muted">
                        {c.accredited ? "accredited" : c.executableAt ? (c.executableAt > Date.now() ? `council can veto until ${new Date(c.executableAt).toLocaleString()}` : "ready to finalize") : "waiting for a second sponsor"}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>}
        </section>

        <section id="activity" className="block">
          <div className="block-head">
            <h2>Chain activity</h2>
            <p>Every report, vote, quarantine, ruling and accreditation is a public event. Open any of them on the explorer.</p>
          </div>
          {chain.feed.length === 0 ? (
            chain.historyDone ? <p className="empty">No events since the contracts were deployed.</p> : <Loading what="on-chain events" />
          ) : (
            <>
            {!chain.historyDone && <p className="muted note">Loading older events back to the deploy block…</p>}
            <ol className="feed">
              {chain.feed.map((f) => (
                <li key={f.key}>
                  <span className={`dot t-${f.tone}`} />
                  <span className="f-name">{f.name}</span>
                  <span className="f-detail muted">{f.detail}</span>
                  {txUrl(f.tx) ? <a className="f-blk" href={txUrl(f.tx)} target="_blank" rel="noreferrer">block {f.block.toString()}</a> : <span className="f-blk muted">block {f.block.toString()}</span>}
                </li>
              ))}
            </ol>
            </>
          )}
        </section>

        <section id="contracts" className="block">
          <div className="block-head">
            <h2>Contracts</h2>
            <p>{testnet ? "Deployed on Monad testnet (chain 10143)." : "Deployed on the local development chain."} Deploy block {dep?.deployBlock ?? "unknown"}.</p>
          </div>
          <ul className="contracts">
            {dep && Object.entries(dep.contracts).map(([k, v]) => (
              <li key={k}><span>{k}</span>{addrUrl(v!) ? <a href={addrUrl(v!)} target="_blank" rel="noreferrer"><code>{v}</code></a> : <code>{v}</code>}</li>
            ))}
          </ul>
        </section>
      </main>
      {navOpen && <div className="scrim" onClick={() => setNavOpen(false)} />}
    </div>
  );
}
