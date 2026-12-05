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
      <g className="node t-aux">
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

const NAV = [
  ["overview", "Overview"],
  ["cases", "Threat cases"],
  ["tools", "Tools"],
  ["auditors", "Auditors"],
  ["activity", "Chain activity"],
] as const;

export function App() {
  const [dep, setDep] = useState<Deployment>();
  const [proxies, setProxies] = useState<ProxyCfg[]>([]);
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
  const protectedNow = proxies.filter((p) => ps[p.name] && companyState(ps[p.name]).tone !== "cut").length;
  const openCases = chain.cases.filter((c) => c.status >= 1 && c.status <= 3).length;
  const versions = chain.tools.flatMap((t) => t.versions.map((v) => ({ ...v, tool: t.name })));
  const killed = versions.filter((v) => v.status === "Revoked" || v.status === "Quarantined").length;
  const activeAuditors = chain.auditors.filter((a) => a.active).length;
  const lockedTotal = chain.auditors.reduce((s, a) => s + a.locked, 0n);
  const slashedTotal = chain.auditors.reduce((s, a) => s + a.slashed, 0n);
  const chainOk = !!chain.block && !chain.error;
  const loading = !chain.updatedAt;
  const dash = (v: number | string) => (loading ? "…" : v);
  const statusDot = chainOk ? "t-ok" : chain.error ? "t-cut" : "t-hold";

  return (
    <div className="shell">
      <aside className={navOpen ? "side open" : "side"}>
        <a className="brand" href="#overview" onClick={() => setNavOpen(false)}>
          <svg viewBox="0 0 32 32" aria-hidden="true"><path d="M16 2 28 8v8c0 7-5 12-12 14C9 28 4 23 4 16V8z" /><path d="M10 16.5 14.5 21 22 12" /></svg>
          <span>AgentShield</span>
        </a>
        <nav aria-label="Sections">
          {NAV.map(([id, name]) => (
            <a key={id} href={`#${id}`} onClick={() => setNavOpen(false)}>
              {name}
              {id === "cases" && openCases > 0 && <span className="count">{openCases}</span>}
            </a>
          ))}
        </nav>
        <div className="netcard">
          <p><span className={`dot ${statusDot}`} />{dep ? (testnet ? "Monad testnet" : `Local chain ${dep.chainId}`) : "No deployment found"}</p>
          <p className="muted">{chain.error ? "RPC busy, retrying" : chain.block ? `Block ${chain.block.toString()}` : "Connecting"}</p>
          <p className="muted small">Proxies only read the chain. Tool usage is never written on-chain.</p>
        </div>
      </aside>

      <main>
        <header className="topbar">
          <button className="menu" aria-label="Open sections menu" aria-expanded={navOpen} onClick={() => setNavOpen(!navOpen)}>
            <svg viewBox="0 0 20 20" aria-hidden="true"><path d="M3 5h14M3 10h14M3 15h14" /></svg>
          </button>
          <div className="title">
            <h1>The network that protects AI agents</h1>
            <p>One company detects a poisoned tool. Every connected company is protected.</p>
          </div>
          <span className="chainpill"><span className={`dot ${statusDot}`} />{chainOk ? "Live on Monad" : chain.error ? "RPC busy" : "Connecting"}</span>
        </header>

        <section id="overview" className="stats" aria-label="Network at a glance">
          <div className="stat"><span>Companies protected</span><b>{protectedNow}<small>/{proxies.length}</small></b><em>{online} proxies online</em></div>
          <div className="stat"><span>Accredited auditors</span><b>{dash(activeAuditors)}</b><em>vote with their own stake</em></div>
          <div className="stat"><span>Open threat cases</span><b>{dash(openCases)}</b><em>{dash(chain.cases.length)} cases in total</em></div>
          <div className="stat"><span>Versions blocked</span><b>{dash(killed)}<small>{loading ? "" : `/${versions.length}`}</small></b><em>quarantined or revoked</em></div>
        </section>

        <div className="grid">
          <article className="panel">
            <div className="phead">
              <div><h2>Global threat network</h2><p>Live state of each company's proxy</p></div>
              <span className={`tag ${chainOk ? "t-ok" : "t-hold"}`}>{chainOk ? "Live" : "Connecting"}</span>
            </div>
            <ThreatMap proxies={proxies} ps={ps} labelOf={labelOf} chainOk={chainOk} block={chain.block} />
            <ul className="companies">
              {proxies.map((p) => {
                const st = companyState(ps[p.name]);
                const s = ps[p.name];
                return (
                  <li key={p.name}>
                    <span className={`dot t-${st.tone}`} />
                    <b>{p.name}</b>
                    <span className={`tag t-${st.tone}`}>{st.word}</span>
                    <span className="muted">{s?.decision?.activeHash ? `on ${labelOf(s.decision.activeHash)}` : s ? "agents paused" : "proxy offline"}</span>
                  </li>
                );
              })}
            </ul>
          </article>

          <div className="stack">
            <article id="cases" className="panel">
              <div className="phead"><div><h2>Threat cases</h2><p>Bonded reports, decided by auditors</p></div></div>
              {loading ? <p className="empty">Loading…</p> : chain.cases.length === 0 ? <p className="empty">No reports yet.</p> : (
                <ul className="rows">
                  {chain.cases.slice(0, 4).map((c) => {
                    const t: Tone = c.status !== 4 ? "hold" : c.outcome === 1 ? "cut" : c.outcome === 2 ? "ok" : "hold";
                    const word = c.status !== 4 ? CASE_STATUS[c.status] : c.outcome === 1 ? "Revoked" : c.outcome === 2 ? "Rejected" : "Fake report";
                    return (
                      <li key={c.id}>
                        <span className={`ico t-${t}`}>{t === "cut" ? "!" : t === "ok" ? "✓" : "?"}</span>
                        <div><b>{labels.has(c.manifestHash.toLowerCase()) ? labelOf(c.manifestHash) : `Package ${short(c.manifestHash)}`}</b><small>Case {c.id}, {c.upheldVotes + c.rejectedVotes + c.fraudVotes} auditor votes</small></div>
                        <span className={`tag t-${t}`}>{word}</span>
                      </li>
                    );
                  })}
                </ul>
              )}
            </article>

            <article id="activity" className="panel">
              <div className="phead"><div><h2>Chain activity</h2><p>Latest events on Monad</p></div></div>
              {chain.feed.length === 0 ? <p className="empty">{chain.historyDone ? "No events yet." : "Loading…"}</p> : (
                <ul className="rows">
                  {chain.feed.slice(0, 5).map((f) => (
                    <li key={f.key}>
                      <span className={`dot t-${f.tone}`} />
                      <div><b>{f.name}</b><small>{f.detail}</small></div>
                      {txUrl(f.tx) ? <a href={txUrl(f.tx)} target="_blank" rel="noreferrer" className="blk">#{f.block.toString().slice(-5)}</a> : <span className="blk muted">#{f.block.toString().slice(-5)}</span>}
                    </li>
                  ))}
                </ul>
              )}
            </article>
          </div>
        </div>

        <div className="grid bottom">
          <article id="tools" className="panel">
            <div className="phead"><div><h2>Monitored tools</h2><p>Each version is identified by its manifest hash</p></div></div>
            {loading ? <p className="empty">Loading…</p> : (
              <div className="tablewrap">
                <table>
                  <thead><tr><th>Tool</th><th>Version</th><th>Hash</th><th>Status</th></tr></thead>
                  <tbody>
                    {versions.map((v) => (
                      <tr key={v.hash}>
                        <td>{v.tool}</td>
                        <td>{v.label}</td>
                        <td><code title={v.hash}>{short(v.hash)}</code></td>
                        <td><span className={`tag t-${statusTone(v.status)}`}>{v.status}</span></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </article>

          <article id="auditors" className="panel">
            <div className="phead"><div><h2>Auditor stake</h2><p>Money at risk behind every decision</p></div></div>
            <div className="big"><b>{loading ? "…" : Number(formatEther(lockedTotal)).toFixed(3)}</b><span>MON locked by {dash(chain.auditors.length)} auditors</span></div>
            <dl className="facts">
              <dt>Slashed for wrong approvals</dt><dd>{loading ? "…" : mon(slashedTotal)}</dd>
              <dt>Bounty pool</dt><dd>{chain.pool !== undefined ? mon(chain.pool) : "…"}</dd>
              <dt>Waiting for peer accreditation</dt>
              <dd>{loading ? "…" : chain.candidates.filter((c) => !c.accredited).length === 0 ? "nobody" : chain.candidates.filter((c) => !c.accredited).map((c) => (
                <a key={c.addr} href={addrUrl(c.addr)} target="_blank" rel="noreferrer"><code>{short(c.addr)}</code></a>
              ))}</dd>
            </dl>
          </article>
        </div>

        <footer className="foot">
          <span>{testnet ? "Monad testnet, chain 10143" : `Local chain ${dep?.chainId ?? ""}`}</span>
          {dep && (["ToolRegistry", "GlobalRevocation", "ThreatCaseManager", "StakeVault"] as const).map((k) => (
            <a key={k} href={addrUrl(dep.contracts[k])} target="_blank" rel="noreferrer">{k}</a>
          ))}
        </footer>
      </main>
      {navOpen && <div className="scrim" onClick={() => setNavOpen(false)} />}
    </div>
  );
}
