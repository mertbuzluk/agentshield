import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { formatEther, type Abi, type Hex } from "viem";
import { generatePrivateKey, mnemonicToAccount, privateKeyToAccount } from "viem/accounts";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { buildManifest, manifestHash, publicClient, walletClient, type Deployment, type McpTool } from "../shield/index.js";

export const NETWORK = process.env.NETWORK ?? "local";
export const DEP_PATH = `deployments/${NETWORK}.json`;
export const DEMO_PATH = `deployments/${NETWORK}.demo.json`;
export const ROLES_PATH = `deployments/${NETWORK}.roles.json`;

export const ROLE_NAMES = [
  "deployer",
  "council1",
  "council2",
  "council3",
  "publisher",
  "auditor1",
  "auditor2",
  "carelessAuditor",
  "companyA",
  "attacker",
] as const;
export type Role = (typeof ROLE_NAMES)[number];

// Well-known Hardhat/Anvil test mnemonic: LOCAL CHAIN ONLY, never holds real value.
const LOCAL_MNEMONIC = "test test test test test test test test test test test junk";

/** Role keys. Local: deterministic test accounts. Testnet: throwaway keys generated into a
 *  git-ignored file on your machine and funded by FUNDER_KEY (see scripts/fund-roles.ts). */
export function roleKeys(): Record<Role, Hex> {
  if (NETWORK === "local") {
    const out = {} as Record<Role, Hex>;
    ROLE_NAMES.forEach((r, i) => {
      const acct = mnemonicToAccount(LOCAL_MNEMONIC, { addressIndex: i });
      out[r] = `0x${Buffer.from(acct.getHdKey().privateKey!).toString("hex")}` as Hex;
    });
    return out;
  }
  if (!existsSync(ROLES_PATH)) {
    const fresh = Object.fromEntries(ROLE_NAMES.map((r) => [r, generatePrivateKey()]));
    writeFileSync(ROLES_PATH, JSON.stringify(fresh, null, 2), { mode: 0o600 });
    console.log(`generated throwaway testnet role keys in ${ROLES_PATH} (git-ignored). Fund them with scripts/fund-roles.ts`);
  }
  return JSON.parse(readFileSync(ROLES_PATH, "utf8"));
}

export const addr = (k: Hex) => privateKeyToAccount(k).address;

export function rpcUrl() {
  // Ankr's public Monad endpoint held up better than the official one under demo load (HTTP 429s).
  return process.env.RPC_URL ?? (NETWORK === "local" ? "http://127.0.0.1:8545" : "https://rpc.ankr.com/monad_testnet");
}

/** Extra RPCs the proxies cross-check against (most restrictive answer wins). */
export function extraRpcUrls(): string[] {
  if (process.env.RPC_URLS) return process.env.RPC_URLS.split(",").map((x) => x.trim()).filter(Boolean);
  return NETWORK === "local" ? [] : ["https://testnet-rpc.monad.xyz"];
}

export function loadDep(): Deployment {
  return JSON.parse(readFileSync(DEP_PATH, "utf8"));
}

export interface DemoState {
  toolId: Hex;
  v10: Hex;
  v11?: Hex;
  serverUrl: string;
}
export const loadDemo = (): DemoState => JSON.parse(readFileSync(DEMO_PATH, "utf8"));
export const saveDemo = (s: DemoState) => writeFileSync(DEMO_PATH, JSON.stringify(s, null, 2));

// Monad "reserve balance": an EOA holding < 10 MON may only move MON (value spend) in an
// "emptying transaction", i.e. when it sent no other tx in the last k=3 blocks. Otherwise the tx is
// included but reverts. So before any value-carrying tx we wait until the sender's previous tx is
// more than k blocks old (+1 block of slack for RPC lag).
// https://docs.monad.xyz/developer-essentials/reserve-balance
const RESERVE_K = 4n;
const lastTxBlock = new Map<string, bigint>();
type Pub = ReturnType<typeof publicClient>;
export async function waitReserveGap(pub: Pub, from: string) {
  const last = lastTxBlock.get(from.toLowerCase());
  if (NETWORK === "local" || last === undefined) return;
  while ((await pub.getBlockNumber()) <= last + RESERVE_K) await new Promise((r) => setTimeout(r, 400));
}
export const noteTx = (from: string, block: bigint) => lastTxBlock.set(from.toLowerCase(), block);

/** Send a tx as `role`, wait for the receipt, print a one-liner. */
export async function send(
  dep: Deployment,
  key: Hex,
  label: string,
  p: { address: Hex; abi: Abi; functionName: string; args?: readonly unknown[]; value?: bigint },
) {
  const w = walletClient(dep, key);
  const pub = publicClient(dep);
  if (p.value) await waitReserveGap(pub, w.account!.address);
  const tx = await w.writeContract({ ...p, chain: w.chain, account: w.account } as never);
  const r = await pub.waitForTransactionReceipt({ hash: tx });
  noteTx(w.account!.address, r.blockNumber);
  if (r.status !== "success") throw new Error(`${label} reverted (${tx})`);
  console.log(`   ⛓  ${label}  [block ${r.blockNumber}, tx ${tx.slice(0, 12)}…]`);
  return r;
}

export async function manifestAt(url: string) {
  const c = new Client({ name: "agentshield-cli", version: "0.1.0" });
  await c.connect(new StreamableHTTPClientTransport(new URL(url)));
  const { tools } = await c.listTools();
  const m = buildManifest(c.getServerVersion()?.name ?? "unknown", tools as McpTool[]);
  await c.close();
  return { manifest: m, hash: manifestHash(m) };
}

export async function http<T = any>(url: string, body?: unknown): Promise<T> {
  const r = await fetch(url, body === undefined ? {} : { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  return (await r.json()) as T;
}

export const mon = (v: bigint) => `${Number(formatEther(v)).toFixed(4)} MON`;
export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
export const short = (h: string) => `${h.slice(0, 10)}…`;

export function step(n: number | string, title: string) {
  console.log(`\n\x1b[1m\x1b[36m── Step ${n}: ${title}\x1b[0m`);
}

/** Pause between steps when presenting live (DEMO_PAUSE=1), otherwise continue. */
export async function pause() {
  if (process.env.DEMO_PAUSE !== "1") return;
  process.stdout.write("   (press Enter to continue)");
  await new Promise<void>((res) => process.stdin.once("data", () => res()));
}

export const PROXIES = {
  A: process.env.PROXY_A ?? "http://127.0.0.1:4101",
  B: process.env.PROXY_B ?? "http://127.0.0.1:4102",
  C: process.env.PROXY_C ?? "http://127.0.0.1:4103",
};
