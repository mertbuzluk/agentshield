import { readFileSync } from "node:fs";
import { createPublicClient, createWalletClient, defineChain, http, type Chain, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";

export const monadTestnet = defineChain({
  id: 10143,
  name: "Monad Testnet",
  nativeCurrency: { name: "MON", symbol: "MON", decimals: 18 },
  rpcUrls: { default: { http: ["https://testnet-rpc.monad.xyz"] } },
  blockExplorers: { default: { name: "MonadVision", url: "https://testnet.monadvision.com" } },
  testnet: true,
});

export const localChain = defineChain({
  id: 31337,
  name: "Local (Hardhat/Anvil)",
  nativeCurrency: { name: "MON", symbol: "MON", decimals: 18 },
  rpcUrls: { default: { http: ["http://127.0.0.1:8545"] } },
});

export interface Deployment {
  network: string;
  chainId: number;
  rpcUrl: string;
  /** Optional extra RPCs. Proxies read kill-switch state from all of them and take the most
   *  restrictive answer, so one lying or stale RPC cannot silently un-block a version. */
  rpcUrls?: string[];
  deployBlock: string;
  contracts: {
    SecurityCouncil: Hex;
    StakeVault: Hex;
    ToolRegistry: Hex;
    GlobalRevocation: Hex;
    ThreatCaseManager: Hex;
    CouncilArbitrator?: Hex;
    MockERC8257Registry?: Hex;
  };
}

export function loadDeployment(path = process.env.AGENTSHIELD_DEPLOYMENT ?? "deployments/local.json"): Deployment {
  return JSON.parse(readFileSync(path, "utf8"));
}

export function chainFor(d: Pick<Deployment, "chainId" | "rpcUrl">): Chain {
  const base = d.chainId === monadTestnet.id ? monadTestnet : localChain;
  return { ...base, rpcUrls: { default: { http: [d.rpcUrl] } } };
}

// Public testnet RPC rate-limits (HTTP 429): retry with exponential backoff and poll less often there.
const isPublicTestnet = (d: Pick<Deployment, "chainId">) => d.chainId === monadTestnet.id;
const transportFor = (d: Pick<Deployment, "chainId" | "rpcUrl">) =>
  isPublicTestnet(d) ? http(d.rpcUrl, { batch: { batchSize: 20 }, retryCount: 8, retryDelay: 250 }) : http(d.rpcUrl);

export function publicClient(d: Pick<Deployment, "chainId" | "rpcUrl">, pollingInterval = 300) {
  if (isPublicTestnet(d)) pollingInterval = Math.max(pollingInterval, Number(process.env.RPC_POLL_MS ?? 1000));
  return createPublicClient({ chain: chainFor(d), transport: transportFor(d), pollingInterval });
}

export function walletClient(d: Pick<Deployment, "chainId" | "rpcUrl">, privateKey: Hex) {
  return createWalletClient({ account: privateKeyToAccount(privateKey), chain: chainFor(d), transport: transportFor(d) });
}

/** Mirrors GlobalRevocation.EffectiveStatus */
export const EffectiveStatus = ["Unknown", "Pending", "Approved", "Quarantined", "Revoked"] as const;
export type EffectiveStatusName = (typeof EffectiveStatus)[number];

/** Mirrors ThreatCaseManager.Verdict / Status */
export const Verdict = { None: 0, Upheld: 1, Rejected: 2, Fraudulent: 3 } as const;
export const VerdictName = ["None", "Upheld", "Rejected", "Fraudulent"] as const;
export const CaseStatusName = ["None", "Open", "Decided", "Disputed", "Resolved"] as const;
