// Testnet only: funds the throwaway role keys from your faucet-funded wallet.
//   npm run testnet:fund   (funds every role from the deployer wallet; FUNDER_KEY overrides)
import { parseEther, type Hex } from "viem";
import { publicClient, walletClient } from "../shield/index.js";
import { addr, mon, NETWORK, noteTx, ROLE_NAMES, roleKeys, rpcUrl, waitReserveGap } from "./lib.js";

if (NETWORK === "local") throw new Error("local accounts are pre-funded; nothing to do");
const keys = roleKeys();
// Default funder = the generated deployer wallet (fund it via `npm run testnet:wallet`).
const funder = (process.env.FUNDER_KEY as Hex | undefined) ?? keys.deployer;
const each = parseEther(process.env.FUND_EACH ?? "0.25");
// Optional per-role targets, e.g. FUND_TARGETS="publisher=0.45,companyA=0.35" (only those roles are topped up).
const targets = new Map(
  (process.env.FUND_TARGETS ?? "")
    .split(",")
    .filter(Boolean)
    .map((kv) => kv.split("=").map((s) => s.trim()) as [string, string])
    .map(([k, v]) => [k, parseEther(v)] as const),
);
const dep = { chainId: 10143, rpcUrl: rpcUrl() };
const pub = publicClient(dep);
const w = walletClient(dep, funder);
const from = w.account!.address;
for (const r of ROLE_NAMES) {
  if (keys[r] === funder || (targets.size > 0 && !targets.has(r))) continue;
  const amount = targets.get(r) ?? each;
  const to = addr(keys[r]);
  for (let attempt = 1; ; attempt++) {
    const bal = await pub.getBalance({ address: to });
    if (bal >= amount) {
      console.log(`${r.padEnd(16)} ${to} ${attempt === 1 ? "already has" : "funded to"} ${mon(bal)}`);
      break;
    }
    // Back-to-back transfers from a < 10 MON wallet revert under Monad's reserve-balance rule
    // (only one "emptying" tx per k blocks), so space them out and check the receipt status.
    await waitReserveGap(pub, from);
    const tx = await w.sendTransaction({ to, value: amount - bal, chain: w.chain, account: w.account! });
    const rc = await pub.waitForTransactionReceipt({ hash: tx });
    noteTx(from, rc.blockNumber);
    if (rc.status !== "success") {
      if (attempt >= 3) throw new Error(`funding ${r} reverted 3 times (last ${tx})`);
      console.log(`${r.padEnd(16)} transfer reverted (reserve balance), retrying…`);
    }
  }
}
