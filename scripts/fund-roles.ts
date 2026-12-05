// Testnet only: funds the throwaway role keys from your faucet-funded wallet.
//   NETWORK=monad-testnet FUNDER_KEY=0x... npx tsx scripts/fund-roles.ts
import { parseEther, type Hex } from "viem";
import { publicClient, walletClient } from "../shield/index.js";
import { addr, mon, NETWORK, ROLE_NAMES, roleKeys, rpcUrl } from "./lib.js";

if (NETWORK === "local") throw new Error("local accounts are pre-funded; nothing to do");
const funder = process.env.FUNDER_KEY as Hex | undefined;
if (!funder) throw new Error("set FUNDER_KEY (a testnet-only key with faucet MON)");
const amount = parseEther(process.env.FUND_EACH ?? "0.15");
const dep = { chainId: 10143, rpcUrl: rpcUrl() };
const pub = publicClient(dep);
const w = walletClient(dep, funder);
const keys = roleKeys();
for (const r of ROLE_NAMES) {
  const to = addr(keys[r]);
  const bal = await pub.getBalance({ address: to });
  if (bal >= amount) {
    console.log(`${r.padEnd(16)} ${to} already has ${mon(bal)}`);
    continue;
  }
  const tx = await w.sendTransaction({ to, value: amount - bal });
  await pub.waitForTransactionReceipt({ hash: tx });
  console.log(`${r.padEnd(16)} ${to} funded to ${mon(amount)}`);
}
