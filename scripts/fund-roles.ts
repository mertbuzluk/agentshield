// Testnet only: funds the throwaway role keys from your faucet-funded wallet.
//   npm run testnet:fund   (funds every role from the deployer wallet; FUNDER_KEY overrides)
import { parseEther, type Hex } from "viem";
import { publicClient, walletClient } from "../shield/index.js";
import { addr, mon, NETWORK, ROLE_NAMES, roleKeys, rpcUrl } from "./lib.js";

if (NETWORK === "local") throw new Error("local accounts are pre-funded; nothing to do");
const keys = roleKeys();
// Default funder = the generated deployer wallet (fund it via `npm run testnet:wallet`).
const funder = (process.env.FUNDER_KEY as Hex | undefined) ?? keys.deployer;
const amount = parseEther(process.env.FUND_EACH ?? "0.06");
const dep = { chainId: 10143, rpcUrl: rpcUrl() };
const pub = publicClient(dep);
const w = walletClient(dep, funder);
for (const r of ROLE_NAMES) {
  if (keys[r] === funder) continue;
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
