// Peer accreditation: auditors admit auditors, the council only holds a veto.
//   npm run peer            (local chain: also fast-forwards the 2-day delay and finalizes)
//   npm run testnet:peer    (Monad testnet: queues the accreditation; finalize after 2 days with FINALIZE=1)
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import type { Abi, Hex } from "viem";
import { generatePrivateKey, mnemonicToAccount } from "viem/accounts";
import { StakeVaultAbi, publicClient, walletClient } from "../shield/index.js";
import { addr, loadDep, mon, NETWORK, noteTx, roleKeys, send, short, step, waitReserveGap } from "./lib.js";

const dep = loadDep();
const keys = roleKeys();
const pub = publicClient(dep);
const V = { address: dep.contracts.StakeVault, abi: StakeVaultAbi as Abi };
const read = <T>(functionName: string, args: unknown[] = []) => pub.readContract({ ...V, functionName, args }) as Promise<T>;

// The candidate: a brand-new wallet that is NOT one of the demo roles.
function candidateKey(): Hex {
  if (NETWORK === "local") {
    const a = mnemonicToAccount("test test test test test test test test test test test junk", { addressIndex: 15 });
    return `0x${Buffer.from(a.getHdKey().privateKey!).toString("hex")}` as Hex;
  }
  const p = `deployments/${NETWORK}.newauditor.roles.json`; // git-ignored (*.roles.json)
  if (!existsSync(p)) writeFileSync(p, JSON.stringify({ newAuditor: generatePrivateKey() }, null, 2), { mode: 0o600 });
  return JSON.parse(readFileSync(p, "utf8")).newAuditor;
}
const cand = candidateKey();
const candAddr = addr(cand);

if (process.env.FINALIZE) {
  step("P.3", "Anyone finalizes after the public delay");
  await send(dep, keys.deployer, `finalizePeerAccreditation(${short(candAddr)})`, { ...V, functionName: "finalizePeerAccreditation", args: [candAddr] });
  console.log(`   isActiveAuditor(${short(candAddr)}) = ${await read<boolean>("isActiveAuditor", [candAddr])}`);
  process.exit(0);
}

const minStake = await read<bigint>("minAuditorStake");
const bond = await read<bigint>("sponsorBond");

step("P.0", `A newcomer ${short(candAddr)} stakes ${mon(minStake)}: staking alone does NOT make it an auditor`);
if (NETWORK !== "local") {
  const need = minStake + 0n + 10n ** 17n; // stake + ~0.1 MON for gas
  const have = await pub.getBalance({ address: candAddr });
  if (have < need) {
    const w = walletClient(dep, keys.deployer);
    await waitReserveGap(pub, w.account!.address);
    const tx = await w.sendTransaction({ to: candAddr, value: need - have, chain: w.chain, account: w.account! });
    const r = await pub.waitForTransactionReceipt({ hash: tx });
    noteTx(w.account!.address, r.blockNumber);
    if (r.status !== "success") throw new Error(`funding newcomer reverted (${tx})`);
    // Monad consensus checks balances on a k=3 block delayed state: wait before the newcomer spends.
    while ((await pub.getBlockNumber()) <= r.blockNumber + 4n) await new Promise((res) => setTimeout(res, 400));
  }
  // Observed on Monad testnet: a brand-new account's first contract call with value was rejected
  // ("Signer had insufficient balance") until it had sent one plain transaction.
  if ((await pub.getTransactionCount({ address: candAddr })) === 0) {
    const wc = walletClient(dep, cand);
    const tx = await wc.sendTransaction({ to: candAddr, value: 0n, chain: wc.chain, account: wc.account! });
    noteTx(candAddr, (await pub.waitForTransactionReceipt({ hash: tx })).blockNumber);
  }
}
if (!(await read<boolean>("isAuditor", [candAddr])))
  await send(dep, cand, `newcomer joinAuditors (stake ${mon(minStake)})`, { ...V, functionName: "joinAuditors", value: minStake });
console.log(`   isActiveAuditor = ${await read<boolean>("isActiveAuditor", [candAddr])}  (no accreditation yet)`);

step("P.1", `Two accredited auditors vouch for it, each locking a sponsor bond of ${mon(bond)} for 30 days`);
for (const r of ["auditor1", "auditor2"] as const) {
  const sp = (await read<readonly [bigint, number, number, boolean]>("sponsorships", [candAddr, addr(keys[r])]))[3];
  if (sp) continue;
  await send(dep, keys[r], `${r} depositBond ${mon(bond)}`, { ...V, functionName: "depositBond", value: bond });
  await send(dep, keys[r], `${r} sponsorAuditor(${short(candAddr)})`, { ...V, functionName: "sponsorAuditor", args: [candAddr] });
}
const at = await read<bigint>("peerAccreditAt", [candAddr]);
console.log(`   queued: executable at ${new Date(Number(at) * 1000).toISOString()} (public 2-day window: the council can veto, nothing else can stop it)`);

step("P.2", "If the newcomer is ever slashed within 30 days, BOTH sponsors lose their bond to the bounty pool");
if (NETWORK === "local") {
  await pub.request({ method: "evm_increaseTime" as never, params: [Number(at) - Math.floor(Date.now() / 1000) + 5] as never });
  await pub.request({ method: "evm_mine" as never, params: [] as never });
  await send(dep, keys.deployer, `finalizePeerAccreditation (anyone, after the delay)`, { ...V, functionName: "finalizePeerAccreditation", args: [candAddr] });
  console.log(`   isActiveAuditor = ${await read<boolean>("isActiveAuditor", [candAddr])}  (admitted by peers, no council action)`);
} else {
  console.log("   On testnet the delay is real: run again with FINALIZE=1 after it passes.");
}
