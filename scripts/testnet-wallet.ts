// Creates (once) the throwaway testnet role wallets on THIS machine and prints the one address
// you need to fund from a faucet. The keys stay in deployments/monad-testnet.roles.json (git-ignored).
//   npm run testnet:wallet
process.env.NETWORK = "monad-testnet";
const { addr, roleKeys, rpcUrl, mon } = await import("./lib.js");
const { publicClient } = await import("../shield/index.js");
const keys = roleKeys();
const a = addr(keys.deployer);
let bal = "?";
try {
  bal = mon(await publicClient({ chainId: 10143, rpcUrl: rpcUrl() }).getBalance({ address: a }));
} catch {}
console.log(`\nFund this address with testnet MON from a faucet:\n\n    ${a}\n\nCurrent balance: ${bal}`);
console.log("Faucets: https://www.alchemy.com/faucets/monad-testnet  |  https://faucet.quicknode.com/monad\n");
