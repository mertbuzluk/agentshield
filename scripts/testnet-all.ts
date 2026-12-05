// Full Monad testnet run: fund roles -> deploy -> demo server -> setup -> proxies -> dashboard.
//   npm run testnet:wallet   (once; fund the printed address)
//   npm run testnet          then in another terminal:  npm run testnet:demo1 / testnet:demo2
process.env.NETWORK = "monad-testnet";
process.env.AGENTSHIELD_DEPLOYMENT = "deployments/monad-testnet.json";
const { spawn, spawnSync } = await import("node:child_process");
const { existsSync, copyFileSync } = await import("node:fs");
const run = (c: string) => {
  if (spawnSync(c, { shell: true, stdio: "inherit", env: process.env }).status !== 0) throw new Error(`failed: ${c}`);
};
const kids: any[] = [];
const bg = (c: string) => kids.push(spawn(c, { shell: true, stdio: "inherit", env: process.env }));
process.on("SIGINT", () => process.exit(0));
process.on("exit", () => kids.forEach((k) => (process.platform === "win32" ? spawnSync(`taskkill /pid ${k.pid} /T /F`, { shell: true }) : k.kill())));

run("npx tsx scripts/fund-roles.ts");
if (!existsSync("deployments/monad-testnet.json") || process.argv.includes("--redeploy")) run("npx tsx scripts/deploy.ts");
copyFileSync("deployments/monad-testnet.json", "dashboard/public/deployment.json");
bg("npx tsx demo-server/server.ts");
await new Promise((r) => setTimeout(r, 4000));
run("npx tsx scripts/setup.ts");
bg("npx tsx scripts/proxies.ts");
bg("npm --prefix dashboard run dev");
console.log("\nMonad testnet stack starting. Dashboard: http://127.0.0.1:5173  Then: npm run testnet:demo1");
await new Promise(() => {});
