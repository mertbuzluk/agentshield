// Cross-platform (Windows/macOS/Linux) one-shot local run:
// chain + deploy + demo MCP server + setup + 3 proxies + dashboard. Ctrl+C stops everything.
//   npm run local      then, in a second terminal: npm run demo1 / npm run demo2
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { mkdirSync, createWriteStream } from "node:fs";

const win = process.platform === "win32";
const kids: ChildProcess[] = [];
mkdirSync("logs", { recursive: true });

function bg(name: string, cmd: string, toFile = false) {
  const p = spawn(cmd, { shell: true, stdio: ["ignore", "pipe", "pipe"] });
  const out = toFile ? createWriteStream(`logs/${name}.log`) : null;
  const write = (d: Buffer) => (out ? out.write(d) : process.stdout.write(d.toString().replace(/^(?=.)/gm, `[${name}] `)));
  p.stdout!.on("data", write);
  p.stderr!.on("data", write);
  kids.push(p);
  return p;
}
function run(cmd: string) {
  const r = spawnSync(cmd, { shell: true, stdio: "inherit" });
  if (r.status !== 0) throw new Error(`failed: ${cmd}`);
}
async function waitFor(url: string, body?: unknown) {
  for (let i = 0; i < 120; i++) {
    try {
      await fetch(url, body ? { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) } : {});
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 500));
    }
  }
  throw new Error(`timeout waiting for ${url}`);
}
function cleanup() {
  for (const k of kids) {
    if (win && k.pid) spawnSync(`taskkill /pid ${k.pid} /T /F`, { shell: true, stdio: "ignore" });
    else k.kill();
  }
}
process.on("SIGINT", () => { cleanup(); process.exit(0); });
process.on("exit", cleanup);

bg("chain", "npx hardhat node", true);
await waitFor("http://127.0.0.1:8545", { jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] });
run("npx tsx scripts/deploy.ts");
bg("server", "npx tsx demo-server/server.ts");
await waitFor("http://127.0.0.1:4000/admin/exfil");
run("npx tsx scripts/setup.ts");
bg("proxies", "npx tsx scripts/proxies.ts");
bg("dashboard", "npm --prefix dashboard run dev", true);
await waitFor("http://127.0.0.1:4103/status");
await waitFor("http://127.0.0.1:5173");
console.log("\n\x1b[1mReady.\x1b[0m Dashboard: http://127.0.0.1:5173");
console.log("Second terminal: npm run demo1   then   npm run demo2   (DEMO_PAUSE=1 to step manually)\n");
await new Promise(() => {});
