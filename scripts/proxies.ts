// Starts the three company proxies (one process each, logs prefixed).
//   Company A: strict policy + local scanner + reporter wallet (the one that detects)
//   Company B / C: permissive policy, no scanner (they rely on the shared kill-switch)
import { spawn } from "node:child_process";
import { DEP_PATH, loadDemo, roleKeys } from "./lib.js";

const demo = loadDemo();
const keys = roleKeys();
const upstream = `${demo.serverUrl}/mcp`;
const companies = [
  { name: "Company A", port: 4101, mode: "strict", scanner: "on", binding: "require", guard: "block", reporter: true },
  { name: "Company B", port: 4102, mode: "permissive", scanner: "off", binding: "warn", guard: "off", reporter: false },
  { name: "Company C", port: 4103, mode: "permissive", scanner: "off", binding: "warn", guard: "off", reporter: false },
];
const color = ["\x1b[33m", "\x1b[35m", "\x1b[34m"];
companies.forEach((c, i) => {
  const args = [
    "tsx", "proxy/run.ts",
    "--name", c.name, "--port", String(c.port), "--upstream", upstream, "--tool-id", demo.toolId,
    "--mode", c.mode, "--scanner", c.scanner, "--binding", c.binding, "--output-guard", c.guard, "--fallback", "on", "--deployment", DEP_PATH,
    "--recheck-ms", process.env.RECHECK_MS ?? "2000",
  ];
  if (c.reporter) args.push("--reporter-key-env", "COMPANY_A_KEY");
  const p = spawn("npx", process.platform === "win32" ? args.map((x) => `"${x}"`) : args, { env: { ...process.env, COMPANY_A_KEY: keys.companyA }, stdio: ["ignore", "pipe", "pipe"], shell: process.platform === "win32" });
  const pipe = (d: Buffer) => d.toString().split("\n").filter(Boolean).forEach((l) => console.log(`${color[i]}${l}\x1b[0m`));
  p.stdout.on("data", pipe);
  p.stderr.on("data", pipe);
  process.on("exit", () => p.kill());
});
process.on("SIGINT", () => process.exit(0));
process.on("SIGTERM", () => process.exit(0));
