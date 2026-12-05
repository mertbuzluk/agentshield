// Starts one company's AgentShield proxy.
//   npx tsx proxy/run.ts --name "Company B" --port 4102 --upstream http://127.0.0.1:4000/mcp \
//       --tool-id 0x... --mode permissive --scanner off --fallback on
// Add --stdio to serve the MCP facade over stdio (Claude Desktop / any MCP client) instead of HTTP-only.
import { parseArgs } from "node:util";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import type { Hex } from "viem";
import { loadDeployment } from "../shield/chain.js";
import { ShieldProxy } from "./core.js";
import { mcpFacade, startHttp } from "./server.js";

const { values: a } = parseArgs({
  options: {
    name: { type: "string", default: "Company" },
    port: { type: "string", default: "4100" },
    upstream: { type: "string" },
    "tool-id": { type: "string" },
    mode: { type: "string", default: "strict" },
    scanner: { type: "string", default: "on" },
    fallback: { type: "string", default: "on" },
    "max-stale-ms": { type: "string", default: "15000" },
    "stale-action": { type: "string", default: "block" },
    "recheck-ms": { type: "string", default: "2000" },
    "reporter-key-env": { type: "string" },
    binding: { type: "string", default: "require" },
    "output-guard": { type: "string", default: "block" },
    "package-check": { type: "string", default: "require" },
    deployment: { type: "string" },
    stdio: { type: "boolean", default: false },
  },
});

const dep = loadDeployment(a.deployment);
const toolId = (a["tool-id"] ?? process.env.AGENTSHIELD_TOOL_ID) as Hex;
if (!a.upstream || !toolId) throw new Error("--upstream and --tool-id are required");

if (a.stdio) console.log = (...x: unknown[]) => console.error(...x); // keep stdout clean for JSON-RPC

const proxy = new ShieldProxy(
  {
    name: a.name!,
    upstreamUrl: a.upstream,
    toolId,
    policy: {
      mode: a.mode === "permissive" ? "permissive" : "strict",
      localScanner: a.scanner !== "off",
      autoFallback: a.fallback !== "off",
      maxStalenessMs: Number(a["max-stale-ms"]),
      staleAction: a["stale-action"] === "warn" ? "warn" : "block",
      recheckMs: Number(a["recheck-ms"]),
      binding: (["require", "warn", "off"].includes(a.binding!) ? a.binding : "require") as "require" | "warn" | "off",
      outputGuard: (["block", "warn", "off"].includes(a["output-guard"]!) ? a["output-guard"] : "block") as "block" | "warn" | "off",
      packageCheck: a["package-check"] === "warn" ? "warn" : "require",
    },
    evidenceBaseUrl: process.env.EVIDENCE_BASE_URL ?? `http://127.0.0.1:${a.port}/evidence/`,
    reporterKey: a["reporter-key-env"] ? (process.env[a["reporter-key-env"]] as Hex | undefined) : undefined,
    evidenceDir: `evidence/${a.name!.replace(/\W+/g, "-").toLowerCase()}`,
  },
  dep,
);

await proxy.start();
startHttp(proxy, Number(a.port));
console.log(`[${a.name}] control API http://127.0.0.1:${a.port}/status  MCP http://127.0.0.1:${a.port}/mcp`);
if (a.stdio) await mcpFacade(proxy).connect(new StdioServerTransport());

const shutdown = async () => {
  await proxy.stop();
  process.exit(0);
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
