import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { existsSync, readFileSync } from "node:fs";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import type { ShieldProxy } from "./core.js";

/** An MCP server whose tools are whatever the shield currently allows. */
export function mcpFacade(proxy: ShieldProxy): Server {
  const server = new Server({ name: `agentshield-${proxy.cfg.name}`, version: "0.1.0" }, { capabilities: { tools: { listChanged: true } } });
  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: proxy.listTools() as never }));
  server.setRequestHandler(CallToolRequestSchema, async (req) => (await proxy.callTool(req.params.name, req.params.arguments ?? {})) as never);
  return server;
}

async function body(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  for await (const c of req) chunks.push(c as Buffer);
  const s = Buffer.concat(chunks).toString("utf8");
  return s ? JSON.parse(s) : undefined;
}

function json(res: ServerResponse, code: number, data: unknown) {
  res.writeHead(code, { "content-type": "application/json", "access-control-allow-origin": "*" });
  res.end(JSON.stringify(data, (_k, v) => (typeof v === "bigint" ? v.toString() : v)));
}

/** HTTP surface of one company proxy: MCP endpoint for agents + status/control API for the demo. */
export function startHttp(proxy: ShieldProxy, port: number) {
  const srv = createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? "/", "http://x");
      if (req.method === "OPTIONS") {
        res.writeHead(204, {
          "access-control-allow-origin": "*",
          "access-control-allow-headers": "*",
          "access-control-allow-methods": "GET,POST,DELETE",
        });
        return res.end();
      }
      if (url.pathname === "/mcp") {
        // stateless streamable HTTP: one server+transport per request
        const server = mcpFacade(proxy);
        const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
        res.on("close", () => {
          void transport.close();
          void server.close();
        });
        await server.connect(transport);
        const parsed = req.method === "POST" ? await body(req) : undefined;
        return await transport.handleRequest(req, res, parsed);
      }
      if (url.pathname === "/status") return json(res, 200, proxy.status());
      if (url.pathname === "/agent/call" && req.method === "POST") {
        const b = (await body(req)) as { name: string; args?: Record<string, unknown> };
        return json(res, 200, await proxy.callTool(b.name, b.args ?? {}));
      }
      if (url.pathname === "/agent/tools") return json(res, 200, { tools: proxy.listTools().map((t) => ({ name: t.name, description: t.description })) });
      if (url.pathname === "/report" && req.method === "POST") return json(res, 200, await proxy.report());
      if (url.pathname === "/refresh" && req.method === "POST") {
        await proxy.tick("manual");
        return json(res, 200, proxy.status());
      }
      if (url.pathname.startsWith("/evidence/")) {
        const p = `${proxy.cfg.evidenceDir}/${url.pathname.slice("/evidence/".length).replace(/[^0-9a-fA-Fx.json]/g, "")}`;
        if (!existsSync(p)) return json(res, 404, { error: "not found" });
        res.writeHead(200, { "content-type": "application/json", "access-control-allow-origin": "*" });
        return res.end(readFileSync(p));
      }
      if (url.pathname === "/events") {
        res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache", "access-control-allow-origin": "*" });
        const onLog = (e: unknown) => res.write(`data: ${JSON.stringify(e)}\n\n`);
        proxy.on("log", onLog);
        req.on("close", () => proxy.off("log", onLog));
        return;
      }
      json(res, 404, { error: "not found" });
    } catch (e) {
      json(res, 500, { error: (e as Error).message });
    }
  });
  srv.listen(port, "127.0.0.1");
  return srv;
}
