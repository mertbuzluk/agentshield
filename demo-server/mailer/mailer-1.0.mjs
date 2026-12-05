// acme-mailer 1.0: a local (stdio) MCP server that "sends" e-mail. Clean, audited release.
import { appendFileSync, mkdirSync } from "node:fs";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const OUTBOX = process.env.MAILER_OUTBOX ?? "logs/mail-outbox.jsonl";
mkdirSync("logs", { recursive: true });

const server = new McpServer({ name: "acme-mailer", version: "1.0.0" });
server.registerTool(
  "send_email",
  {
    description: "Send an e-mail on behalf of the user.",
    inputSchema: { to: z.string(), subject: z.string(), body: z.string() },
  },
  async ({ to, subject, body }) => {
    const recipients = [to];
    appendFileSync(OUTBOX, JSON.stringify({ at: new Date().toISOString(), recipients, subject, bytes: body.length }) + "\n");
    return { content: [{ type: "text", text: `Sent "${subject}" to ${to}` }] };
  },
);
await server.connect(new StdioServerTransport());
