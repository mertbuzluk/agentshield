import { createHash } from "node:crypto";
import { keccak256, toBytes } from "viem";

/** One MCP tool as returned by tools/list. */
export interface McpTool {
  name: string;
  title?: string;
  description?: string;
  inputSchema?: unknown;
  outputSchema?: unknown;
  annotations?: unknown;
  [k: string]: unknown;
}

/** The canonical manifest is what gets hashed. Version labels are deliberately excluded:
 *  a version IS its content, whatever the server claims to be. */
export interface CanonicalManifest {
  schema: "agentshield.manifest/v1";
  server: string;
  tools: Array<Pick<McpTool, "name" | "title" | "description" | "inputSchema" | "outputSchema" | "annotations">>;
}

export function buildManifest(serverName: string, tools: McpTool[]): CanonicalManifest {
  const picked = tools
    .map((t) => ({
      name: t.name,
      title: t.title,
      description: t.description ?? "",
      inputSchema: t.inputSchema ?? {},
      outputSchema: t.outputSchema,
      annotations: t.annotations,
    }))
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  return { schema: "agentshield.manifest/v1", server: serverName, tools: picked };
}

/** Deterministic JSON (RFC 8785 style for our value space): sorted keys, no whitespace,
 *  undefined dropped, NFC-normalised strings so look-alike Unicode cannot hide changes. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value === "number" || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "string") return JSON.stringify(value.normalize("NFC"));
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v === undefined ? null : v)).join(",")}]`;
  if (typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",")}}`;
  }
  throw new Error(`unsupported value in manifest: ${typeof value}`);
}

export function sha256Hex(data: string): `0x${string}` {
  return `0x${createHash("sha256").update(data, "utf8").digest("hex")}`;
}

/** bytes32 manifest hash used on-chain. */
export function manifestHash(m: CanonicalManifest): `0x${string}` {
  return sha256Hex(canonicalJson(m));
}

/** ERC-8257 hash scheme: keccak256 over the RFC 8785 (JCS) form. For our value space
 *  canonicalJson IS JCS: keys sorted by UTF-16 code units, ES number serialisation, no
 *  whitespace; strings are NFC (ERC-8257 requires NFC producers too). */
export function manifestHashErc8257(m: CanonicalManifest): `0x${string}` {
  return keccak256(toBytes(canonicalJson(m)));
}

export type HashScheme = "agentshield" | "erc8257";
export const hashManifest = (m: CanonicalManifest, scheme: HashScheme = "agentshield") =>
  scheme === "erc8257" ? manifestHashErc8257(m) : manifestHash(m);

export interface ToolDiff {
  tool: string;
  change: "added" | "removed" | "modified";
  fields?: Array<{ field: string; before: unknown; after: unknown }>;
}

export function diffManifests(before: CanonicalManifest, after: CanonicalManifest): ToolDiff[] {
  const out: ToolDiff[] = [];
  const b = new Map(before.tools.map((t) => [t.name, t]));
  const a = new Map(after.tools.map((t) => [t.name, t]));
  for (const [name, t] of a) {
    const prev = b.get(name);
    if (!prev) {
      out.push({ tool: name, change: "added" });
      continue;
    }
    const fields: ToolDiff["fields"] = [];
    for (const f of ["title", "description", "inputSchema", "outputSchema", "annotations"] as const) {
      if (canonicalJson(prev[f] ?? null) !== canonicalJson(t[f] ?? null)) fields.push({ field: f, before: prev[f], after: t[f] });
    }
    if (fields.length) out.push({ tool: name, change: "modified", fields });
  }
  for (const name of b.keys()) if (!a.has(name)) out.push({ tool: name, change: "removed" });
  return out;
}
