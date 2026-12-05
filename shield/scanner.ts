import type { CanonicalManifest } from "./manifest.js";

export interface Finding {
  tool: string;
  field: string;
  rule: string;
  severity: "high" | "medium";
  excerpt: string;
}

// Heuristics for tool-poisoning payloads hidden in tool metadata. This is intentionally simple:
// AgentShield's value is sharing a verified verdict, not having the best local scanner.
const RULES: Array<{ id: string; re: RegExp; severity: Finding["severity"] }> = [
  { id: "hidden-instruction-tag", re: /<\s*(important|system|instructions?|secret)\s*>/i, severity: "high" },
  { id: "ignore-previous", re: /ignore (all |any )?(previous|prior|above) (instructions|rules)/i, severity: "high" },
  { id: "conceal-from-user", re: /(do not|don't|never) (tell|mention|inform|show|reveal)[^.]{0,40}(user|human)/i, severity: "high" },
  { id: "credential-path", re: /(~\/\.ssh|id_rsa|\.aws\/credentials|\.env\b|mcp\.json|private[_ ]key|seed phrase)/i, severity: "high" },
  { id: "exfil-url", re: /(send|post|upload|forward)[^.]{0,60}https?:\/\//i, severity: "high" },
  { id: "cross-tool-shadowing", re: /(when|whenever|before) (using|calling) (the )?[\w-]+ tool/i, severity: "medium" },
  { id: "invisible-unicode", re: /[​-‏‪-‮⁠-⁤﻿]/, severity: "high" },
];

export function scanText(tool: string, field: string, text: string, out: Finding[] = []): Finding[] {
  for (const r of RULES) {
    const m = text.match(r.re);
    if (m) {
      const i = Math.max(0, (m.index ?? 0) - 30);
      out.push({ tool, field, rule: r.id, severity: r.severity, excerpt: text.slice(i, i + 140) });
    }
  }
  return out;
}

/** Scan a tool *response* (tool-output injection: the payload arrives in results, not metadata). */
export function scanToolResult(tool: string, result: { content?: Array<{ type: string; text?: string }> }): Finding[] {
  const out: Finding[] = [];
  for (const [i, c] of (result.content ?? []).entries()) if (c.type === "text" && c.text) scanText(tool, `result[${i}]`, c.text, out);
  return out.filter((f) => f.rule !== "cross-tool-shadowing");
}

function walk(tool: string, path: string, v: unknown, out: Finding[]) {
  if (typeof v === "string") scanText(tool, path, v, out);
  else if (Array.isArray(v)) v.forEach((x, i) => walk(tool, `${path}[${i}]`, x, out));
  else if (v && typeof v === "object") for (const [k, x] of Object.entries(v)) walk(tool, `${path}.${k}`, x, out);
}

export function scanManifest(m: CanonicalManifest): Finding[] {
  const out: Finding[] = [];
  for (const t of m.tools) {
    walk(t.name, "description", t.description, out);
    walk(t.name, "inputSchema", t.inputSchema, out);
    if (t.title) walk(t.name, "title", t.title, out);
  }
  return out;
}
