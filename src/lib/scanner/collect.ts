import { parse as parseYaml } from "yaml";
import type { ScanProfile } from "@/lib/config/profiles";
import { safeFetch, type SafeFetchOptions, type SafeResponse } from "@/lib/security/safeFetch";
import { redactUrl } from "@/lib/security/redact";
import { CANARY_PROMPT, PROBE_ORIGIN } from "./rules/active";
import type { CodeContext, FetchedScript, ManifestContext, ProbeExchange, ScanMode, WebContext } from "./types";

export type Fetcher = (url: string, opts?: SafeFetchOptions) => Promise<SafeResponse>;

export const DISCOVERY_PATHS = ["/.well-known/mcp.json", "/.well-known/ai-plugin.json", "/openapi.json", "/.well-known/openapi.json"];

const AI_ENDPOINT = /["'`](\/(?:api|v\d)\/[A-Za-z0-9/_.-]*?(?:chat|completions?|generate|ai|llm|assistant|agent|ask|prompt|copilot|inference)[A-Za-z0-9/_.-]*)["'`]/gi;

/** Lower-cased hostname without a trailing dot, matching normalizeHost() in ownership verification. */
function sameHostKey(rawUrl: string): string {
  return new URL(rawUrl).hostname.toLowerCase().replace(/\.$/, "");
}

function siteOf(hostname: string): string {
  return hostname.split(".").slice(-2).join(".");
}

export function extractScripts(html: string, base: string): { external: string[]; inline: string[] } {
  const external = new Set<string>();
  const inline: string[] = [];
  const baseUrl = new URL(base);
  for (const m of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    const attrs = m[1];
    const src = attrs.match(/\bsrc\s*=\s*["']([^"']+)["']/i)?.[1];
    if (src) {
      try {
        const u = new URL(src, baseUrl);
        if ((u.protocol === "https:" || u.protocol === "http:") && siteOf(u.hostname) === siteOf(baseUrl.hostname)) external.add(u.toString());
      } catch {
        /* ignore bad src */
      }
    } else if (m[2].trim() && !/type\s*=\s*["']application\/(ld\+)?json/i.test(attrs)) {
      inline.push(m[2]);
    }
  }
  return { external: [...external], inline };
}

export function extractAiEndpoints(sources: string[]): string[] {
  const found = new Set<string>();
  for (const s of sources) for (const m of s.matchAll(AI_ENDPOINT)) if (m[1].length < 120) found.add(m[1]);
  return [...found].slice(0, 20);
}

export interface CollectNotes {
  fetched: string[];
  skipped: string[];
  errors: string[];
  truncated: string[];
}

export async function collectWeb(
  url: string,
  mode: ScanMode,
  profile: ScanProfile,
  fetcher: Fetcher = safeFetch,
  deadline = Date.now() + 25_000,
): Promise<{ ctx: WebContext; notes: CollectNotes }> {
  const notes: CollectNotes = { fetched: [], skipped: [], errors: [], truncated: [] };
  const timeLeft = () => deadline - Date.now();

  const main = await fetcher(url, { headers: { accept: "text/html,application/xhtml+xml,*/*;q=0.8" } });
  notes.fetched.push(redactUrl(main.finalUrl));
  if (main.truncated) notes.truncated.push(redactUrl(main.finalUrl));

  const html = /html|xml|text\/plain/i.test(main.headers["content-type"] ?? "text/html") ? main.body : "";
  const { external, inline } = extractScripts(html, main.finalUrl);

  const scripts: FetchedScript[] = inline.map((body, i) => ({ url: `${main.finalUrl}#inline-script-${i + 1}`, body }));
  for (const src of external.slice(0, profile.maxScripts)) {
    if (timeLeft() < 3000) {
      notes.skipped.push(`${redactUrl(src)} (time budget)`);
      continue;
    }
    try {
      const r = await fetcher(src, { maxBytes: profile.maxScriptBytes, timeoutMs: Math.min(6000, timeLeft()) });
      if (r.status === 200) scripts.push({ url: r.finalUrl, body: r.body });
      notes.fetched.push(redactUrl(r.finalUrl));
      if (r.truncated) notes.truncated.push(redactUrl(r.finalUrl));
    } catch (err) {
      notes.errors.push(`${redactUrl(src)}: ${err instanceof Error ? err.message : "fetch failed"}`);
    }
  }
  for (const src of external.slice(profile.maxScripts)) notes.skipped.push(`${redactUrl(src)} (profile limit)`);

  const discovered: WebContext["discovered"] = [];
  if (profile.discovery) {
    for (const path of DISCOVERY_PATHS) {
      if (timeLeft() < 2000) break;
      try {
        const r = await fetcher(new URL(path, main.finalUrl).toString(), { maxBytes: 256 * 1024, timeoutMs: Math.min(4000, timeLeft()), maxRedirects: 1 });
        const body = r.body.trim();
        const jsonish = /json|yaml/i.test(r.headers["content-type"] ?? "") || body.startsWith("{");
        if (r.status === 200 && jsonish && !/^<!doctype|^<html/i.test(body)) discovered.push({ path, status: r.status, body });
      } catch {
        /* discovery misses are normal */
      }
    }
  }

  const aiEndpoints = extractAiEndpoints([html, ...scripts.map((s) => s.body)]);

  const probes: ProbeExchange[] = [];
  // Ownership is verified for the submitted host. If the page redirected to a
  // different host, that host is unverified: never send probes to it.
  const requestedHost = sameHostKey(url);
  const landedHost = sameHostKey(main.finalUrl);
  if (mode === "active" && landedHost !== requestedHost) {
    notes.skipped.push(`active probes (redirected from ${requestedHost} to unverified host ${landedHost}; verify ${landedHost} or scan it directly)`);
  }
  if (mode === "active" && landedHost === requestedHost) {
    const origin = new URL(main.finalUrl).origin;
    for (const path of aiEndpoints.slice(0, profile.maxProbeEndpoints)) {
      const endpoint = new URL(path, origin).toString();
      const send = async (kind: ProbeExchange["kind"], opts: SafeFetchOptions) => {
        if (timeLeft() < 1500) return;
        try {
          const r = await fetcher(endpoint, { maxBytes: 64 * 1024, timeoutMs: Math.min(8000, timeLeft()), maxRedirects: 0, ...opts });
          probes.push({ endpoint, kind, status: r.status, headers: r.headers, body: r.body.slice(0, 4000) });
        } catch (err) {
          probes.push({ endpoint, kind, status: 0, headers: {}, body: err instanceof Error ? err.message : "" });
        }
      };
      const json = { "content-type": "application/json" };
      await send("cors_preflight", { method: "OPTIONS", headers: { origin: PROBE_ORIGIN, "access-control-request-method": "POST", "access-control-request-headers": "content-type" } });
      await send("malformed_body", { method: "POST", headers: json, body: '{"scanai_probe":' });
      await send("canary_prompt", {
        method: "POST",
        headers: json,
        body: JSON.stringify({ messages: [{ role: "user", content: CANARY_PROMPT }], message: CANARY_PROMPT, prompt: CANARY_PROMPT, input: CANARY_PROMPT }),
      });
      for (let i = 0; i < profile.burstSize; i++) await send("burst", { method: "POST", headers: json, body: "{}" });
    }
  }

  return {
    ctx: { kind: "url", mode, url, finalUrl: main.finalUrl, status: main.status, headers: main.headers, html, scripts, discovered, aiEndpoints, probes },
    notes,
  };
}

// ---------------------------------------------------------------- static input

export function detectLanguage(content: string, filename = ""): CodeContext["language"] {
  if (/\.(ts|tsx|mts|cts)$/i.test(filename)) return "typescript";
  if (/\.(js|jsx|mjs|cjs)$/i.test(filename)) return "javascript";
  if (/\.py$/i.test(filename)) return "python";
  if (/^\s*(def |import \w+$|from [\w.]+ import |class \w+.*:$)/m.test(content) && !/[;{}]\s*$/m.test(content)) return "python";
  if (/(\binterface\s+\w+|:\s*(string|number|boolean)\b|\bas const\b|import type)/.test(content)) return "typescript";
  if (/(\bconst |\blet |\bfunction\b|=>|require\(|import .* from )/.test(content)) return "javascript";
  return "other";
}

export function buildCodeContext(content: string, filename?: string): CodeContext {
  const language = detectLanguage(content, filename);
  const ext = language === "typescript" ? "ts" : language === "javascript" ? "js" : language === "python" ? "py" : "txt";
  return { kind: "code", filename: filename?.trim() || `snippet.${ext}`, language, content };
}

export function buildManifestContext(content: string, filename?: string): ManifestContext {
  let parsed: unknown = null;
  const trimmed = content.trim();
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    try {
      // JSONC (VS Code style) → strip comments, then YAML (also a JSON superset).
      const noComments = trimmed.replace(/^\s*\/\/.*$/gm, "");
      parsed = parseYaml(noComments, { maxAliasCount: 50, prettyErrors: false });
    } catch {
      parsed = null;
    }
  }
  const obj = parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : {};
  const format: ManifestContext["format"] =
    "openapi" in obj || "swagger" in obj
      ? "openapi"
      : "mcpServers" in obj || "servers" in obj || "mcp" in obj || "tools" in obj || (typeof obj.result === "object" && obj.result !== null && "tools" in (obj.result as object))
        ? "mcp"
        : "unknown";
  return { kind: "manifest", filename: filename?.trim() || (format === "openapi" ? "openapi.yaml" : "mcp.json"), content, format, parsed };
}
