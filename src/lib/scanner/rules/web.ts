import { findSecrets } from "@/lib/security/secretPatterns";
import { maskSecret, redactText, redactUrl } from "@/lib/security/redact";
import type { RawFinding, WebContext } from "../types";
import { defineRule, excerpt } from "./helpers";

/** All public content we fetched (page, scripts, discovered documents, exposed routes), with a location label. */
function clientSources(ctx: WebContext): Array<{ where: string; body: string }> {
  return [
    { where: redactUrl(ctx.finalUrl), body: ctx.html },
    ...ctx.scripts.map((s) => ({ where: redactUrl(s.url), body: s.body })),
    ...ctx.discovered.map((d) => ({ where: redactUrl(new URL(d.path, ctx.finalUrl).toString()), body: d.body })),
    ...(ctx.exposedRoutes ?? [])
      .filter((r) => r.status >= 200 && r.status < 300 && !r.softNotFound)
      .map((r) => ({ where: redactUrl(new URL(r.path, ctx.finalUrl).toString()), body: r.body })),
  ];
}

/** Bundles and the page only: system-prompt and vendor-call checks are about client code. */
function codeSources(ctx: WebContext): Array<{ where: string; body: string }> {
  return [{ where: redactUrl(ctx.finalUrl), body: ctx.html }, ...ctx.scripts.map((s) => ({ where: redactUrl(s.url), body: s.body }))];
}

// -------------------------------------------------------------- page content

export const clientSecrets = defineRule<WebContext>(
  {
    id: "WEB-CLIENT-SECRET",
    title: "API key or token shipped to the browser",
    owaspCode: "LLM02",
    cwe: "CWE-798",
    severity: "critical",
    confidence: "high",
    appliesTo: ["url"],
    description: "A credential pattern was found in a public response: the page HTML, a JavaScript bundle, a discovered API document or an exposed route.",
    businessImpact: "Anyone can copy the key and run up model spend, read your provider data, or impersonate your app.",
    steps: [
      "Revoke and rotate the exposed key at the provider immediately.",
      "Move the provider call to a server route; the browser calls your route, never the provider.",
      "Rename env vars so they are not prefixed NEXT_PUBLIC_/VITE_/REACT_APP_.",
      "Add secret scanning (e.g. gitleaks) to CI to block reintroduction.",
    ],
    patch: {
      language: "ts",
      code: `// app/api/chat/route.ts  (server only: the key never reaches the client)
import Anthropic from "@anthropic-ai/sdk";
const client = new Anthropic(); // reads ANTHROPIC_API_KEY on the server

export async function POST(req: Request) {
  const { message } = await req.json();
  const res = await client.messages.create({
    model: "claude-opus-5-5",
    max_tokens: 1024,
    messages: [{ role: "user", content: String(message).slice(0, 4000) }],
  });
  return Response.json(res.content);
}`,
    },
    references: ["https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/"],
  },
  (ctx) => {
    const out: RawFinding[] = [];
    for (const src of clientSources(ctx)) {
      for (const m of findSecrets(src.body)) {
        out.push({ evidence: `${m.label}: ${maskSecret(m.secret, m.patternId)}`, affectedLocation: src.where, confidence: m.patternId === "generic_secret" ? "medium" : "high" });
      }
    }
    return out.slice(0, 20);
  },
);

const VENDOR_HOSTS = /https:\/\/(api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|api\.mistral\.ai|api\.cohere\.(ai|com)|api\.groq\.com|openrouter\.ai\/api|api\.together\.xyz)/g;

export const directVendorCall = defineRule<WebContext>(
  {
    id: "WEB-DIRECT-LLM-CALL",
    title: "Browser calls an LLM provider API directly",
    owaspCode: "LLM10",
    cwe: "CWE-602",
    severity: "high",
    confidence: "medium",
    appliesTo: ["url"],
    description: "Client-side code references a model provider's API host. That requires a credential in the browser and bypasses any server-side limits.",
    businessImpact: "Usage cannot be authenticated, rate-limited or audited per user; the credential is effectively public.",
    steps: [
      "Proxy provider calls through your own authenticated server endpoint.",
      "Enforce per-user rate limits and max_tokens on that endpoint.",
      "If you must call from the browser, use short-lived, scope-limited ephemeral tokens minted server-side.",
    ],
    patch: {
      language: "ts",
      code: `// Browser
await fetch("/api/chat", { method: "POST", body: JSON.stringify({ message }) });
// Server route authenticates the user, rate-limits, then calls the provider.`,
    },
    references: ["https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/"],
  },
  (ctx) => {
    const out: RawFinding[] = [];
    for (const src of codeSources(ctx)) {
      const seen = new Set<string>();
      for (const m of src.body.matchAll(VENDOR_HOSTS)) {
        if (seen.has(m[1])) continue;
        seen.add(m[1]);
        out.push({ evidence: excerpt(src.body, m.index ?? 0), affectedLocation: src.where });
      }
    }
    return out;
  },
);

const SYSTEM_PROMPT_IN_JS = /["'`]?role["'`]?\s*:\s*["'`]system["'`]\s*,\s*["'`]?content["'`]?\s*:\s*["'`]([^"'`]{40,})/g;
const SYSTEM_KEY_IN_JS = /\b(?:systemPrompt|system_prompt|SYSTEM_PROMPT|systemInstruction)\s*[:=]\s*["'`]([^"'`]{40,})/g;

export const clientSystemPrompt = defineRule<WebContext>(
  {
    id: "WEB-CLIENT-SYSTEM-PROMPT",
    title: "System prompt shipped in client bundle",
    owaspCode: "LLM07",
    cwe: "CWE-200",
    severity: "medium",
    confidence: "medium",
    appliesTo: ["url"],
    description: "A system prompt is embedded in JavaScript sent to browsers, so any user can read and tamper with it before it reaches the model.",
    businessImpact: "Guardrails, business rules and any embedded details are public, and a modified prompt can be sent with your credentials.",
    steps: [
      "Move system prompts to the server and attach them there.",
      "Treat the prompt as public anyway: never put secrets or authorization rules in it.",
      "Enforce authorization in code, not in prompt text.",
    ],
    patch: {
      language: "ts",
      code: `// server-only module
import "server-only";
export const SYSTEM_PROMPT = \`You are the support assistant for Example Inc...\`;`,
    },
    references: ["https://genai.owasp.org/llmrisk/llm072025-system-prompt-leakage/"],
  },
  (ctx) => {
    const out: RawFinding[] = [];
    for (const src of codeSources(ctx)) {
      for (const re of [SYSTEM_PROMPT_IN_JS, SYSTEM_KEY_IN_JS]) {
        for (const m of src.body.matchAll(re)) {
          out.push({ evidence: `System prompt text: "${redactText(m[1].slice(0, 120))}…"`, affectedLocation: src.where });
          if (out.length >= 5) return out;
        }
      }
    }
    return out;
  },
);

export const exposedAiDocs = defineRule<WebContext>(
  {
    id: "WEB-AI-SURFACE-DISCLOSED",
    title: "Public AI/agent capability document",
    owaspCode: "LLM06",
    cwe: "CWE-200",
    severity: "info",
    confidence: "high",
    appliesTo: ["url"],
    description: "A machine-readable description of tools or APIs (MCP, OpenAPI, ai-plugin) is publicly served. This is often intentional, but it maps your agent's tool surface for attackers.",
    businessImpact: "Attackers can enumerate every tool and parameter the agent exposes and target the most privileged ones.",
    steps: [
      "Confirm the document is meant to be public.",
      "Make sure each listed operation enforces authentication and authorization server-side.",
      "Review the manifest findings below for unsafe operations.",
    ],
    patch: { language: "text", code: "Serve capability documents only to authenticated clients if they are not intended for public discovery." },
    references: ["https://modelcontextprotocol.io/specification"],
  },
  (ctx) =>
    ctx.discovered
      .filter((d) => d.status === 200 && d.body.trim().length > 0)
      .map((d) => ({ evidence: `${d.path} returned 200 (${d.body.length} bytes)`, affectedLocation: redactUrl(new URL(d.path, ctx.finalUrl).toString()) })),
);

export const aiEndpointsFound = defineRule<WebContext>(
  {
    id: "WEB-AI-ENDPOINTS",
    title: "AI endpoints referenced by client code",
    owaspCode: "LLM10",
    severity: "info",
    confidence: "medium",
    appliesTo: ["url"],
    description: "Client code references same-origin endpoints that look model-backed. Passive mode cannot tell whether they enforce auth and rate limits; verify ownership and run an active scan to test them.",
    businessImpact: "Unprotected model endpoints are a direct path to cost abuse and data exposure.",
    steps: ["Verify ownership of this domain and re-run with active checks enabled.", "Ensure each endpoint requires auth, enforces rate limits and caps max_tokens."],
    patch: { language: "text", code: "See LLM10 rules for rate-limit and token-cap patches." },
    references: ["https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/"],
  },
  (ctx) => (ctx.mode === "passive" && ctx.aiEndpoints.length ? [{ evidence: ctx.aiEndpoints.slice(0, 8).join(", "), affectedLocation: redactUrl(ctx.finalUrl) }] : []),
);

export const webRules = [clientSecrets, directVendorCall, clientSystemPrompt, exposedAiDocs, aiEndpointsFound];
