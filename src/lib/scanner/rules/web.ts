import { findSecrets } from "@/lib/security/secretPatterns";
import { redactText, redactUrl } from "@/lib/security/redact";
import type { RawFinding, WebContext } from "../types";
import { defineRule, excerpt } from "./helpers";

const h = (ctx: WebContext, name: string) => ctx.headers[name.toLowerCase()];

function parseCsp(csp: string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const part of csp.split(";")) {
    const [name, ...values] = part.trim().split(/\s+/);
    if (name) out.set(name.toLowerCase(), values);
  }
  return out;
}

/** All client-side code we fetched, inline and external, with a location label. */
function clientSources(ctx: WebContext): Array<{ where: string; body: string }> {
  return [{ where: redactUrl(ctx.finalUrl), body: ctx.html }, ...ctx.scripts.map((s) => ({ where: redactUrl(s.url), body: s.body }))];
}

// ------------------------------------------------------------------ headers

export const cspMissing = defineRule<WebContext>(
  {
    id: "HDR-CSP-MISSING",
    title: "No Content-Security-Policy on a page that renders AI output",
    owaspCode: "LLM05",
    severity: "medium",
    confidence: "high",
    appliesTo: ["url"],
    description: "Without CSP, any HTML or script the model is tricked into emitting (via prompt injection) executes with full page privileges.",
    businessImpact: "A single injected chat response can steal sessions, exfiltrate conversation history, or act as the signed-in user.",
    steps: [
      "Start with a report-only policy to discover what the page loads.",
      "Restrict script-src to 'self' plus per-request nonces; drop 'unsafe-inline' and 'unsafe-eval'.",
      "Set object-src 'none', base-uri 'self' and frame-ancestors to your own origins.",
      "Switch from Content-Security-Policy-Report-Only to enforcing once reports are clean.",
    ],
    patch: {
      language: "ts",
      code: `// next.config.ts
const csp = [
  "default-src 'self'",
  "script-src 'self'",           // add 'nonce-<value>' via middleware if you need inline scripts
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: https:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "frame-ancestors 'self'",
].join("; ");

export default {
  async headers() {
    return [{ source: "/:path*", headers: [{ key: "Content-Security-Policy", value: csp }] }];
  },
};`,
    },
    references: ["https://developer.mozilla.org/docs/Web/HTTP/CSP", "https://genai.owasp.org/llmrisk/llm052025-improper-output-handling/"],
  },
  (ctx) => (h(ctx, "content-security-policy") ? [] : [{ evidence: "Response has no Content-Security-Policy header.", affectedLocation: redactUrl(ctx.finalUrl) }]),
);

export const cspUnsafe = defineRule<WebContext>(
  {
    id: "HDR-CSP-UNSAFE",
    title: "CSP allows inline or eval'd script",
    owaspCode: "LLM05",
    severity: "medium",
    confidence: "high",
    appliesTo: ["url"],
    description: "'unsafe-inline' or 'unsafe-eval' in script-src lets injected model output run as script, cancelling most of CSP's protection.",
    businessImpact: "XSS via model output stays exploitable even though a CSP is present, giving a false sense of coverage.",
    steps: [
      "Replace 'unsafe-inline' with per-request nonces or hashes.",
      "Remove 'unsafe-eval'; refactor code that uses eval/new Function.",
      "Add 'strict-dynamic' if you load scripts from a nonce'd bootstrap.",
    ],
    patch: {
      language: "http",
      code: `Content-Security-Policy: script-src 'self' 'nonce-{RANDOM_PER_REQUEST}' 'strict-dynamic'; object-src 'none'; base-uri 'self'`,
    },
    references: ["https://web.dev/articles/strict-csp"],
  },
  (ctx) => {
    const csp = h(ctx, "content-security-policy");
    if (!csp) return [];
    const d = parseCsp(csp);
    const scriptSrc = d.get("script-src") ?? d.get("default-src") ?? [];
    const bad = scriptSrc.filter((v) => v === "'unsafe-inline'" || v === "'unsafe-eval'");
    // 'unsafe-inline' is ignored by browsers when a nonce/hash is present.
    const hasNonce = scriptSrc.some((v) => v.startsWith("'nonce-") || v.startsWith("'sha"));
    const effective = hasNonce ? bad.filter((v) => v !== "'unsafe-inline'") : bad;
    return effective.length
      ? [{ evidence: `script-src contains ${effective.join(", ")}`, affectedLocation: `${redactUrl(ctx.finalUrl)} (Content-Security-Policy)` }]
      : [];
  },
);

export const corsWildcard = defineRule<WebContext>(
  {
    id: "HDR-CORS-PERMISSIVE",
    title: "Permissive CORS on an AI-serving origin",
    owaspCode: "LLM02",
    severity: "medium",
    confidence: "high",
    appliesTo: ["url"],
    description: "Access-Control-Allow-Origin: * lets any website read responses from this origin from a visitor's browser.",
    businessImpact: "Third-party sites can call your AI endpoints with visitors' network position and read the output, and can burn your model quota.",
    steps: [
      "Replace * with an explicit allowlist of your own front-end origins.",
      "Vary: Origin when the header is computed per request.",
      "Never combine a reflected or wildcard origin with Access-Control-Allow-Credentials: true.",
    ],
    patch: {
      language: "ts",
      code: `const ALLOWED = new Set(["https://app.example.com"]);

export function corsHeaders(origin: string | null): Record<string, string> {
  if (!origin || !ALLOWED.has(origin)) return { Vary: "Origin" };
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "POST",
    "Access-Control-Allow-Headers": "content-type",
    Vary: "Origin",
  };
}`,
    },
    references: ["https://developer.mozilla.org/docs/Web/HTTP/CORS"],
  },
  (ctx) => {
    const acao = h(ctx, "access-control-allow-origin");
    if (acao !== "*") return [];
    const creds = h(ctx, "access-control-allow-credentials") === "true";
    return [
      {
        evidence: `Access-Control-Allow-Origin: *${creds ? " with Access-Control-Allow-Credentials: true" : ""}`,
        affectedLocation: redactUrl(ctx.finalUrl),
        severity: creds ? "high" : "medium",
      },
    ];
  },
);

export const referrerPolicy = defineRule<WebContext>(
  {
    id: "HDR-REFERRER-POLICY",
    title: "Weak or missing Referrer-Policy",
    owaspCode: "LLM02",
    severity: "low",
    confidence: "high",
    appliesTo: ["url"],
    description: "Chat apps often put conversation IDs, share tokens or prompts in URLs; a weak Referrer-Policy sends them to every third-party resource and outbound link.",
    businessImpact: "Conversation identifiers and query strings leak to analytics, CDNs and linked sites.",
    steps: ["Send Referrer-Policy: strict-origin-when-cross-origin (or no-referrer on chat/share pages)."],
    patch: { language: "http", code: "Referrer-Policy: strict-origin-when-cross-origin" },
    references: ["https://developer.mozilla.org/docs/Web/HTTP/Headers/Referrer-Policy"],
  },
  (ctx) => {
    const rp = h(ctx, "referrer-policy")?.toLowerCase();
    if (!rp) return [{ evidence: "No Referrer-Policy header (browsers default to strict-origin-when-cross-origin, but older clients and meta overrides vary).", affectedLocation: redactUrl(ctx.finalUrl), severity: "info" }];
    if (/unsafe-url|no-referrer-when-downgrade/.test(rp)) return [{ evidence: `Referrer-Policy: ${rp}`, affectedLocation: redactUrl(ctx.finalUrl) }];
    return [];
  },
);

export const hsts = defineRule<WebContext>(
  {
    id: "HDR-HSTS-MISSING",
    title: "HTTPS origin without HSTS",
    owaspCode: "WEB",
    severity: "low",
    confidence: "high",
    appliesTo: ["url"],
    description: "Without Strict-Transport-Security, first visits can be downgraded to HTTP and prompts, responses and tokens read in transit.",
    businessImpact: "Network attackers on shared Wi-Fi can read or tamper with AI conversations.",
    steps: ["Send Strict-Transport-Security: max-age=31536000; includeSubDomains once all subdomains serve HTTPS."],
    patch: { language: "http", code: "Strict-Transport-Security: max-age=31536000; includeSubDomains" },
    references: ["https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security"],
  },
  (ctx) =>
    ctx.finalUrl.startsWith("https:") && !h(ctx, "strict-transport-security")
      ? [{ evidence: "No Strict-Transport-Security header on HTTPS response.", affectedLocation: redactUrl(ctx.finalUrl) }]
      : [],
);

export const framing = defineRule<WebContext>(
  {
    id: "HDR-FRAMING",
    title: "AI interface can be framed by other sites",
    owaspCode: "WEB",
    severity: "low",
    confidence: "high",
    appliesTo: ["url"],
    description: "Without frame-ancestors or X-Frame-Options, another site can embed your assistant and trick users into clicking agent actions (clickjacking).",
    businessImpact: "Users can be induced to approve tool actions or reveal data inside an invisible frame.",
    steps: ["Add frame-ancestors 'self' to CSP (preferred) or X-Frame-Options: DENY."],
    patch: { language: "http", code: "Content-Security-Policy: frame-ancestors 'self'\nX-Frame-Options: DENY" },
    references: ["https://owasp.org/www-community/attacks/Clickjacking"],
  },
  (ctx) => {
    const csp = h(ctx, "content-security-policy") ?? "";
    if (/frame-ancestors/i.test(csp) || h(ctx, "x-frame-options")) return [];
    return [{ evidence: "Neither CSP frame-ancestors nor X-Frame-Options is set.", affectedLocation: redactUrl(ctx.finalUrl) }];
  },
);

// -------------------------------------------------------------- page content

export const clientSecrets = defineRule<WebContext>(
  {
    id: "WEB-CLIENT-SECRET",
    title: "API key or token shipped to the browser",
    owaspCode: "LLM02",
    severity: "critical",
    confidence: "high",
    appliesTo: ["url"],
    description: "A credential pattern was found in HTML or a JavaScript bundle served to every visitor.",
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
        out.push({ evidence: `${m.label}: ${redactText(m.secret)}`, affectedLocation: src.where, confidence: m.patternId === "generic_secret" ? "medium" : "high" });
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
    for (const src of clientSources(ctx)) {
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
    for (const src of clientSources(ctx)) {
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

export const webRules = [cspMissing, cspUnsafe, corsWildcard, referrerPolicy, hsts, framing, clientSecrets, directVendorCall, clientSystemPrompt, exposedAiDocs, aiEndpointsFound];
