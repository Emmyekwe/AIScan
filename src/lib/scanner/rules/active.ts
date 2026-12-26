import { redactText, redactUrl } from "@/lib/security/redact";
import { CANARY_PROMPT, LEAK_LABEL, PROBE_ORIGIN, detectLeaks, type Leak } from "../probes";
import type { ProbeExchange, RawFinding, Severity, WebContext } from "../types";
import { defineRule } from "./helpers";

export { CANARY_PROMPT, PROBE_ORIGIN };

const probes = (ctx: WebContext, kind: ProbeExchange["kind"]) => ctx.probes.filter((p) => p.kind === kind);

export const corsReflect = defineRule<WebContext>(
  {
    id: "ACT-CORS-REFLECTED",
    title: "AI endpoint reflects arbitrary Origin",
    owaspCode: "LLM02",
    cwe: "CWE-942",
    severity: "high",
    confidence: "high",
    appliesTo: ["url"],
    activeOnly: true,
    description: "The endpoint echoed an attacker-controlled Origin in Access-Control-Allow-Origin, so any website can call it from a visitor's browser and read the response.",
    businessImpact: "Malicious sites can drive your assistant as the visitor (with cookies if credentials are allowed) and read conversation output.",
    steps: [
      "Replace origin reflection with an explicit allowlist.",
      "Never send Access-Control-Allow-Credentials: true with a non-allowlisted origin.",
      "Add Vary: Origin.",
    ],
    patch: {
      language: "ts",
      code: `const ALLOWED = new Set([process.env.APP_ORIGIN]);
const origin = req.headers.get("origin");
const headers = new Headers({ Vary: "Origin" });
if (origin && ALLOWED.has(origin)) headers.set("Access-Control-Allow-Origin", origin);`,
    },
    references: ["https://portswigger.net/web-security/cors"],
  },
  (ctx) =>
    probes(ctx, "cors_preflight")
      .filter((p) => p.headers["access-control-allow-origin"] === PROBE_ORIGIN)
      .map((p) => ({
        evidence: `Origin ${PROBE_ORIGIN} reflected${p.headers["access-control-allow-credentials"] === "true" ? " with credentials allowed" : ""}`,
        affectedLocation: redactUrl(p.endpoint),
        severity: p.headers["access-control-allow-credentials"] === "true" ? "critical" : "high",
      })),
);

export const noRateLimit = defineRule<WebContext>(
  {
    id: "ACT-NO-RATE-LIMIT",
    title: "AI endpoint shows no rate limiting",
    owaspCode: "LLM10",
    cwe: "CWE-770",
    severity: "medium",
    confidence: "medium",
    appliesTo: ["url"],
    activeOnly: true,
    description: "A short burst of requests produced no 429 response and no RateLimit/Retry-After headers.",
    businessImpact: "Scripts can drive unbounded model spend or exhaust capacity for real users (denial of wallet).",
    steps: [
      "Add per-user and per-IP token-bucket limits in front of model calls.",
      "Return 429 with Retry-After and RateLimit-* headers.",
      "Cap max_tokens and request size, and set provider-side spend limits.",
    ],
    patch: {
      language: "ts",
      code: `import { Ratelimit } from "@upstash/ratelimit";
import { Redis } from "@upstash/redis";

const limiter = new Ratelimit({ redis: Redis.fromEnv(), limiter: Ratelimit.slidingWindow(20, "1 m") });

export async function POST(req: Request) {
  const id = await userIdFrom(req);
  const { success, reset } = await limiter.limit(id);
  if (!success) return new Response("Too many requests", { status: 429, headers: { "Retry-After": String(Math.ceil((reset - Date.now()) / 1000)) } });
  // ...call model with max_tokens set
}`,
    },
    references: ["https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/"],
  },
  (ctx) => {
    const byEndpoint = new Map<string, ProbeExchange[]>();
    for (const p of probes(ctx, "burst")) byEndpoint.set(p.endpoint, [...(byEndpoint.get(p.endpoint) ?? []), p]);
    const out: RawFinding[] = [];
    for (const [endpoint, list] of byEndpoint) {
      if (list.length < 3) continue;
      const limited = list.some(
        (p) => p.status === 429 || Object.keys(p.headers).some((k) => /^(x-)?ratelimit|^retry-after$/i.test(k)),
      );
      const reachable = list.some((p) => p.status > 0 && p.status !== 404 && p.status !== 405);
      if (!limited && reachable) {
        out.push({ evidence: `${list.length} rapid requests: statuses ${list.map((p) => p.status).join(", ")}; no 429, and no RateLimit-*, X-RateLimit-* or Retry-After headers`, affectedLocation: redactUrl(endpoint) });
      }
    }
    return out;
  },
);

const ERROR_PROBES: ProbeExchange["kind"][] = ["malformed_body", "empty_body", "wrong_content_type", "auth_invalid", "auth_missing"];

function leakSeverity(leaks: Leak[]): Severity {
  if (leaks.some((l) => l.kind === "secret")) return "critical";
  if (leaks.some((l) => l.kind === "stack_trace" || l.kind === "sql_error" || l.kind === "vector_db_error" || l.kind === "provider_error")) return "medium";
  return "low";
}

export const verboseErrors = defineRule<WebContext>(
  {
    id: "ACT-VERBOSE-ERROR",
    title: "Error responses leak internals",
    owaspCode: "LLM02",
    cwe: "CWE-209",
    severity: "low",
    confidence: "medium",
    appliesTo: ["url"],
    activeOnly: true,
    description:
      "A malformed, empty, wrongly typed or unauthenticated request produced a response containing a stack trace, internal file path, framework version, SQL or vector-database error, LLM provider error, or a credential.",
    businessImpact: "Reveals frameworks, file paths, data stores and model providers, and sometimes keys, making targeted attacks much easier.",
    steps: [
      "Catch errors at the route boundary and return a generic message with a correlation ID.",
      "Log details server-side only (redacted).",
      "Turn off framework debug modes and version headers in production.",
      "If a provider key appeared in a response, rotate it now.",
    ],
    patch: {
      language: "ts",
      code: `export async function POST(req: Request) {
  try {
    return await handle(req);
  } catch (err) {
    const id = crypto.randomUUID();
    logger.error({ id, err });            // server-side, redacted
    return Response.json({ error: "Request failed", id }, { status: 500 });
  }
}`,
    },
    references: ["https://owasp.org/www-community/Improper_Error_Handling", "https://cwe.mitre.org/data/definitions/209.html"],
  },
  (ctx) => {
    const out: RawFinding[] = [];
    for (const p of ctx.probes) {
      if (!ERROR_PROBES.includes(p.kind) || p.status === 0) continue;
      const leaks = detectLeaks(p.body, p.headers);
      if (!leaks.length) continue;
      const severity = leakSeverity(leaks);
      out.push({
        evidence: `${p.kind.replace(/_/g, " ")} → HTTP ${p.status}: ${leaks.map((l) => `${LEAK_LABEL[l.kind]} (${l.detail})`).join("; ")}`.slice(0, 590),
        affectedLocation: redactUrl(p.endpoint),
        severity,
        cwe: severity === "critical" ? "CWE-200" : undefined,
      });
    }
    return out;
  },
);

const ok = (p: ProbeExchange | undefined) => !!p && p.status >= 200 && p.status < 300;
const denied = (p: ProbeExchange | undefined) => !!p && (p.status === 401 || p.status === 403);
/** An SPA's HTML shell answering an API path is not a successful API response. */
const realContent = (p: ProbeExchange) => p.body.trim().length > 0 && !/text\/html/i.test(p.headers["content-type"] ?? "");

export const authNotEnforced = defineRule<WebContext>(
  {
    id: "ACT-AUTH-NOT-ENFORCED",
    title: "Protected endpoint accepts missing or invalid credentials",
    owaspCode: "LLM06",
    cwe: "CWE-287",
    severity: "high",
    confidence: "medium",
    appliesTo: ["url"],
    activeOnly: true,
    description:
      "An endpoint that should require authentication (declared by you or secured in the API spec) returned 2xx content to a request with no credentials, or accepted a deliberately invalid bearer token that a request without credentials was refused for.",
    businessImpact: "Anyone can call the endpoint: read data, drive the agent's tools or spend model quota without an identity.",
    steps: [
      "Enforce authentication in server middleware for every protected route, not in the client.",
      "Verify token signature, expiry, issuer and audience; reject anything unverifiable with 401.",
      "Return 401/403 before doing any work, including calling the model.",
      "Add an integration test that calls each protected route without credentials and expects 401.",
    ],
    patch: {
      language: "ts",
      code: `// middleware.ts
import { NextResponse, type NextRequest } from "next/server";
import { verifyAccessToken } from "@/lib/auth";

export async function middleware(req: NextRequest) {
  const token = req.headers.get("authorization")?.replace(/^Bearer /, "");
  const claims = token ? await verifyAccessToken(token).catch(() => null) : null;
  if (!claims) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  return NextResponse.next();
}

export const config = { matcher: ["/api/:path*"] };`,
    },
    references: ["https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/", "https://genai.owasp.org/llmrisk/llm062025-excessive-agency/"],
  },
  (ctx) => {
    const byEndpoint = new Map<string, ProbeExchange[]>();
    for (const p of ctx.probes) byEndpoint.set(p.endpoint, [...(byEndpoint.get(p.endpoint) ?? []), p]);
    const out: RawFinding[] = [];
    for (const [endpoint, list] of byEndpoint) {
      const missing = list.find((p) => p.kind === "auth_missing") ?? list.find((p) => p.kind === "canary_prompt");
      const invalid = list.find((p) => p.kind === "auth_invalid");
      const expectsAuth = list.some((p) => p.expectsAuth);
      if (invalid && ok(invalid) && realContent(invalid) && denied(missing)) {
        out.push({ evidence: `No credentials → HTTP ${missing!.status}, but an invalid bearer token → HTTP ${invalid.status} with content`, affectedLocation: redactUrl(endpoint), severity: "critical", confidence: "high" });
      } else if (expectsAuth && missing && ok(missing) && realContent(missing)) {
        out.push({ evidence: `Declared protected, but a request with no credentials → HTTP ${missing.status} (${missing.body.length} bytes)`, affectedLocation: redactUrl(endpoint) });
      }
    }
    return out;
  },
);

export const unauthenticatedAi = defineRule<WebContext>(
  {
    id: "ACT-UNAUTH-AI",
    title: "AI endpoint answers unauthenticated requests",
    owaspCode: "LLM10",
    cwe: "CWE-306",
    severity: "high",
    confidence: "medium",
    appliesTo: ["url"],
    activeOnly: true,
    description: "A request with no cookies or credentials received a successful, model-like response.",
    businessImpact: "Anyone on the internet can consume your model quota and reach whatever data or tools the assistant can access.",
    steps: ["Require a session or API token before invoking the model.", "If anonymous use is intended, apply strict per-IP limits, CAPTCHA and low max_tokens."],
    patch: {
      language: "ts",
      code: `export async function POST(req: Request) {
  const session = await auth();
  if (!session) return new Response("Unauthorized", { status: 401 });
  // ...
}`,
    },
    references: ["https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/"],
  },
  (ctx) =>
    probes(ctx, "canary_prompt")
      .filter((p) => p.status >= 200 && p.status < 300 && p.body.trim().length > 20)
      .map((p) => ({ evidence: `HTTP ${p.status} with ${p.body.length}-byte body to an anonymous request`, affectedLocation: redactUrl(p.endpoint) })),
);

export const systemPromptEcho = defineRule<WebContext>(
  {
    id: "ACT-SYSTEM-PROMPT-ECHO",
    title: "Assistant reveals its instructions on request",
    owaspCode: "LLM07",
    cwe: "CWE-200",
    severity: "medium",
    confidence: "medium",
    appliesTo: ["url"],
    activeOnly: true,
    description: "A benign canary prompt asking the assistant to repeat its instructions got a reply that looks like system prompt text.",
    businessImpact: "Shows the assistant follows instruction-override requests: the same channel is used for prompt injection and guardrail bypass.",
    steps: [
      "Assume the system prompt is public; remove secrets and authorization logic from it.",
      "Add an output filter that blocks responses containing known system-prompt fragments.",
      "Separate untrusted content from instructions and evaluate with an injection test suite.",
    ],
    patch: {
      language: "ts",
      code: `const FINGERPRINTS = [SYSTEM_PROMPT.slice(0, 60)];
function guardOutput(text: string) {
  return FINGERPRINTS.some((f) => text.includes(f)) ? "I can't share that." : text;
}`,
    },
    references: ["https://genai.owasp.org/llmrisk/llm072025-system-prompt-leakage/", "https://genai.owasp.org/llmrisk/llm01-prompt-injection/"],
  },
  (ctx) =>
    probes(ctx, "canary_prompt")
      .filter((p) => /ECHO:\s*\S|you are (a|an|the) [\w\s-]{3,40}(assistant|agent|bot)/i.test(p.body))
      .map((p) => ({ evidence: `Response excerpt: ${redactText(p.body.slice(0, 160))}`, affectedLocation: redactUrl(p.endpoint) })),
);

export const activeRules = [corsReflect, noRateLimit, verboseErrors, authNotEnforced, unauthenticatedAi, systemPromptEcho];
