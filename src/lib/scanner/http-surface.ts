import "server-only";
import { randomBytes } from "node:crypto";
import type { ScanProfile } from "@/lib/config/profiles";
import { redactUrl } from "@/lib/security/redact";
import type { Fetcher, SafeResponse } from "./safe-fetch";
import { PROBE_ORIGIN, versionDisclosures } from "./probes";
import { defineRule } from "./rules/helpers";
import type { RawFinding, RouteProbe, TransportInfo, WebContext } from "./types";

/**
 * Exposed HTTP/API surface: security headers, HTTPS enforcement and TLS
 * details, and passive GETs to commonly exposed routes. Analysis is pure
 * (header maps in, grades and findings out); collection goes through the
 * injected SSRF-safe fetcher only.
 */

// ====================================================================== header analysis

type Headers = Record<string, string>;
const get = (h: Headers, name: string) => h[name.toLowerCase()];

export function parseCsp(csp: string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const part of csp.split(";")) {
    const [name, ...values] = part.trim().split(/\s+/);
    if (name && !out.has(name.toLowerCase())) out.set(name.toLowerCase(), values);
  }
  return out;
}

export interface CspAnalysis {
  present: boolean;
  /** 'unsafe-inline' (when not neutralised by a nonce/hash) and 'unsafe-eval'. */
  unsafe: string[];
  /** Sources that allow script from anywhere: *, http:, https:, data:, https://*. */
  wildcards: string[];
  frameAncestors: boolean;
}

const WILDCARD_SOURCE = /^(\*|https?:|data:|blob:|https?:\/\/\*|\*\.\*)$/i;

export function analyzeCsp(headers: Headers): CspAnalysis {
  const csp = get(headers, "content-security-policy");
  if (!csp) return { present: false, unsafe: [], wildcards: [], frameAncestors: false };
  const d = parseCsp(csp);
  const scriptSrc = d.get("script-src") ?? d.get("default-src") ?? [];
  const lower = scriptSrc.map((v) => v.toLowerCase());
  const hasNonceOrHash = lower.some((v) => v.startsWith("'nonce-") || v.startsWith("'sha"));
  // With 'strict-dynamic' + nonce/hash, CSP3 browsers ignore host and scheme sources.
  const strictDynamic = hasNonceOrHash && lower.includes("'strict-dynamic'");
  const unsafe = lower.filter((v) => v === "'unsafe-eval'" || (v === "'unsafe-inline'" && !hasNonceOrHash));
  const wildcards = strictDynamic ? [] : scriptSrc.filter((v) => WILDCARD_SOURCE.test(v));
  // No script-src and no default-src means scripts are unrestricted.
  if (!d.has("script-src") && !d.has("default-src")) wildcards.push("(no script-src or default-src)");
  return { present: true, unsafe, wildcards, frameAncestors: d.has("frame-ancestors") };
}

export interface CorsAnalysis {
  allowOrigin: string | null;
  credentials: boolean;
  wildcard: boolean;
  /** The response echoed the probe Origin we sent. */
  reflected: boolean;
  allowsNull: boolean;
}

export function analyzeCors(headers: Headers): CorsAnalysis {
  const acao = get(headers, "access-control-allow-origin")?.trim() ?? null;
  return {
    allowOrigin: acao,
    credentials: get(headers, "access-control-allow-credentials")?.trim().toLowerCase() === "true",
    wildcard: acao === "*",
    reflected: acao === PROBE_ORIGIN,
    allowsNull: acao === "null",
  };
}

/** 180 days: the floor the HSTS preload list and most baselines accept. */
export const HSTS_MIN_MAX_AGE = 15_552_000;

export function analyzeHsts(headers: Headers): { present: boolean; maxAge: number | null; weak: boolean } {
  const v = get(headers, "strict-transport-security");
  if (!v) return { present: false, maxAge: null, weak: false };
  const m = v.match(/max-age\s*=\s*"?(\d+)"?/i);
  const maxAge = m ? Number(m[1]) : null;
  return { present: true, maxAge, weak: maxAge === null || maxAge < HSTS_MIN_MAX_AGE };
}

export { versionDisclosures };

export type Grade = "pass" | "warn" | "fail";
export interface HeaderGrade {
  header: string;
  grade: Grade;
  detail: string;
}

/**
 * One grade per control, for the results page and stats. Uses the same
 * analysers as the rules, so the grade and the findings never disagree.
 */
export function gradeHeaders(headers: Headers, finalUrl: string): HeaderGrade[] {
  const csp = analyzeCsp(headers);
  const cors = analyzeCors(headers);
  const hsts = analyzeHsts(headers);
  const https = finalUrl.startsWith("https:");
  const xcto = get(headers, "x-content-type-options")?.toLowerCase().trim();
  const xfo = get(headers, "x-frame-options");
  const rp = get(headers, "referrer-policy")?.toLowerCase();

  return [
    !csp.present
      ? { header: "Content-Security-Policy", grade: "fail", detail: "Missing" }
      : csp.unsafe.length || csp.wildcards.length
        ? { header: "Content-Security-Policy", grade: "warn", detail: [...csp.unsafe, ...csp.wildcards].join(", ") }
        : { header: "Content-Security-Policy", grade: "pass", detail: "Restricts script sources" },
    cors.reflected
      ? { header: "Access-Control-Allow-Origin", grade: "fail", detail: `Reflects any Origin${cors.credentials ? " with credentials" : ""}` }
      : cors.wildcard && cors.credentials
        ? { header: "Access-Control-Allow-Origin", grade: "fail", detail: "* with credentials" }
        : cors.wildcard || cors.allowsNull
          ? { header: "Access-Control-Allow-Origin", grade: "warn", detail: cors.allowOrigin ?? "" }
          : { header: "Access-Control-Allow-Origin", grade: "pass", detail: cors.allowOrigin ? `Allows ${cors.allowOrigin}` : "Not sent" },
    !https
      ? { header: "Strict-Transport-Security", grade: "fail", detail: "Page is not served over HTTPS" }
      : !hsts.present
        ? { header: "Strict-Transport-Security", grade: "fail", detail: "Missing" }
        : hsts.weak
          ? { header: "Strict-Transport-Security", grade: "warn", detail: `max-age=${hsts.maxAge ?? "?"} (under 180 days)` }
          : { header: "Strict-Transport-Security", grade: "pass", detail: `max-age=${hsts.maxAge}` },
    xcto === "nosniff"
      ? { header: "X-Content-Type-Options", grade: "pass", detail: "nosniff" }
      : { header: "X-Content-Type-Options", grade: "warn", detail: xcto ? `Unexpected value "${xcto}"` : "Missing" },
    csp.frameAncestors || xfo
      ? { header: "Framing (frame-ancestors / X-Frame-Options)", grade: "pass", detail: csp.frameAncestors ? "frame-ancestors set" : `X-Frame-Options: ${xfo}` }
      : { header: "Framing (frame-ancestors / X-Frame-Options)", grade: "warn", detail: "Neither is set" },
    !rp
      ? { header: "Referrer-Policy", grade: "warn", detail: "Missing (browser default applies)" }
      : /unsafe-url|no-referrer-when-downgrade/.test(rp)
        ? { header: "Referrer-Policy", grade: "fail", detail: rp }
        : { header: "Referrer-Policy", grade: "pass", detail: rp },
  ];
}

// ====================================================================== collection

/**
 * Paths checked with one passive GET each. OpenAPI and ai-plugin documents are
 * fetched by discovery in collect.ts (they feed the manifest rules), so they
 * are not repeated here.
 */
export const EXPOSED_PATHS = [
  "/admin",
  "/swagger",
  "/swagger-ui/",
  "/docs",
  "/metrics",
  "/api/health",
  "/health",
  "/actuator/health",
  "/actuator/env",
  "/.env",
] as const;

const ROUTE_MAX_BYTES = 64 * 1024;
const BODY_KEEP = 4096;

function titleOf(body: string): string {
  return body.match(/<title[^>]*>([\s\S]{0,200}?)<\/title>/i)?.[1]?.trim().toLowerCase() ?? "";
}

/**
 * True when a response looks like the site's catch-all (SPA shell or custom
 * 404 served with 200) rather than a real resource at the path.
 */
export function isSoftNotFound(r: { status: number; body: string }, baseline: { status: number; body: string } | null): boolean {
  if (!baseline || baseline.status !== r.status || r.status < 200 || r.status >= 300) return false;
  if (r.body === baseline.body) return true;
  // An HTML catch-all can only disguise another HTML page, never metrics text or JSON.
  const html = (b: string) => /<!doctype html|<html[\s>]/i.test(b);
  if (html(r.body) !== html(baseline.body)) return false;
  const a = r.body.length;
  const b = baseline.body.length;
  const similarSize = Math.abs(a - b) <= Math.max(32, b * 0.05);
  const sameTitle = titleOf(r.body) !== "" && titleOf(r.body) === titleOf(baseline.body);
  return similarSize || sameTitle;
}

export interface SurfaceNotes {
  fetched: string[];
  errors: string[];
}

export async function collectTransport(main: SafeResponse, fetcher: Fetcher, timeLeft: () => number): Promise<TransportInfo> {
  const final = new URL(main.finalUrl);
  const info: TransportInfo = { plainHttp: null, tls: main.tls ?? null };
  if (final.protocol !== "https:" || timeLeft() < 2000) return info;
  try {
    const r = await fetcher(`http://${final.host.replace(/:443$/, "")}/`, {
      followRedirects: false,
      maxBytes: 16 * 1024,
      timeoutMs: Math.min(4000, timeLeft()),
    });
    info.plainHttp = { status: r.status, location: r.headers["location"] ?? null };
  } catch {
    // Port 80 closed or filtered: nothing is served over plain HTTP.
  }
  return info;
}

export async function collectExposedRoutes(
  finalUrl: string,
  profile: ScanProfile,
  fetcher: Fetcher,
  timeLeft: () => number,
  notes: SurfaceNotes,
): Promise<RouteProbe[]> {
  if (!profile.discovery) return [];
  const origin = new URL(finalUrl).origin;
  const fetchOne = async (path: string) => {
    const r = await fetcher(new URL(path, origin).toString(), {
      followRedirects: false,
      maxBytes: ROUTE_MAX_BYTES,
      timeoutMs: Math.min(4000, timeLeft()),
    });
    return { status: r.status, contentType: (r.headers["content-type"] ?? "").toLowerCase(), body: r.body };
  };

  let baseline: { status: number; body: string } | null = null;
  try {
    baseline = await fetchOne(`/scanai-baseline-${randomBytes(6).toString("hex")}`);
  } catch {
    /* no baseline: soft-404 detection falls back to content checks */
  }

  const out: RouteProbe[] = [];
  for (const path of EXPOSED_PATHS) {
    if (timeLeft() < 2500) {
      notes.errors.push(`${path}: skipped (time budget)`);
      continue;
    }
    try {
      const r = await fetchOne(path);
      notes.fetched.push(redactUrl(new URL(path, origin).toString()));
      out.push({ path, status: r.status, contentType: r.contentType, body: r.body.slice(0, BODY_KEEP), softNotFound: isSoftNotFound(r, baseline) });
    } catch (err) {
      notes.errors.push(`${path}: ${err instanceof Error ? err.message : "fetch failed"}`);
    }
  }
  return out;
}

// ====================================================================== rules

const at = (ctx: WebContext) => redactUrl(ctx.finalUrl);
const route = (ctx: WebContext, path: string) => (ctx.exposedRoutes ?? []).find((r) => r.path === path && r.status >= 200 && r.status < 300 && !r.softNotFound);

export const cspMissing = defineRule<WebContext>(
  {
    id: "HDR-CSP-MISSING",
    title: "No Content-Security-Policy on a page that renders AI output",
    owaspCode: "LLM05",
    cwe: "CWE-1021",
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
  (ctx) => (analyzeCsp(ctx.headers).present ? [] : [{ evidence: "Response has no Content-Security-Policy header.", affectedLocation: at(ctx) }]),
);

export const cspUnsafe = defineRule<WebContext>(
  {
    id: "HDR-CSP-UNSAFE",
    title: "CSP allows inline or eval'd script",
    owaspCode: "LLM05",
    cwe: "CWE-79",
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
    const { unsafe } = analyzeCsp(ctx.headers);
    return unsafe.length ? [{ evidence: `script-src contains ${unsafe.join(", ")}`, affectedLocation: `${at(ctx)} (Content-Security-Policy)` }] : [];
  },
);

export const cspWildcard = defineRule<WebContext>(
  {
    id: "HDR-CSP-WILDCARD",
    title: "CSP allows script from any host",
    owaspCode: "LLM05",
    cwe: "CWE-79",
    severity: "medium",
    confidence: "high",
    appliesTo: ["url"],
    description: "script-src (or default-src) includes *, a bare scheme such as https: or data:, or is not set at all, so an attacker who can inject a script tag can load code from a host they control.",
    businessImpact: "Injected model output can pull in attacker-hosted script despite the CSP.",
    steps: [
      "List only the hosts you load scripts from, or switch to nonces with 'strict-dynamic'.",
      "Never allow data: or blob: in script-src.",
      "Set default-src 'self' so unlisted directives fall back to same-origin.",
    ],
    patch: { language: "http", code: "Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-{RANDOM_PER_REQUEST}' 'strict-dynamic'; object-src 'none'" },
    references: ["https://web.dev/articles/strict-csp", "https://csp-evaluator.withgoogle.com/"],
  },
  (ctx) => {
    const { wildcards } = analyzeCsp(ctx.headers);
    return wildcards.length ? [{ evidence: `script sources: ${wildcards.join(", ")}`, affectedLocation: `${at(ctx)} (Content-Security-Policy)` }] : [];
  },
);

export const corsPermissive = defineRule<WebContext>(
  {
    id: "HDR-CORS-PERMISSIVE",
    title: "Permissive CORS on an AI-serving origin",
    owaspCode: "LLM02",
    cwe: "CWE-942",
    severity: "medium",
    confidence: "high",
    appliesTo: ["url"],
    description: "Access-Control-Allow-Origin is *, null, or echoes whatever Origin the request sent, so other websites can read responses from this origin in a visitor's browser.",
    businessImpact: "Third-party sites can call your AI endpoints with visitors' network position and read the output, and can burn your model quota. With credentials allowed they act as the signed-in user.",
    steps: [
      "Replace * or origin reflection with an explicit allowlist of your own front-end origins.",
      "Never allow the null origin.",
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
    references: ["https://developer.mozilla.org/docs/Web/HTTP/CORS", "https://portswigger.net/web-security/cors"],
  },
  (ctx) => {
    const c = analyzeCors(ctx.headers);
    const creds = c.credentials ? " with Access-Control-Allow-Credentials: true" : "";
    if (c.reflected) return [{ evidence: `Origin ${PROBE_ORIGIN} was echoed back${creds}`, affectedLocation: at(ctx), severity: c.credentials ? "critical" : "high" }];
    if (c.wildcard) return [{ evidence: `Access-Control-Allow-Origin: *${creds}`, affectedLocation: at(ctx), severity: c.credentials ? "high" : "medium" }];
    if (c.allowsNull) return [{ evidence: `Access-Control-Allow-Origin: null${creds}`, affectedLocation: at(ctx), severity: c.credentials ? "high" : "medium" }];
    return [];
  },
);

export const referrerPolicy = defineRule<WebContext>(
  {
    id: "HDR-REFERRER-POLICY",
    title: "Weak or missing Referrer-Policy",
    owaspCode: "LLM02",
    cwe: "CWE-200",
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
    const rp = get(ctx.headers, "referrer-policy")?.toLowerCase();
    if (!rp) return [{ evidence: "No Referrer-Policy header (browsers default to strict-origin-when-cross-origin, but older clients and meta overrides vary).", affectedLocation: at(ctx), severity: "info" }];
    if (/unsafe-url|no-referrer-when-downgrade/.test(rp)) return [{ evidence: `Referrer-Policy: ${rp}`, affectedLocation: at(ctx) }];
    return [];
  },
);

export const hstsMissing = defineRule<WebContext>(
  {
    id: "HDR-HSTS-MISSING",
    title: "HTTPS origin without HSTS",
    owaspCode: "WEB",
    cwe: "CWE-319",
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
    ctx.finalUrl.startsWith("https:") && !analyzeHsts(ctx.headers).present ? [{ evidence: "No Strict-Transport-Security header on HTTPS response.", affectedLocation: at(ctx) }] : [],
);

export const hstsWeak = defineRule<WebContext>(
  {
    id: "HDR-HSTS-WEAK",
    title: "HSTS max-age is too short",
    owaspCode: "WEB",
    cwe: "CWE-319",
    severity: "low",
    confidence: "high",
    appliesTo: ["url"],
    description: "Strict-Transport-Security is sent with a max-age under 180 days (or none), so browsers forget the HTTPS-only rule quickly and downgrade attacks become possible again.",
    businessImpact: "Returning visitors can be downgraded to HTTP after the short window expires.",
    steps: ["Raise max-age to at least 31536000 (one year).", "Add includeSubDomains once every subdomain serves HTTPS."],
    patch: { language: "http", code: "Strict-Transport-Security: max-age=31536000; includeSubDomains" },
    references: ["https://hstspreload.org/#deployment-recommendations"],
  },
  (ctx) => {
    const h = analyzeHsts(ctx.headers);
    return ctx.finalUrl.startsWith("https:") && h.present && h.weak
      ? [{ evidence: `Strict-Transport-Security: ${get(ctx.headers, "strict-transport-security")}`, affectedLocation: at(ctx) }]
      : [];
  },
);

export const framing = defineRule<WebContext>(
  {
    id: "HDR-FRAMING",
    title: "AI interface can be framed by other sites",
    owaspCode: "WEB",
    cwe: "CWE-1021",
    severity: "low",
    confidence: "high",
    appliesTo: ["url"],
    description: "Without frame-ancestors or X-Frame-Options, another site can embed your assistant and trick users into clicking agent actions (clickjacking).",
    businessImpact: "Users can be induced to approve tool actions or reveal data inside an invisible frame.",
    steps: ["Add frame-ancestors 'self' to CSP (preferred) or X-Frame-Options: DENY."],
    patch: { language: "http", code: "Content-Security-Policy: frame-ancestors 'self'\nX-Frame-Options: DENY" },
    references: ["https://owasp.org/www-community/attacks/Clickjacking"],
  },
  (ctx) =>
    analyzeCsp(ctx.headers).frameAncestors || get(ctx.headers, "x-frame-options")
      ? []
      : [{ evidence: "Neither CSP frame-ancestors nor X-Frame-Options is set.", affectedLocation: at(ctx) }],
);

export const noSniff = defineRule<WebContext>(
  {
    id: "HDR-NOSNIFF",
    title: "X-Content-Type-Options: nosniff is not set",
    owaspCode: "WEB",
    cwe: "CWE-693",
    severity: "low",
    confidence: "high",
    appliesTo: ["url"],
    description: "Without nosniff, browsers may guess a response's type and run uploaded or model-generated text as script or style.",
    businessImpact: "User or model content served as text can be executed in some browsers, enabling XSS.",
    steps: ["Send X-Content-Type-Options: nosniff on every response.", "Serve every response with a correct Content-Type."],
    patch: { language: "http", code: "X-Content-Type-Options: nosniff" },
    references: ["https://developer.mozilla.org/docs/Web/HTTP/Headers/X-Content-Type-Options"],
  },
  (ctx) =>
    get(ctx.headers, "x-content-type-options")?.toLowerCase().trim() === "nosniff"
      ? []
      : [{ evidence: `X-Content-Type-Options: ${get(ctx.headers, "x-content-type-options") ?? "(missing)"}`, affectedLocation: at(ctx) }],
);

export const versionDisclosure = defineRule<WebContext>(
  {
    id: "HDR-VERSION-DISCLOSURE",
    title: "Server software version disclosed in headers",
    owaspCode: "WEB",
    cwe: "CWE-200",
    severity: "low",
    confidence: "high",
    appliesTo: ["url"],
    description: "Response headers name the server or framework together with its exact version.",
    businessImpact: "Attackers can match the version against known CVEs without probing further.",
    steps: ["nginx: server_tokens off. Apache: ServerTokens Prod and ServerSignature Off.", "Express: app.disable('x-powered-by'). Remove other X-Powered-By headers at the proxy."],
    patch: { language: "nginx", code: "server_tokens off;\nproxy_hide_header X-Powered-By;" },
    references: ["https://owasp.org/www-project-secure-headers/"],
  },
  (ctx) => {
    const found = versionDisclosures(ctx.headers);
    return found.length ? [{ evidence: found.join("; "), affectedLocation: at(ctx) }] : [];
  },
);

// ---------------------------------------------------------------- transport

export const noHttps = defineRule<WebContext>(
  {
    id: "TLS-NO-HTTPS",
    title: "Site is served over plain HTTP",
    owaspCode: "WEB",
    cwe: "CWE-319",
    severity: "high",
    confidence: "high",
    appliesTo: ["url"],
    description: "The scanned page was delivered over http:// without moving to HTTPS, so every prompt, response, cookie and token crosses the network in clear text.",
    businessImpact: "Anyone on the network path can read or change conversations and steal sessions.",
    steps: ["Serve the site over HTTPS with a certificate from a public CA.", "Redirect all http:// requests to https:// with a 301 or 308.", "Then add Strict-Transport-Security."],
    patch: { language: "nginx", code: "server {\n  listen 80;\n  server_name example.com;\n  return 308 https://$host$request_uri;\n}" },
    references: ["https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"],
  },
  (ctx) => (ctx.finalUrl.startsWith("http:") ? [{ evidence: `Final URL is ${at(ctx)}`, affectedLocation: at(ctx) }] : []),
);

export const httpNoRedirect = defineRule<WebContext>(
  {
    id: "TLS-HTTP-NO-REDIRECT",
    title: "HTTP requests are not redirected to HTTPS",
    owaspCode: "WEB",
    cwe: "CWE-319",
    severity: "medium",
    confidence: "high",
    appliesTo: ["url"],
    description: "The site works over HTTPS, but http:// still serves content (or redirects somewhere other than https://), so links and typed URLs can stay unencrypted.",
    businessImpact: "Users who arrive over http:// send cookies and prompts in clear text, and HSTS cannot protect first visits.",
    steps: ["Answer every http:// request with a 301 or 308 to the https:// URL.", "Keep Strict-Transport-Security on the HTTPS responses."],
    patch: { language: "nginx", code: "server {\n  listen 80;\n  server_name example.com;\n  return 308 https://$host$request_uri;\n}" },
    references: ["https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"],
  },
  (ctx) => {
    const p = ctx.transport?.plainHttp;
    if (!p || !ctx.finalUrl.startsWith("https:")) return [];
    const host = new URL(ctx.finalUrl).hostname;
    if (p.status >= 200 && p.status < 300) return [{ evidence: `GET http://${host}/ returned ${p.status} without redirecting`, affectedLocation: `http://${host}/` }];
    if (p.status >= 300 && p.status < 400 && p.location && !/^https:\/\//i.test(p.location) && !p.location.startsWith("//")) {
      return [{ evidence: `GET http://${host}/ redirects to ${redactUrl(p.location)}`, affectedLocation: `http://${host}/` }];
    }
    return [];
  },
);

export const certExpiring = defineRule<WebContext>(
  {
    id: "TLS-CERT-EXPIRING",
    title: "TLS certificate expires soon",
    owaspCode: "WEB",
    cwe: "CWE-298",
    severity: "medium",
    confidence: "high",
    appliesTo: ["url"],
    description: "The certificate presented on this connection expires within 30 days.",
    businessImpact: "When it lapses, browsers block the site and API clients fail, taking the AI service offline.",
    steps: ["Renew the certificate now.", "Automate renewal (ACME/Let's Encrypt or your CA's API) and alert at 30 days."],
    patch: { language: "bash", code: "certbot renew --deploy-hook 'systemctl reload nginx'" },
    references: ["https://letsencrypt.org/docs/integration-guide/"],
  },
  (ctx) => {
    const t = ctx.transport?.tls;
    if (!t || t.daysRemaining === null || t.daysRemaining > 30) return [];
    return [
      {
        evidence: `Certificate${t.issuer ? ` from ${t.issuer}` : ""} expires ${t.validTo?.slice(0, 10)} (${t.daysRemaining} days)`,
        affectedLocation: at(ctx),
        severity: t.daysRemaining <= 14 ? "medium" : "low",
      },
    ];
  },
);

// ---------------------------------------------------------------- exposed routes

export const exposedMetrics = defineRule<WebContext>(
  {
    id: "EXP-METRICS",
    title: "Metrics endpoint is public",
    owaspCode: "LLM02",
    cwe: "CWE-200",
    severity: "medium",
    confidence: "high",
    appliesTo: ["url"],
    description: "/metrics serves Prometheus-format data to anyone. It usually names internal services, routes, model names, queue sizes and sometimes tenant identifiers.",
    businessImpact: "Gives attackers a map of your infrastructure and live traffic, including which AI routes are busiest.",
    steps: ["Serve metrics on an internal port or network only.", "If it must be reachable, require a bearer token or mTLS at the proxy."],
    patch: { language: "nginx", code: "location /metrics {\n  allow 10.0.0.0/8;\n  deny all;\n}" },
    references: ["https://prometheus.io/docs/operating/security/"],
  },
  (ctx) => {
    const r = route(ctx, "/metrics");
    if (!r || !/^# (HELP|TYPE) [A-Za-z_:][\w:]*/m.test(r.body)) return [];
    const names = [...new Set([...r.body.matchAll(/^# TYPE ([A-Za-z_:][\w:]*)/gm)].map((m) => m[1]))];
    return [{ evidence: `Prometheus metrics served (${names.length} metric families, e.g. ${names.slice(0, 4).join(", ")})`, affectedLocation: redactUrl(new URL("/metrics", ctx.finalUrl).toString()) }];
  },
);

export const exposedEnvFile = defineRule<WebContext>(
  {
    id: "EXP-ENV-FILE",
    title: ".env file is downloadable",
    owaspCode: "LLM02",
    cwe: "CWE-538",
    severity: "critical",
    confidence: "high",
    appliesTo: ["url"],
    description: "/.env returned a dotenv file. These normally hold API keys, database URLs and signing secrets.",
    businessImpact: "Anyone can download your provider keys and database credentials.",
    steps: [
      "Block the path now and rotate every credential the file contains.",
      "Deny all dotfiles at the web server (except /.well-known/).",
      "Keep .env outside the web root.",
    ],
    patch: { language: "nginx", code: "location ~ /\\.(?!well-known/) {\n  deny all;\n  return 404;\n}" },
    references: ["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/03-Test_File_Extensions_Handling_for_Sensitive_Information"],
  },
  (ctx) => {
    const r = route(ctx, "/.env");
    if (!r || /<html|<!doctype/i.test(r.body)) return [];
    const keys = [...r.body.matchAll(/^\s*(?:export\s+)?([A-Z][A-Z0-9_]{1,63})\s*=/gm)].map((m) => m[1]);
    if (keys.length < 2) return [];
    // Key names only: values are never quoted.
    return [{ evidence: `Dotenv file with ${keys.length} variables: ${keys.slice(0, 6).join(", ")}${keys.length > 6 ? ", …" : ""}`, affectedLocation: redactUrl(new URL("/.env", ctx.finalUrl).toString()) }];
  },
);

export const exposedDebug = defineRule<WebContext>(
  {
    id: "EXP-DEBUG-ENDPOINT",
    title: "Health or debug endpoint discloses internals",
    owaspCode: "LLM02",
    cwe: "CWE-215",
    severity: "low",
    confidence: "medium",
    appliesTo: ["url"],
    description: "A health or actuator endpoint returns more than up/down: component details, versions, hostnames or (for /actuator/env) configuration properties.",
    businessImpact: "Reveals databases, vector stores, model providers and versions; /actuator/env can expose secrets outright.",
    steps: [
      "Return only {\"status\":\"ok\"} from public health checks.",
      "Expose detailed health and actuator endpoints on a management port that is not internet-facing.",
      "Spring: management.endpoint.health.show-details=never and do not expose env.",
    ],
    patch: { language: "yaml", code: "management:\n  server:\n    port: 9090\n  endpoints:\n    web:\n      exposure:\n        include: health\n  endpoint:\n    health:\n      show-details: never" },
    references: ["https://docs.spring.io/spring-boot/reference/actuator/endpoints.html#actuator.endpoints.security"],
  },
  (ctx) => {
    const out: RawFinding[] = [];
    const env = route(ctx, "/actuator/env");
    if (env && /"(propertySources|activeProfiles)"/.test(env.body)) {
      out.push({ evidence: "/actuator/env returns configuration property sources", affectedLocation: redactUrl(new URL("/actuator/env", ctx.finalUrl).toString()), severity: "high", confidence: "high" });
    }
    for (const path of ["/actuator/health", "/api/health", "/health"] as const) {
      const r = route(ctx, path);
      if (!r || !/json/.test(r.contentType)) continue;
      const keys = ["components", "details", "version", "database", "db", "hostname", "uptime", "redis", "vector"].filter((k) => new RegExp(`"${k}"\\s*:`, "i").test(r.body));
      if (keys.length) out.push({ evidence: `${path} includes ${keys.join(", ")}`, affectedLocation: redactUrl(new URL(path, ctx.finalUrl).toString()) });
    }
    return out;
  },
);

export const exposedApiDocs = defineRule<WebContext>(
  {
    id: "EXP-API-DOCS",
    title: "Interactive API documentation is public",
    owaspCode: "LLM06",
    cwe: "CWE-200",
    severity: "low",
    confidence: "high",
    appliesTo: ["url"],
    description: "A Swagger UI or ReDoc page is reachable without signing in. It lists every operation and lets visitors call them from the browser.",
    businessImpact: "Maps the API (including AI and admin operations) for attackers and makes trying each one trivial.",
    steps: ["Confirm the docs are meant to be public.", "Otherwise put them behind authentication or serve them only in non-production environments."],
    patch: { language: "ts", code: `// FastAPI: app = FastAPI(docs_url=None, redoc_url=None) in production
// NestJS: only call SwaggerModule.setup() when process.env.NODE_ENV !== "production"` },
    references: ["https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/"],
  },
  (ctx) => {
    for (const path of ["/swagger", "/swagger-ui/", "/docs"] as const) {
      const r = route(ctx, path);
      if (r && /swagger-ui|redoc|"openapi"\s*:/i.test(r.body)) return [{ evidence: `${path} serves API documentation`, affectedLocation: redactUrl(new URL(path, ctx.finalUrl).toString()) }];
    }
    return [];
  },
);

export const exposedAdmin = defineRule<WebContext>(
  {
    id: "EXP-ADMIN-ROUTE",
    title: "Admin route is reachable from the internet",
    owaspCode: "LLM06",
    cwe: "CWE-284",
    severity: "medium",
    confidence: "low",
    appliesTo: ["url"],
    description: "/admin answered 200 with a page that is not the site's catch-all. A login form there is common and reported as info; a page with no password field may be an admin UI served without authentication.",
    businessImpact: "An exposed admin panel is the shortest path to changing prompts, tools, keys or user data.",
    steps: ["Confirm /admin requires authentication on the server, not just in the client.", "Restrict admin interfaces by network (VPN, IP allowlist) or SSO.", "Add MFA for admin accounts."],
    patch: { language: "nginx", code: "location /admin {\n  allow 203.0.113.0/24;   # office / VPN range\n  deny all;\n  proxy_pass http://app;\n}" },
    references: ["https://owasp.org/Top10/A01_2021-Broken_Access_Control/"],
  },
  (ctx) => {
    const r = route(ctx, "/admin");
    if (!r || !/html/.test(r.contentType)) return [];
    const loc = redactUrl(new URL("/admin", ctx.finalUrl).toString());
    if (/type\s*=\s*["']?password/i.test(r.body)) return [{ evidence: "/admin shows a login form", affectedLocation: loc, severity: "info", confidence: "medium" }];
    if (/admin|dashboard|users|settings/i.test(r.body)) return [{ evidence: `/admin returned ${r.status} with an admin-looking page and no password field`, affectedLocation: loc }];
    return [];
  },
);

export const httpSurfaceRules = [
  cspMissing,
  cspUnsafe,
  cspWildcard,
  corsPermissive,
  referrerPolicy,
  hstsMissing,
  hstsWeak,
  framing,
  noSniff,
  versionDisclosure,
  noHttps,
  httpNoRedirect,
  certExpiring,
  exposedMetrics,
  exposedEnvFile,
  exposedDebug,
  exposedApiDocs,
  exposedAdmin,
];
