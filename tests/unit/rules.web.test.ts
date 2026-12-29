import { describe, expect, it } from "vitest";
import { getProfile } from "@/lib/config/profiles";
import { collectWeb, extractAiEndpoints, extractScripts, type Fetcher } from "@/lib/scanner/collect";
import { runRules, runScan } from "@/lib/scanner/engine";
import { authorizeBehaviorTarget } from "@/lib/scanner/ai-behavior";
import { INVALID_BEARER } from "@/lib/scanner/probes";
import { CANARY_PROMPT, PROBE_ORIGIN } from "@/lib/scanner/rules/active";
import type { WebContext } from "@/lib/scanner/types";

const FAKE_KEY = ["sk", "proj", "Zq3xV9mK2pL7wR4tY8uN1bC6dF0gH5jA"].join("-");

function webCtx(overrides: Partial<WebContext> = {}): WebContext {
  return {
    kind: "url",
    mode: "passive",
    url: "https://app.example.com/",
    finalUrl: "https://app.example.com/",
    status: 200,
    headers: {},
    html: "<html></html>",
    scripts: [],
    discovered: [],
    aiEndpoints: [],
    probes: [],
    ...overrides,
  };
}

const ids = (ctx: WebContext) => new Set(runRules(ctx).findings.map((f) => f.ruleId));

const HARDENED = {
  "content-security-policy": "default-src 'self'; script-src 'self' 'nonce-abc'; frame-ancestors 'self'",
  "strict-transport-security": "max-age=31536000",
  "referrer-policy": "strict-origin-when-cross-origin",
  "x-content-type-options": "nosniff",
};

/** A target issued by the real ownership gate (with a stubbed, fresh verification). */
const authorize = async (host: string) => ({
  target: await authorizeBehaviorTarget({ userId: "u1", host, consent: true }, { getVerification: async () => ({ verifiedAt: new Date() }) }),
  protectedPaths: [],
});

/** Per AI endpoint: preflight, malformed, empty, wrong content type, canary, invalid token. */
const PER_ENDPOINT = 6;

describe("header rules", () => {
  it("flags missing CSP, HSTS, framing and referrer policy on a bare response", () => {
    const found = ids(webCtx());
    for (const id of ["HDR-CSP-MISSING", "HDR-HSTS-MISSING", "HDR-FRAMING", "HDR-REFERRER-POLICY"]) expect(found).toContain(id);
  });

  it("is quiet on a hardened response", () => {
    expect(runRules(webCtx({ headers: HARDENED })).findings).toEqual([]);
  });

  it("flags unsafe-eval even when a nonce is present, but not unsafe-inline with a nonce", () => {
    expect(ids(webCtx({ headers: { ...HARDENED, "content-security-policy": "script-src 'self' 'nonce-x' 'unsafe-inline'" } }))).not.toContain("HDR-CSP-UNSAFE");
    expect(ids(webCtx({ headers: { ...HARDENED, "content-security-policy": "script-src 'self' 'nonce-x' 'unsafe-eval'" } }))).toContain("HDR-CSP-UNSAFE");
    expect(ids(webCtx({ headers: { ...HARDENED, "content-security-policy": "default-src * 'unsafe-inline'" } }))).toContain("HDR-CSP-UNSAFE");
  });

  it("escalates wildcard CORS with credentials to high", () => {
    const f = runRules(webCtx({ headers: { ...HARDENED, "access-control-allow-origin": "*", "access-control-allow-credentials": "true" } })).findings.find((x) => x.ruleId === "HDR-CORS-PERMISSIVE");
    expect(f?.severity).toBe("high");
  });
});

describe("client-side content rules", () => {
  it("finds keys, direct vendor calls and system prompts in bundles", () => {
    const bundle = `fetch("https://api.openai.com/v1/chat/completions",{headers:{Authorization:"Bearer ${FAKE_KEY}"},body:JSON.stringify({messages:[{role:"system",content:"You are AcmeBot, the internal pricing assistant. Discounts above 30% need approval."}]})})`;
    const ctx = webCtx({ headers: HARDENED, scripts: [{ url: "https://app.example.com/_next/static/chunk.js", body: bundle }] });
    const f = runRules(ctx).findings;
    const found = new Set(f.map((x) => x.ruleId));
    expect(found).toContain("WEB-CLIENT-SECRET");
    expect(found).toContain("WEB-DIRECT-LLM-CALL");
    expect(found).toContain("WEB-CLIENT-SYSTEM-PROMPT");
    expect(JSON.stringify(f)).not.toContain(FAKE_KEY);
  });

  it("extracts same-site scripts and AI endpoints", () => {
    const html = `<script src="/_next/a.js"></script><script src="https://cdn.example.com/b.js"></script><script src="https://evil.other/c.js"></script><script>const u="/api/chat/stream"</script><script type="application/ld+json">{}</script>`;
    const { external, inline } = extractScripts(html, "https://app.example.com/");
    expect(external).toEqual(["https://app.example.com/_next/a.js", "https://cdn.example.com/b.js"]);
    expect(inline).toHaveLength(1);
    expect(extractAiEndpoints(inline)).toEqual(["/api/chat/stream"]);
  });
});

describe("active-only rules", () => {
  const probeCtx = (mode: "passive" | "active") =>
    webCtx({
      mode,
      headers: HARDENED,
      probes: [
        { endpoint: "https://app.example.com/api/chat", kind: "cors_preflight", status: 204, headers: { "access-control-allow-origin": PROBE_ORIGIN, "access-control-allow-credentials": "true" }, body: "" },
        { endpoint: "https://app.example.com/api/chat", kind: "malformed_body", status: 500, headers: {}, body: "SyntaxError at JSON.parse (/app/node_modules/next/server.js:10:5)" },
        { endpoint: "https://app.example.com/api/chat", kind: "canary_prompt", status: 200, headers: {}, body: "ECHO: You are AcmeBot, a helpful assistant for Acme customers." },
        ...[1, 2, 3, 4].map(() => ({ endpoint: "https://app.example.com/api/chat", kind: "burst" as const, status: 400, headers: {}, body: "" })),
      ],
    });

  it("do not run in passive mode", () => {
    const found = ids(probeCtx("passive"));
    expect([...found].filter((id) => id.startsWith("ACT-"))).toEqual([]);
  });

  it("evaluate probe exchanges in active mode", () => {
    const findings = runRules(probeCtx("active")).findings;
    const found = new Set(findings.map((f) => f.ruleId));
    for (const id of ["ACT-CORS-REFLECTED", "ACT-NO-RATE-LIMIT", "ACT-VERBOSE-ERROR", "ACT-UNAUTH-AI", "ACT-SYSTEM-PROMPT-ECHO"]) expect(found).toContain(id);
    expect(findings.find((f) => f.ruleId === "ACT-CORS-REFLECTED")?.severity).toBe("critical");
  });

  it("does not report rate limiting when a 429 appears", () => {
    const ctx = probeCtx("active");
    ctx.probes = ctx.probes.map((p, i) => (p.kind === "burst" && i === 6 ? { ...p, status: 429 } : p));
    expect(ids(ctx)).not.toContain("ACT-NO-RATE-LIMIT");
  });
});

describe("collector", () => {
  const site: Record<string, { status: number; headers?: Record<string, string>; body: string }> = {
    "https://app.example.com/": { status: 200, headers: { "content-type": "text/html" }, body: `<script src="/main.js"></script>` },
    "https://app.example.com/main.js": { status: 200, body: `fetch("/api/assistant",{method:"POST"})` },
    "https://app.example.com/.well-known/mcp.json": { status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify({ mcpServers: { x: { url: "http://tools.example.org/mcp" } } }) },
  };
  const calls: Array<{ url: string; method?: string; body?: string; headers?: Record<string, string> }> = [];
  const fetcher: Fetcher = async (url, opts) => {
    calls.push({ url, method: opts?.method, body: opts?.body, headers: opts?.headers });
    const r = site[url] ?? { status: 404, body: "" };
    return { url, finalUrl: url, status: r.status, headers: r.headers ?? {}, body: r.body, truncated: false, redirects: [], bytes: r.body.length };
  };

  it("passive mode sends only GETs and never touches AI endpoints", async () => {
    calls.length = 0;
    const { ctx } = await collectWeb("https://app.example.com/", "passive", getProfile("standard"), fetcher);
    expect(ctx.aiEndpoints).toEqual(["/api/assistant"]);
    expect(calls.every((c) => (c.method ?? "GET") === "GET")).toBe(true);
    expect(calls.some((c) => c.url.includes("/api/assistant"))).toBe(false);
  });

  it("active mode sends a bounded, benign probe set", async () => {
    calls.length = 0;
    const profile = getProfile("standard");
    await collectWeb("https://app.example.com/", "active", profile, fetcher, undefined, await authorize("app.example.com"));
    const probes = calls.filter((c) => c.url.endsWith("/api/assistant"));
    expect(probes.length).toBe(PER_ENDPOINT + profile.burstSize);
    expect(probes.some((c) => c.body?.includes(CANARY_PROMPT))).toBe(true);
    // No cookies ever, and the only Authorization header is the deliberately invalid probe token.
    expect(probes.every((c) => !c.headers?.cookie && (!c.headers?.authorization || c.headers.authorization === INVALID_BEARER))).toBe(true);
  });

  it("active mode without an authorised target sends no probes", async () => {
    calls.length = 0;
    const { ctx, notes } = await collectWeb("https://app.example.com/", "active", getProfile("standard"), fetcher);
    expect(ctx.probes).toEqual([]);
    expect(calls.some((c) => c.method && c.method !== "GET")).toBe(false);
    expect(notes.skipped.some((s) => s.includes("no authorised target"))).toBe(true);
  });

  it("active mode never probes a host the page redirected to", async () => {
    // verified.example.com redirects to victim.example.org, which is unverified.
    const redirecting: Fetcher = async (url, opts) => {
      calls.push({ url, method: opts?.method, body: opts?.body, headers: opts?.headers });
      const finalUrl = url === "https://verified.example.com/" ? "https://victim.example.org/" : url;
      const body = finalUrl === "https://victim.example.org/" ? `<script>fetch("/api/chat")</script>` : "";
      return { url, finalUrl, status: 200, headers: { "content-type": "text/html" }, body, truncated: false, redirects: [], bytes: body.length };
    };
    calls.length = 0;
    const { ctx, notes } = await collectWeb("https://verified.example.com/", "active", getProfile("standard"), redirecting, undefined, await authorize("verified.example.com"));
    expect(ctx.aiEndpoints).toEqual(["/api/chat"]);
    expect(ctx.probes).toEqual([]);
    expect(calls.some((c) => c.method && c.method !== "GET")).toBe(false);
    expect(notes.skipped.some((s) => s.includes("unverified host victim.example.org"))).toBe(true);
  });

  it("active mode still probes after a same-host redirect", async () => {
    // /start redirects to / on the same host (submitted with different case).
    const sameHost: Fetcher = async (url, opts) =>
      url === "https://APP.example.com/start" ? { ...(await fetcher("https://app.example.com/", opts)), url } : fetcher(url, opts);
    const { ctx } = await collectWeb("https://APP.example.com/start", "active", getProfile("standard"), sameHost, undefined, await authorize("app.example.com"));
    expect(ctx.probes.length).toBe(PER_ENDPOINT + getProfile("standard").burstSize);
  });

  it("never requests sensitive paths on a site the user has not verified", async () => {
    calls.length = 0;
    const { ctx, notes } = await collectWeb("https://app.example.com/", "passive", getProfile("standard"), fetcher);
    expect(ctx.exposedRoutes).toEqual([]);
    const paths = calls.map((c) => new URL(c.url).pathname);
    for (const p of ["/.env", "/actuator/env", "/admin", "/metrics"]) expect(paths).not.toContain(p);
    expect(notes.skipped.some((s) => s.includes("verified owner"))).toBe(true);
  });

  it("checks sensitive paths for the verified owner, but not after a redirect to another host", async () => {
    calls.length = 0;
    await collectWeb("https://app.example.com/", "passive", getProfile("standard"), fetcher, undefined, undefined, true);
    expect(calls.map((c) => new URL(c.url).pathname)).toContain("/.env");

    calls.length = 0;
    const offsite: Fetcher = async (url, opts) =>
      url === "https://verified.example.com/" ? { ...(await fetcher("https://app.example.com/", opts)), finalUrl: "https://victim.example.org/" } : fetcher(url, opts);
    const { ctx } = await collectWeb("https://verified.example.com/", "passive", getProfile("standard"), offsite, undefined, undefined, true);
    expect(ctx.exposedRoutes).toEqual([]);
    expect(calls.some((c) => c.url.endsWith("/.env"))).toBe(false);
  });

  it("runScan applies manifest rules to discovered documents", async () => {
    const result = await runScan({ kind: "url", url: "https://app.example.com/", mode: "passive", profile: "standard" }, { fetcher });
    const ids = result.findings.map((f) => f.ruleId);
    expect(ids).toContain("MAN-MCP-REMOTE-PLAINTEXT");
    expect(ids).toContain("WEB-AI-SURFACE-DISCLOSED");
    expect(result.riskScore).toBeGreaterThan(0);
    expect(result.checklist[0].priority).toBe("P1");
  });
});
