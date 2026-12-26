import { describe, expect, it } from "vitest";
import { getProfile } from "@/lib/config/profiles";
import { runRules } from "@/lib/scanner/engine";
import { analyzeCsp, collectExposedRoutes, collectTransport, gradeHeaders, isSoftNotFound, type Grade } from "@/lib/scanner/http-surface";
import { PROBE_ORIGIN } from "@/lib/scanner/probes";
import type { Fetcher, SafeResponse } from "@/lib/scanner/safe-fetch";
import type { WebContext } from "@/lib/scanner/types";

const FAKE_KEY = ["sk", "proj", "Hs7Lq2Vn9Rt4Ws6Yb1Zc3Fd5Jk8Mg0Px"].join("-");

const HARDENED = {
  "content-security-policy": "default-src 'self'; script-src 'self' 'nonce-abc'; frame-ancestors 'self'",
  "strict-transport-security": "max-age=31536000; includeSubDomains",
  "referrer-policy": "strict-origin-when-cross-origin",
  "x-content-type-options": "nosniff",
};

function webCtx(overrides: Partial<WebContext> = {}): WebContext {
  return {
    kind: "url",
    mode: "passive",
    url: "https://app.example.com/",
    finalUrl: "https://app.example.com/",
    status: 200,
    headers: HARDENED,
    html: "<html></html>",
    scripts: [],
    discovered: [],
    aiEndpoints: [],
    probes: [],
    ...overrides,
  };
}

const findings = (ctx: WebContext) => runRules(ctx).findings;
const ids = (ctx: WebContext) => new Set(findings(ctx).map((f) => f.ruleId));
const gradeOf = (headers: Record<string, string>, header: string, url = "https://app.example.com/"): Grade | undefined =>
  gradeHeaders(headers, url).find((g) => g.header.startsWith(header))?.grade;

function response(url: string, status: number, body = "", headers: Record<string, string> = {}): SafeResponse {
  return { url, finalUrl: url, status, headers, body, truncated: false, redirects: [], bytes: body.length };
}

describe("header grading", () => {
  it("passes every control on a hardened response", () => {
    expect(gradeHeaders(HARDENED, "https://app.example.com/").map((g) => g.grade)).toEqual(["pass", "pass", "pass", "pass", "pass", "pass"]);
  });

  it("fails or warns on a bare response", () => {
    const g = Object.fromEntries(gradeHeaders({}, "https://app.example.com/").map((x) => [x.header, x.grade]));
    expect(g["Content-Security-Policy"]).toBe("fail");
    expect(g["Strict-Transport-Security"]).toBe("fail");
    expect(g["X-Content-Type-Options"]).toBe("warn");
    expect(g["Referrer-Policy"]).toBe("warn");
    expect(g["Access-Control-Allow-Origin"]).toBe("pass");
  });

  it.each([
    ["script-src *", "warn"],
    ["default-src 'self'; script-src 'self' https:", "warn"],
    ["script-src 'self' data:", "warn"],
    ["img-src 'self'", "warn"], // no script-src or default-src: scripts unrestricted
    ["script-src 'self' 'unsafe-eval'", "warn"],
    ["script-src 'nonce-x' 'strict-dynamic' https: 'unsafe-inline'", "pass"], // CSP3 ignores the fallbacks
    ["default-src 'self'", "pass"],
  ] as const)("grades CSP %s as %s", (csp, expected) => {
    expect(gradeOf({ ...HARDENED, "content-security-policy": csp }, "Content-Security-Policy")).toBe(expected);
  });

  it.each([
    [{ "access-control-allow-origin": PROBE_ORIGIN, "access-control-allow-credentials": "true" }, "fail"],
    [{ "access-control-allow-origin": PROBE_ORIGIN }, "fail"],
    [{ "access-control-allow-origin": "*", "access-control-allow-credentials": "true" }, "fail"],
    [{ "access-control-allow-origin": "*" }, "warn"],
    [{ "access-control-allow-origin": "null" }, "warn"],
    [{ "access-control-allow-origin": "https://app.example.com" }, "pass"],
  ] as const)("grades CORS %o as %s", (cors, expected) => {
    expect(gradeOf({ ...HARDENED, ...cors }, "Access-Control-Allow-Origin")).toBe(expected);
  });

  it("grades HSTS by max-age and by scheme", () => {
    expect(gradeOf({ ...HARDENED, "strict-transport-security": "max-age=86400" }, "Strict-Transport-Security")).toBe("warn");
    expect(gradeOf(HARDENED, "Strict-Transport-Security", "http://app.example.com/")).toBe("fail");
  });

  it("ignores unsafe-inline only when a nonce or hash is present", () => {
    expect(analyzeCsp({ "content-security-policy": "script-src 'self' 'unsafe-inline'" }).unsafe).toEqual(["'unsafe-inline'"]);
    expect(analyzeCsp({ "content-security-policy": "script-src 'self' 'sha256-abc' 'unsafe-inline'" }).unsafe).toEqual([]);
  });
});

describe("header rules", () => {
  it("are quiet on a hardened response", () => {
    expect(findings(webCtx())).toEqual([]);
  });

  it("report reflected CORS with credentials as critical", () => {
    const f = findings(webCtx({ headers: { ...HARDENED, "access-control-allow-origin": PROBE_ORIGIN, "access-control-allow-credentials": "true" } })).find((x) => x.ruleId === "HDR-CORS-PERMISSIVE");
    expect(f?.severity).toBe("critical");
    expect(f?.cwe).toBe("CWE-942");
    expect(f?.module).toBe("http-surface");
  });

  it("flag wildcard script sources, short HSTS, missing nosniff and version headers", () => {
    const found = ids(
      webCtx({
        headers: {
          "content-security-policy": "default-src 'self'; script-src 'self' https:; frame-ancestors 'none'",
          "strict-transport-security": "max-age=600",
          "referrer-policy": "no-referrer",
          server: "nginx/1.18.0",
          "x-powered-by": "Express",
        },
      }),
    );
    for (const id of ["HDR-CSP-WILDCARD", "HDR-HSTS-WEAK", "HDR-NOSNIFF", "HDR-VERSION-DISCLOSURE"]) expect(found).toContain(id);
    expect(found).not.toContain("HDR-HSTS-MISSING");
  });
});

describe("transport", () => {
  const main = { ...response("https://app.example.com/", 200), tls: { protocol: "TLSv1.3", validTo: "2027-01-01T00:00:00.000Z", daysRemaining: 10, issuer: "Example CA" } };

  it("checks http:// once, without following redirects", async () => {
    const calls: Array<{ url: string; follow?: boolean }> = [];
    const fetcher: Fetcher = async (url, opts) => {
      calls.push({ url, follow: opts?.followRedirects });
      return response(url, 308, "", { location: "https://app.example.com/" });
    };
    const t = await collectTransport(main, fetcher, () => 10_000);
    expect(calls).toEqual([{ url: "http://app.example.com/", follow: false }]);
    expect(t.plainHttp).toEqual({ status: 308, location: "https://app.example.com/" });
    expect(ids(webCtx({ transport: t }))).not.toContain("TLS-HTTP-NO-REDIRECT");
  });

  it("flags HTTP served without a redirect, and an expiring certificate", async () => {
    const t = await collectTransport(main, async (url) => response(url, 200, "<html>hi</html>"), () => 10_000);
    const f = findings(webCtx({ transport: t }));
    expect(f.map((x) => x.ruleId)).toContain("TLS-HTTP-NO-REDIRECT");
    expect(f.find((x) => x.ruleId === "TLS-CERT-EXPIRING")?.severity).toBe("medium");
  });

  it("treats a closed port 80 as fine and grades a 25-day certificate as low", async () => {
    const t = await collectTransport({ ...main, tls: { ...main.tls, daysRemaining: 25 } }, async () => {
      throw new Error("ECONNREFUSED");
    }, () => 10_000);
    expect(t.plainHttp).toBeNull();
    const f = findings(webCtx({ transport: t }));
    expect(f.map((x) => x.ruleId)).not.toContain("TLS-HTTP-NO-REDIRECT");
    expect(f.find((x) => x.ruleId === "TLS-CERT-EXPIRING")?.severity).toBe("low");
  });

  it("flags a page served over plain HTTP", () => {
    expect(ids(webCtx({ url: "http://app.example.com/", finalUrl: "http://app.example.com/" }))).toContain("TLS-NO-HTTPS");
  });
});

describe("exposed routes", () => {
  const shell = `<!doctype html><html><head><title>Acme</title></head><body><div id="root"></div></body></html>`;
  const site: Record<string, SafeResponse> = {};
  const add = (p: string, status: number, body: string, type: string) => (site[`https://app.example.com${p}`] = response(`https://app.example.com${p}`, status, body, { "content-type": type }));
  add("/metrics", 200, "# HELP http_requests_total Total\n# TYPE http_requests_total counter\nhttp_requests_total 7\n# TYPE llm_tokens_total counter\n", "text/plain; version=0.0.4");
  add("/.env", 200, `NODE_ENV=production\nOPENAI_API_KEY=${FAKE_KEY}\nDATABASE_URL=postgres://u:p@db/app\n`, "application/octet-stream");
  add("/actuator/env", 200, JSON.stringify({ activeProfiles: ["prod"], propertySources: [] }), "application/json");
  add("/api/health", 200, JSON.stringify({ status: "ok", version: "2.4.1", database: "up" }), "application/json");
  add("/health", 200, JSON.stringify({ status: "ok" }), "application/json");
  add("/swagger-ui/", 200, `<html><div id="swagger-ui"></div></html>`, "text/html");

  const calls: Array<{ url: string; method?: string; follow?: boolean }> = [];
  // Anything not listed answers with the SPA shell, like most single-page apps.
  const fetcher: Fetcher = async (url, opts) => {
    calls.push({ url, method: opts?.method, follow: opts?.followRedirects });
    return site[url] ?? response(url, 200, shell, { "content-type": "text/html" });
  };

  it("sends bounded, passive GETs without following redirects", async () => {
    calls.length = 0;
    await collectExposedRoutes("https://app.example.com/", getProfile("standard"), fetcher, () => 60_000, { fetched: [], errors: [] });
    expect(calls.length).toBeLessThanOrEqual(11);
    expect(calls.every((c) => (c.method ?? "GET") === "GET" && c.follow === false)).toBe(true);
    expect(calls.every((c) => c.url.startsWith("https://app.example.com/"))).toBe(true);
  });

  it("does nothing when the profile disables discovery", async () => {
    calls.length = 0;
    expect(await collectExposedRoutes("https://app.example.com/", getProfile("quick"), fetcher, () => 60_000, { fetched: [], errors: [] })).toEqual([]);
    expect(calls).toEqual([]);
  });

  it("reports metrics, .env, actuator, verbose health and API docs, but not the SPA shell at /admin", async () => {
    const routes = await collectExposedRoutes("https://app.example.com/", getProfile("standard"), fetcher, () => 60_000, { fetched: [], errors: [] });
    expect(routes.find((r) => r.path === "/admin")?.softNotFound).toBe(true);
    const f = findings(webCtx({ exposedRoutes: routes }));
    const found = new Set(f.map((x) => x.ruleId));
    for (const id of ["EXP-METRICS", "EXP-ENV-FILE", "EXP-DEBUG-ENDPOINT", "EXP-API-DOCS", "WEB-CLIENT-SECRET"]) expect(found).toContain(id);
    expect(found).not.toContain("EXP-ADMIN-ROUTE");
    expect(f.find((x) => x.ruleId === "EXP-ENV-FILE")?.severity).toBe("critical");
    expect(f.filter((x) => x.ruleId === "EXP-DEBUG-ENDPOINT").map((x) => x.severity).sort()).toEqual(["high", "low"]);
    // Keys found in public responses are reported, never stored.
    expect(JSON.stringify(f)).not.toContain(FAKE_KEY);
    expect(JSON.stringify(f)).not.toContain("postgres://u:p@");
  });

  it("detects soft 404s by size or title", () => {
    expect(isSoftNotFound({ status: 200, body: shell }, { status: 200, body: shell })).toBe(true);
    expect(isSoftNotFound({ status: 200, body: "# HELP x\n" }, { status: 200, body: shell })).toBe(false);
    expect(isSoftNotFound({ status: 200, body: shell }, { status: 404, body: "" })).toBe(false);
  });
});
