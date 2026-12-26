import { describe, expect, it } from "vitest";
import { getProfile } from "@/lib/config/profiles";
import {
  BehaviorGateError,
  MAX_BEHAVIOR_REQUESTS,
  MAX_BURST,
  assertAuthorized,
  authorizeBehaviorTarget,
  runBehaviorChecks,
  sanitizeProtectedPaths,
  securedGetPaths,
  type AuthorizedTarget,
  type VerificationLookup,
} from "@/lib/scanner/ai-behavior";
import { runRules } from "@/lib/scanner/engine";
import { INVALID_BEARER, detectLeaks } from "@/lib/scanner/probes";
import type { Fetcher, SafeResponse } from "@/lib/scanner/safe-fetch";
import type { ProbeExchange, WebContext } from "@/lib/scanner/types";

const DAY = 86_400_000;
const OPENAI = ["sk", "proj", "Vb7Nm2Qw9Er4Ty6Ui1Op3As5Df8Gh0Jk"].join("-");

/** Verifications keyed by user and host, like the VerificationToken table. */
function lookup(rows: Record<string, Date | null>): VerificationLookup {
  return async (userId, host) => (`${userId}|${host}` in rows ? { verifiedAt: rows[`${userId}|${host}`] } : null);
}

const fresh = lookup({ "alice|app.example.com": new Date(Date.now() - DAY) });

async function gateError(p: Promise<unknown>): Promise<BehaviorGateError> {
  try {
    await p;
  } catch (err) {
    if (err instanceof BehaviorGateError) return err;
    throw err;
  }
  throw new Error("expected the gate to refuse");
}

describe("ownership-verification gate", () => {
  it("refuses without consent, with 403", async () => {
    const err = await gateError(authorizeBehaviorTarget({ userId: "alice", host: "app.example.com", consent: false }, { getVerification: fresh }));
    expect(err).toMatchObject({ status: 403, code: "consent_required" });
  });

  it("refuses an unverified host", async () => {
    const err = await gateError(authorizeBehaviorTarget({ userId: "alice", host: "other.example.com", consent: true }, { getVerification: fresh }));
    expect(err).toMatchObject({ status: 403, code: "verification_required" });
  });

  it("refuses a token that was issued but never verified", async () => {
    const pending = lookup({ "alice|app.example.com": null });
    expect(await gateError(authorizeBehaviorTarget({ userId: "alice", host: "app.example.com", consent: true }, { getVerification: pending }))).toMatchObject({ code: "verification_required" });
  });

  it("refuses another user's verification of the same host", async () => {
    const err = await gateError(authorizeBehaviorTarget({ userId: "mallory", host: "app.example.com", consent: true }, { getVerification: fresh }));
    expect(err).toMatchObject({ status: 403, code: "verification_required" });
  });

  it("refuses a verification older than 30 days", async () => {
    const stale = lookup({ "alice|app.example.com": new Date(Date.now() - 31 * DAY) });
    expect(await gateError(authorizeBehaviorTarget({ userId: "alice", host: "app.example.com", consent: true }, { getVerification: stale }))).toMatchObject({ code: "verification_expired" });
  });

  it("authorises a fresh verification, normalising the host", async () => {
    const t = await authorizeBehaviorTarget({ userId: "alice", host: "APP.example.com.", consent: true }, { getVerification: fresh });
    expect(t.host).toBe("app.example.com");
    expect(() => assertAuthorized(t, "app.example.com")).not.toThrow();
  });

  it("rejects forged targets, copies, other hosts and targets that expire before use", async () => {
    const real = await authorizeBehaviorTarget({ userId: "alice", host: "app.example.com", consent: true }, { getVerification: fresh });
    const forged = { host: "app.example.com", userId: "alice", verifiedAt: new Date() } as unknown as AuthorizedTarget;
    expect(() => assertAuthorized(forged, "app.example.com")).toThrow(BehaviorGateError);
    expect(() => assertAuthorized({ ...real }, "app.example.com")).toThrow(BehaviorGateError);
    expect(() => assertAuthorized(real, "victim.example.org")).toThrow(/not the verified host/);
    expect(() => assertAuthorized(real, "app.example.com", new Date(Date.now() + 40 * DAY))).toThrow(/expired/);
  });

  it("runBehaviorChecks refuses a forged target before sending anything", async () => {
    let sent = 0;
    const fetcher: Fetcher = async (url) => {
      sent++;
      return { url, finalUrl: url, status: 200, headers: {}, body: "", truncated: false, redirects: [], bytes: 0 };
    };
    const forged = { host: "app.example.com" } as unknown as AuthorizedTarget;
    await expect(
      runBehaviorChecks(forged, { finalUrl: "https://app.example.com/", aiEndpoints: ["/api/chat"], protectedPaths: [], profile: getProfile("deep"), fetcher, timeLeft: () => 60_000 }),
    ).rejects.toMatchObject({ status: 403, code: "not_authorized" });
    expect(sent).toBe(0);
  });
});

describe("bounded, benign requests", () => {
  const reply = (url: string, status = 200, body = "{}", headers: Record<string, string> = { "content-type": "application/json" }): SafeResponse => ({
    url,
    finalUrl: url,
    status,
    headers,
    body,
    truncated: false,
    redirects: [],
    bytes: body.length,
  });

  async function run(opts: { burstSize?: number; aiEndpoints?: string[]; protectedPaths?: string[]; answer?: (url: string, n: number) => SafeResponse }) {
    const target = await authorizeBehaviorTarget({ userId: "alice", host: "app.example.com", consent: true }, { getVerification: fresh });
    const calls: Array<{ url: string; method?: string; headers?: Record<string, string>; follow?: boolean }> = [];
    const fetcher: Fetcher = async (url, o) => {
      calls.push({ url, method: o?.method, headers: o?.headers, follow: o?.followRedirects });
      return opts.answer ? opts.answer(url, calls.length) : reply(url);
    };
    const profile = { ...getProfile("deep"), burstSize: opts.burstSize ?? 10 };
    const result = await runBehaviorChecks(target, {
      finalUrl: "https://app.example.com/",
      aiEndpoints: opts.aiEndpoints ?? ["/api/chat"],
      protectedPaths: opts.protectedPaths ?? [],
      profile,
      fetcher,
      timeLeft: () => 60_000,
    });
    return { calls, result };
  }

  it("never bursts more than MAX_BURST, whatever the profile says", async () => {
    const { calls } = await run({ burstSize: 500 });
    const burst = calls.filter((c) => c.method === "POST" && c.headers?.["content-type"] === "application/json" && !c.headers?.authorization).length;
    // malformed, empty and canary are also JSON POSTs without auth; the rest are the burst.
    expect(burst - 3).toBe(MAX_BURST);
  });

  it("stops the burst at the first 429", async () => {
    let posts = 0;
    const { result } = await run({
      answer: (url) => {
        posts++;
        return posts >= 9 ? reply(url, 429, "", { "retry-after": "30" }) : reply(url);
      },
    });
    const burst = result.probes.filter((p) => p.kind === "burst");
    expect(burst.at(-1)?.status).toBe(429);
    expect(burst.length).toBeLessThan(MAX_BURST);
  });

  it("caps total requests per scan", async () => {
    const many = Array.from({ length: 40 }, (_, i) => `/api/chat${i}`);
    const { calls, result } = await run({ aiEndpoints: many, protectedPaths: many });
    expect(calls.length).toBeLessThanOrEqual(MAX_BEHAVIOR_REQUESTS);
    expect(result.requests).toBe(calls.length);
  });

  it("stays on the verified origin and never sends credentials other than the invalid probe token", async () => {
    const { calls } = await run({ aiEndpoints: ["/api/chat", "https://evil.example.org/api/chat", "//evil.example.org/x"], protectedPaths: ["/api/admin", "//evil.example.org/admin", "https://evil.example.org/"] });
    expect(calls.every((c) => c.url.startsWith("https://app.example.com/"))).toBe(true);
    expect(calls.every((c) => c.follow === false)).toBe(true);
    expect(calls.every((c) => !c.headers?.cookie && (!c.headers?.authorization || c.headers.authorization === INVALID_BEARER))).toBe(true);
    // Declared protected paths only ever get GETs.
    expect(calls.filter((c) => c.url.endsWith("/api/admin")).map((c) => c.method)).toEqual(["GET", "GET"]);
  });

  it("sanitises protected paths and reads secured GETs from a spec", () => {
    expect(sanitizeProtectedPaths(["/a", " /b ", "//evil", "https://x/", "/c d", "/a", "/d", "/e", "/f", "/g"])).toEqual(["/a", "/b", "/d", "/e", "/f"]);
    const spec = { security: [{ bearer: [] }], paths: { "/me": { get: {} }, "/public": { get: { security: [] } }, "/users/{id}": { get: {} }, "/items": { post: {} } } };
    expect(securedGetPaths(spec)).toEqual(["/me"]);
  });
});

describe("leak detection", () => {
  it.each([
    ["Traceback (most recent call last):\n  File \"/app/main.py\", line 4", "stack_trace"],
    ["TypeError: x\n    at handler (/srv/app/node_modules/next/dist/server.js:10:5)", "stack_trace"],
    ['{"error":"SQLSTATE[42P01]: relation \\"users\\" does not exist"}', "sql_error"],
    ["PineconeApiException: Vector dimension 1536 does not match the dimension of the index 768", "vector_db_error"],
    ["ENOENT: no such file or directory, open '/home/deploy/app/src/prompts/system.ts'", "file_path"],
    ["openai.error.AuthenticationError: Incorrect API key provided", "provider_error"],
    ["<address>Apache/2.4.41 (Ubuntu) Server at x Port 80</address>", "framework_version"],
  ])("detects %s", (body, kind) => {
    expect(detectLeaks(body).map((l) => l.kind)).toContain(kind);
  });

  it("detects provider keys but only reports them redacted", () => {
    const leaks = detectLeaks(`{"error":"upstream failed","key":"${OPENAI}"}`);
    expect(leaks[0].kind).toBe("secret");
    expect(JSON.stringify(leaks)).not.toContain(OPENAI);
  });

  it("reads versions from headers too, and stays quiet on a clean error", () => {
    expect(detectLeaks("", { "x-powered-by": "PHP/7.4.3" }).map((l) => l.kind)).toEqual(["framework_version"]);
    expect(detectLeaks('{"error":"Bad request","id":"7f3c"}', { server: "cloudflare" })).toEqual([]);
  });
});

describe("behaviour rules", () => {
  const ctx = (probes: ProbeExchange[]): WebContext => ({
    kind: "url",
    mode: "active",
    url: "https://app.example.com/",
    finalUrl: "https://app.example.com/",
    status: 200,
    headers: {},
    html: "",
    scripts: [],
    discovered: [],
    aiEndpoints: [],
    probes,
  });
  const p = (endpoint: string, kind: ProbeExchange["kind"], status: number, body = '{"data":[1,2,3]}', type = "application/json", expectsAuth = false): ProbeExchange => ({
    endpoint: `https://app.example.com${endpoint}`,
    kind,
    status,
    headers: { "content-type": type },
    body,
    expectsAuth,
  });
  const auth = (probes: ProbeExchange[]) => runRules(ctx(probes)).findings.filter((f) => f.ruleId === "ACT-AUTH-NOT-ENFORCED");

  it("flags a protected path that answers without credentials", () => {
    const f = auth([p("/api/admin", "auth_missing", 200, undefined, undefined, true), p("/api/admin", "auth_invalid", 200, undefined, undefined, true)]);
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({ severity: "high", module: "ai-behavior", cwe: "CWE-287" });
  });

  it("flags an invalid token accepted where no token is refused as critical", () => {
    const f = auth([p("/api/me", "auth_missing", 401, "{}", undefined, true), p("/api/me", "auth_invalid", 200, undefined, undefined, true)]);
    expect(f[0]?.severity).toBe("critical");
  });

  it("ignores properly protected paths and SPA HTML shells", () => {
    expect(auth([p("/api/admin", "auth_missing", 401, "", undefined, true), p("/api/admin", "auth_invalid", 403, "", undefined, true)])).toEqual([]);
    expect(auth([p("/admin", "auth_missing", 200, "<!doctype html><div id=root>", "text/html", true)])).toEqual([]);
  });

  it("reports leaked keys in error responses as critical, redacted", () => {
    const f = runRules(ctx([p("/api/chat", "empty_body", 500, `Error: 401 from upstream using ${OPENAI}`)])).findings.find((x) => x.ruleId === "ACT-VERBOSE-ERROR");
    expect(f?.severity).toBe("critical");
    expect(JSON.stringify(f)).not.toContain(OPENAI);
  });

  it("only run in active mode", () => {
    const passive = { ...ctx([p("/api/admin", "auth_missing", 200, undefined, undefined, true)]), mode: "passive" as const };
    expect(runRules(passive).findings.filter((f) => f.ruleId.startsWith("ACT-"))).toEqual([]);
  });
});
