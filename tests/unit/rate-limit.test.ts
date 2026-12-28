import { afterEach, describe, expect, it, vi } from "vitest";
import { MemoryTokenBucket, UpstashTokenBucket, clientIp, rateLimitConfig } from "@/lib/security/rateLimit";

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

describe("MemoryTokenBucket", () => {
  it("allows up to the limit, then refills over the minute", () => {
    const b = new MemoryTokenBucket();
    const t0 = 1_000_000;
    for (let i = 0; i < 3; i++) expect(b.take("k", 3, t0).allowed).toBe(true);
    const denied = b.take("k", 3, t0);
    expect(denied.allowed).toBe(false);
    expect(denied.retryAfterSec).toBe(20);
    expect(b.take("k", 3, t0 + 20_000).allowed).toBe(true);
  });
});

describe("UpstashTokenBucket", () => {
  it("sends an atomic EVAL with a namespaced key and maps the reply", async () => {
    const fetchImpl = vi.fn<typeof fetch>(async () => json({ result: [1, "4.5"] }));
    const store = new UpstashTokenBucket("https://redis.example", "tok", new MemoryTokenBucket(), fetchImpl);
    const r = await store.take("scan:abc", 6);
    expect(r).toEqual({ allowed: true, remaining: 4, retryAfterSec: 0, limit: 6 });
    const [url, init] = fetchImpl.mock.calls[0];
    expect(url).toBe("https://redis.example");
    expect((init?.headers as Record<string, string>).authorization).toBe("Bearer tok");
    const cmd = JSON.parse(String(init?.body));
    expect(cmd[0]).toBe("EVAL");
    expect(cmd.slice(2)).toEqual(["1", "scanai:rl:scan:abc", "6"]);
  });

  it("reports a denial with a retry time", async () => {
    const fetchImpl = vi.fn(async () => json({ result: [0, "0.5"] }));
    const store = new UpstashTokenBucket("https://redis.example", "tok", new MemoryTokenBucket(), fetchImpl as unknown as typeof fetch);
    const r = await store.take("k", 6);
    expect(r.allowed).toBe(false);
    expect(r.retryAfterSec).toBe(5);
  });

  it("falls back to the memory bucket when Redis errors or is unreachable", async () => {
    const fallback = new MemoryTokenBucket();
    const failing = vi
      .fn()
      .mockResolvedValueOnce(json({ error: "WRONGPASS" }, 401))
      .mockRejectedValueOnce(new Error("network down"));
    const store = new UpstashTokenBucket("https://redis.example", "tok", fallback, failing as unknown as typeof fetch);
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    expect((await store.take("k", 1)).allowed).toBe(true);
    expect((await store.take("k", 1)).allowed).toBe(false); // the fallback still enforces the limit
    expect(warn).toHaveBeenCalledTimes(1); // warns once, not per request
    warn.mockRestore();
  });
});

describe("client identity behind a proxy", () => {
  afterEach(() => vi.unstubAllEnvs());
  const headers = new Headers({ "x-forwarded-for": "203.0.113.7, 10.0.0.1" });

  it("ignores X-Forwarded-For by default", () => {
    vi.stubEnv("TRUST_PROXY", "");
    vi.stubEnv("VERCEL", "");
    expect(clientIp(headers)).toBe("global");
  });

  it("trusts it on Vercel, unless TRUST_PROXY=false", () => {
    vi.stubEnv("VERCEL", "1");
    vi.stubEnv("TRUST_PROXY", "");
    expect(rateLimitConfig().trustProxy).toBe(true);
    expect(clientIp(headers)).toBe("203.0.113.7");
    vi.stubEnv("TRUST_PROXY", "false");
    expect(clientIp(headers)).toBe("global");
  });

  it("trusts it when TRUST_PROXY=true", () => {
    vi.stubEnv("VERCEL", "");
    vi.stubEnv("TRUST_PROXY", "true");
    expect(clientIp(headers)).toBe("203.0.113.7");
  });
});
