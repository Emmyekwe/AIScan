import { createHash, timingSafeEqual } from "node:crypto";
import { log } from "./logger";

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  retryAfterSec: number;
  limit: number;
}

export interface RateLimitStore {
  take(key: string, limitPerMin: number): Promise<RateLimitResult>;
}

function result(allowed: boolean, tokens: number, capacity: number): RateLimitResult {
  const refillPerMs = capacity / 60_000;
  return allowed
    ? { allowed: true, remaining: Math.floor(tokens), retryAfterSec: 0, limit: capacity }
    : { allowed: false, remaining: 0, retryAfterSec: Math.ceil((1 - tokens) / refillPerMs / 1000), limit: capacity };
}

/**
 * In-memory token bucket. Correct for a single process only: on serverless
 * hosts each instance keeps its own counts. Used for local development and as
 * the fallback when Redis is not configured or not reachable.
 */
export class MemoryTokenBucket {
  private buckets = new Map<string, { tokens: number; updated: number }>();

  take(key: string, limitPerMin: number, now = Date.now()): RateLimitResult {
    const capacity = Math.max(1, limitPerMin);
    const refillPerMs = capacity / 60_000;
    const bucket = this.buckets.get(key) ?? { tokens: capacity, updated: now };
    bucket.tokens = Math.min(capacity, bucket.tokens + (now - bucket.updated) * refillPerMs);
    bucket.updated = now;
    if (bucket.tokens >= 1) {
      bucket.tokens -= 1;
      this.buckets.set(key, bucket);
      return { allowed: true, remaining: Math.floor(bucket.tokens), retryAfterSec: 0, limit: capacity };
    }
    this.buckets.set(key, bucket);
    if (this.buckets.size > 10_000) this.evict(now);
    return {
      allowed: false,
      remaining: 0,
      retryAfterSec: Math.ceil((1 - bucket.tokens) / refillPerMs / 1000),
      limit: capacity,
    };
  }

  private evict(now: number) {
    for (const [k, b] of this.buckets) if (now - b.updated > 10 * 60_000) this.buckets.delete(k);
  }
}

/**
 * Token bucket evaluated atomically inside Redis, so every serverless
 * instance shares one count per key. Redis's own clock is used, not the
 * caller's, so instances with skewed clocks agree.
 */
const TOKEN_BUCKET_LUA = `
local cap = tonumber(ARGV[1])
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local d = redis.call('HMGET', KEYS[1], 'tokens', 'updated')
local tokens = tonumber(d[1]) or cap
local updated = tonumber(d[2]) or now
tokens = math.min(cap, tokens + math.max(0, now - updated) * cap / 60000)
local allowed = 0
if tokens >= 1 then
  tokens = tokens - 1
  allowed = 1
end
redis.call('HSET', KEYS[1], 'tokens', tostring(tokens), 'updated', tostring(now))
redis.call('PEXPIRE', KEYS[1], 120000)
return { allowed, tostring(tokens) }
`;

/** Redis over Upstash's REST API (no TCP connection to keep alive in serverless functions). */
export class UpstashTokenBucket implements RateLimitStore {
  private warned = false;

  constructor(
    private url: string,
    private token: string,
    private fallback: MemoryTokenBucket,
    private fetchImpl: typeof fetch = fetch,
  ) {}

  async take(key: string, limitPerMin: number): Promise<RateLimitResult> {
    const capacity = Math.max(1, limitPerMin);
    try {
      const res = await this.fetchImpl(this.url, {
        method: "POST",
        headers: { authorization: `Bearer ${this.token}`, "content-type": "application/json" },
        body: JSON.stringify(["EVAL", TOKEN_BUCKET_LUA, "1", `scanai:rl:${key}`, String(capacity)]),
        signal: AbortSignal.timeout(2000),
        cache: "no-store",
      });
      const body = (await res.json()) as { result?: [number, string]; error?: string };
      if (!res.ok || !Array.isArray(body.result)) throw new Error(body.error ?? `HTTP ${res.status}`);
      return result(body.result[0] === 1, Number(body.result[1]), capacity);
    } catch (err) {
      // Fail soft to this instance's own bucket rather than blocking sign-in and scans when Redis is down.
      if (!this.warned) {
        this.warned = true;
        log.warn("rate limit store unreachable; using per-instance memory buckets", { error: err instanceof Error ? err.message : String(err) });
      }
      return this.fallback.take(key, limitPerMin);
    }
  }
}

class MemoryStore implements RateLimitStore {
  constructor(private bucket: MemoryTokenBucket) {}
  async take(key: string, limitPerMin: number) {
    return this.bucket.take(key, limitPerMin);
  }
}

/** Upstash credentials, under the names the Vercel Marketplace integration or Upstash's console set. */
function redisConfig(): { url: string; token: string } | null {
  const url = process.env.UPSTASH_REDIS_REST_URL || process.env.KV_REST_API_URL;
  const token = process.env.UPSTASH_REDIS_REST_TOKEN || process.env.KV_REST_API_TOKEN;
  return url && token ? { url, token } : null;
}

export function rateStoreKind(): "redis" | "memory" {
  return redisConfig() ? "redis" : "memory";
}

function createStore(): RateLimitStore {
  const memory = new MemoryTokenBucket();
  const redis = redisConfig();
  if (redis) return new UpstashTokenBucket(redis.url, redis.token, memory);
  if (process.env.NODE_ENV === "production") {
    log.warn("no Redis configured for rate limiting; limits are per instance (set UPSTASH_REDIS_REST_URL and UPSTASH_REDIS_REST_TOKEN)");
  }
  return new MemoryStore(memory);
}

const globalStore = globalThis as unknown as { __scanaiRateStore?: RateLimitStore };
export const rateStore = (globalStore.__scanaiRateStore ??= createStore());

export function rateLimitConfig() {
  return {
    scansPerMin: Number(process.env.RATE_LIMIT_SCANS_PER_MIN ?? 6),
    scansPerMinApiKey: Number(process.env.RATE_LIMIT_SCANS_PER_MIN_API_KEY ?? 30),
    verifyPerMin: Number(process.env.RATE_LIMIT_VERIFY_PER_MIN ?? 10),
    summaryPerMin: 3,
    /** Sign-in and sign-up attempts per client per minute (sign-in is also capped per email at half this). */
    authPerMin: Number(process.env.RATE_LIMIT_AUTH_PER_MIN ?? 10),
    // Vercel's edge overwrites X-Forwarded-For with the real client IP, so it is trusted there by default.
    trustProxy: process.env.TRUST_PROXY === "true" || (process.env.TRUST_PROXY !== "false" && process.env.VERCEL === "1"),
  };
}

const sha256 = (v: string) => createHash("sha256").update(v).digest();

/**
 * Scanner API keys from SCANAI_API_KEYS. AEGIS_API_KEYS is the name used
 * before the app was renamed; it is still read so older .env files keep working.
 */
export function configuredApiKeys(): string[] {
  return (process.env.SCANAI_API_KEYS || process.env.AEGIS_API_KEYS || "")
    .split(",")
    .map((k) => k.trim())
    .filter(Boolean);
}

/** Constant-time check of the optional x-scanai-api-key header. */
export function isValidApiKey(presented: string | null): boolean {
  if (!presented) return false;
  const keys = configuredApiKeys();
  const p = sha256(presented);
  return keys.some((k) => timingSafeEqual(sha256(k), p));
}

/**
 * Requester identity for rate limiting. X-Forwarded-For is only trusted when
 * TRUST_PROXY=true or on Vercel (a proxy that overwrites it), otherwise a
 * client could rotate it to dodge limits.
 */
export function clientIp(headers: Pick<Headers, "get">): string {
  const { trustProxy } = rateLimitConfig();
  if (trustProxy) {
    const xff = headers.get("x-forwarded-for")?.split(",")[0]?.trim();
    if (xff) return xff;
    const real = headers.get("x-real-ip");
    if (real) return real;
  }
  // Without a trusted proxy every client header is spoofable, so all
  // anonymous callers share one global bucket (safe, if conservative).
  return "global";
}

export function hashRequester(id: string): string {
  return createHash("sha256")
    .update(`${process.env.IP_HASH_SALT ?? "aegis"}:${id}`)
    .digest("hex")
    .slice(0, 32);
}
