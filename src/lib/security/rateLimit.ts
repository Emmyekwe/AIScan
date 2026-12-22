import { createHash, timingSafeEqual } from "node:crypto";

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  retryAfterSec: number;
  limit: number;
}

export interface RateLimitStore {
  take(key: string, limitPerMin: number, now?: number): RateLimitResult;
}

/**
 * In-memory token bucket. Fine for a single instance; swap for a Redis
 * implementation of RateLimitStore when running more than one replica.
 */
export class MemoryTokenBucket implements RateLimitStore {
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

const globalStore = globalThis as unknown as { __aegisRateStore?: MemoryTokenBucket };
export const rateStore = (globalStore.__aegisRateStore ??= new MemoryTokenBucket());

export function rateLimitConfig() {
  return {
    scansPerMin: Number(process.env.RATE_LIMIT_SCANS_PER_MIN ?? 6),
    scansPerMinApiKey: Number(process.env.RATE_LIMIT_SCANS_PER_MIN_API_KEY ?? 30),
    verifyPerMin: Number(process.env.RATE_LIMIT_VERIFY_PER_MIN ?? 10),
    summaryPerMin: 3,
    /** Sign-in and sign-up attempts per client per minute (sign-in is also capped per email at half this). */
    authPerMin: Number(process.env.RATE_LIMIT_AUTH_PER_MIN ?? 10),
    trustProxy: process.env.TRUST_PROXY === "true",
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
 * TRUST_PROXY=true (a proxy that overwrites it), otherwise a client could
 * rotate it to dodge limits.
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
