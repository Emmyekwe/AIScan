import { createHmac, timingSafeEqual } from "node:crypto";
import dns from "node:dns/promises";
import { safeFetch } from "@/lib/security/safeFetch";

export type VerifyMethod = "dns" | "meta" | "header";

export const VERIFY_TTL_DAYS = 30;
export const TXT_PREFIX = "_scanai-verify";
export const META_NAME = "scanai-verify";
export const HEADER_NAME = "x-scanai-verify";

function secret(): string {
  const s = process.env.VERIFY_TOKEN_SECRET;
  if (!s || s.length < 16) {
    if (process.env.NODE_ENV === "production") throw new Error("VERIFY_TOKEN_SECRET must be set (>=16 chars) in production");
    return "dev-only-verify-secret-not-for-production";
  }
  return s;
}

export function normalizeHost(host: string): string {
  return host.trim().toLowerCase().replace(/\.$/, "");
}

/**
 * Deterministic token per (user, host): HMAC(secret, user + host). Stateless and unguessable.
 * Including the user means a token one user published proves nothing for another,
 * even though both may see the same host's DNS or homepage.
 */
export function tokenForHost(host: string, userId: string): string {
  const mac = createHmac("sha256", secret()).update(`scanai-verify:${userId}:${normalizeHost(host)}`).digest("base64url");
  return `scanai-${mac.slice(0, 32)}`;
}

function safeEqual(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

export function instructions(host: string, userId: string) {
  const token = tokenForHost(host, userId);
  return {
    token,
    dns: { name: `${TXT_PREFIX}.${host}`, type: "TXT", value: token },
    meta: `<meta name="${META_NAME}" content="${token}">`,
    header: `${HEADER_NAME}: ${token}`,
  };
}

/** Pure matchers, exported for unit tests. */
export function metaMatches(html: string, token: string): boolean {
  for (const m of html.matchAll(/<meta\b[^>]*>/gi)) {
    const tag = m[0];
    const name = tag.match(/\bname\s*=\s*["']([^"']+)["']/i)?.[1];
    const content = tag.match(/\bcontent\s*=\s*["']([^"']+)["']/i)?.[1];
    if (name?.toLowerCase() === META_NAME && content && safeEqual(content.trim(), token)) return true;
  }
  return false;
}

export function txtMatches(records: string[][], token: string): boolean {
  return records.some((chunks) => safeEqual(chunks.join("").trim(), token));
}

export async function checkOwnership(
  host: string,
  userId: string,
  method: VerifyMethod,
  deps: { fetcher?: typeof safeFetch } = {},
): Promise<{ ok: boolean; detail: string }> {
  const fetcher = deps.fetcher ?? safeFetch;
  const h = normalizeHost(host);
  const token = tokenForHost(h, userId);
  if (method === "dns") {
    try {
      const records = await dns.resolveTxt(`${TXT_PREFIX}.${h}`);
      return txtMatches(records, token) ? { ok: true, detail: "TXT record matched" } : { ok: false, detail: "TXT record found but token did not match" };
    } catch {
      return { ok: false, detail: `No TXT record at ${TXT_PREFIX}.${h}` };
    }
  }
  try {
    const res = await fetcher(`https://${h}/`, { maxBytes: 512 * 1024, timeoutMs: 8000 });
    // Proof must be served by the host itself. Same-host redirects (e.g. / -> /en/)
    // are fine, but a cross-host redirect would let whoever controls the
    // destination "verify" a host they do not own.
    const landed = normalizeHost(new URL(res.finalUrl).hostname);
    if (landed !== h) {
      return { ok: false, detail: `https://${h}/ redirects to ${landed}. Serve the token from ${h} itself, or use the DNS TXT method.` };
    }
    if (method === "header") {
      const value = res.headers[HEADER_NAME];
      return value && safeEqual(value.trim(), token) ? { ok: true, detail: "Header matched" } : { ok: false, detail: `${HEADER_NAME} header missing or wrong on https://${h}/` };
    }
    return metaMatches(res.body, token) ? { ok: true, detail: "Meta tag matched" } : { ok: false, detail: `<meta name="${META_NAME}"> missing or wrong on https://${h}/` };
  } catch (err) {
    return { ok: false, detail: err instanceof Error ? err.message : "Fetch failed" };
  }
}

export function isVerificationFresh(verifiedAt: Date | null | undefined, now = new Date()): boolean {
  if (!verifiedAt) return false;
  return now.getTime() - verifiedAt.getTime() < VERIFY_TTL_DAYS * 86_400_000;
}
