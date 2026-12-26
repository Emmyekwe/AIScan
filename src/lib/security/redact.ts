import { findSecrets } from "./secretPatterns";

/** Headers whose values must never be persisted or logged. */
export const SENSITIVE_HEADERS = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "api-key",
  "x-auth-token",
  "x-scanai-api-key",
  "x-aegis-api-key", // pre-rename header name, still masked
  "x-amz-security-token",
  "openai-organization",
  "anthropic-api-key",
]);

const SENSITIVE_QUERY_KEYS = /^(?:key|api[_-]?key|token|access[_-]?token|auth|secret|sig|signature|password|code|session)$/i;

function mask(secret: string, kind: string): string {
  const keep = secret.length >= 16 ? 4 : 0;
  return `${secret.slice(0, keep)}…[REDACTED:${kind}]`;
}

/**
 * Mask a value already known to be secret. Use this, not redactText, for a
 * bare secret: redactText only recognises generic credentials together with
 * their `key = "…"` context, so a bare value would pass through unchanged.
 */
export function maskSecret(secret: string, kind = "secret"): string {
  return mask(secret, kind);
}

/** Replace every detected secret in free text. Idempotent. */
export function redactText(text: string): string {
  if (!text) return text;
  const matches = findSecrets(text);
  if (matches.length === 0) return text;
  let out = "";
  let cursor = 0;
  for (const m of matches) {
    out += text.slice(cursor, m.index) + mask(m.secret, m.patternId);
    cursor = m.index + m.secret.length;
  }
  return out + text.slice(cursor);
}

/** Redact credentials and sensitive query parameters from a URL string. */
export function redactUrl(raw: string): string {
  try {
    const url = new URL(raw);
    if (url.username || url.password) {
      url.username = "REDACTED";
      url.password = "";
    }
    for (const key of [...url.searchParams.keys()]) {
      if (SENSITIVE_QUERY_KEYS.test(key)) url.searchParams.set(key, "REDACTED");
    }
    return redactText(url.toString());
  } catch {
    return redactText(raw);
  }
}

export function redactHeaders(headers: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [name, value] of Object.entries(headers)) {
    out[name] = SENSITIVE_HEADERS.has(name.toLowerCase()) ? "[REDACTED]" : redactText(value);
  }
  return out;
}

/** Deep-redact any JSON-like value (strings are scanned, sensitive keys masked). */
export function redactDeep<T>(value: T): T {
  if (typeof value === "string") return redactText(value) as T;
  if (Array.isArray(value)) return value.map((v) => redactDeep(v)) as T;
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_HEADERS.has(k.toLowerCase()) && typeof v === "string") out[k] = "[REDACTED]";
      else out[k] = redactDeep(v);
    }
    return out as T;
  }
  return value;
}
