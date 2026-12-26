import "server-only";
import type { ScanProfile } from "@/lib/config/profiles";
import { redactUrl } from "@/lib/security/redact";
import { isVerificationFresh, normalizeHost } from "@/lib/verification/ownership";
import { CANARY_PROMPT, INVALID_BEARER, PROBE_ORIGIN } from "./probes";
import type { Fetcher, SafeFetchOptions } from "./safe-fetch";
import type { ProbeExchange } from "./types";

/**
 * Authorized AI endpoint behaviour checks: auth enforcement, rate limiting and
 * error-message leakage, against hosts the requesting user has proved they own.
 *
 * The gate is part of this module, not just the API route: requests can only be
 * sent with an AuthorizedTarget, and the only way to get one is
 * authorizeBehaviorTarget(), which checks consent and a fresh, per-user
 * ownership verification. Targets are tracked in a WeakSet, so an object cast
 * to the type (or a copy of a real one) is rejected at runtime too.
 *
 * Every request is benign and bounded: no user credentials are ever accepted
 * or sent (only a deliberately invalid bearer token), GET-only for declared
 * paths, at most MAX_BURST burst requests to one endpoint, and a hard cap on
 * total requests per scan.
 */

export const MAX_BURST = 10;
export const MAX_PROTECTED_PATHS = 5;
export const MAX_BEHAVIOR_REQUESTS = 50;
const PROBE_MAX_BYTES = 64 * 1024;
const BODY_KEEP = 4000;

export type GateCode = "consent_required" | "verification_required" | "verification_expired" | "not_authorized";

export class BehaviorGateError extends Error {
  readonly status = 403;
  constructor(
    readonly code: GateCode,
    message: string,
  ) {
    super(message);
    this.name = "BehaviorGateError";
  }
}

declare const authorized: unique symbol;

export interface AuthorizedTarget {
  readonly host: string;
  readonly userId: string;
  readonly verifiedAt: Date;
  readonly [authorized]: true;
}

const issued = new WeakSet<object>();

export type VerificationLookup = (userId: string, host: string) => Promise<{ verifiedAt: Date | null } | null>;

/**
 * The only way to obtain an AuthorizedTarget. Throws BehaviorGateError (403)
 * without consent or without this user's own, fresh ownership proof for host.
 */
export async function authorizeBehaviorTarget(
  input: { userId: string; host: string; consent: boolean },
  deps: { getVerification: VerificationLookup; now?: Date },
): Promise<AuthorizedTarget> {
  const host = normalizeHost(input.host);
  if (!input.consent) throw new BehaviorGateError("consent_required", "Active checks require you to confirm you are authorised to test this target.");
  const v = await deps.getVerification(input.userId, host);
  if (!v?.verifiedAt) throw new BehaviorGateError("verification_required", `Verify ownership of ${host} before running active checks.`);
  if (!isVerificationFresh(v.verifiedAt, deps.now)) {
    throw new BehaviorGateError("verification_expired", `Your ownership verification for ${host} is more than 30 days old. Verify it again to run active checks.`);
  }
  const target = Object.freeze({ host, userId: input.userId, verifiedAt: v.verifiedAt }) as AuthorizedTarget;
  issued.add(target);
  return target;
}

/** Runtime check used before any request: issued by the gate, same host, still fresh. */
export function assertAuthorized(target: AuthorizedTarget | null | undefined, host: string, now = new Date()): asserts target is AuthorizedTarget {
  if (!target || !issued.has(target)) throw new BehaviorGateError("not_authorized", "Behaviour checks need an authorised target.");
  if (normalizeHost(host) !== target.host) throw new BehaviorGateError("not_authorized", `Target ${normalizeHost(host)} is not the verified host ${target.host}.`);
  if (!isVerificationFresh(target.verifiedAt, now)) throw new BehaviorGateError("verification_expired", `Ownership verification for ${target.host} has expired.`);
}

/** User-declared protected paths: same-origin, absolute paths only, capped. */
export function sanitizeProtectedPaths(paths: string[]): string[] {
  const out: string[] = [];
  for (const raw of paths) {
    const p = raw.trim();
    if (!/^\/(?!\/)[^\s#]*$/.test(p) || p.length > 200) continue;
    if (!out.includes(p)) out.push(p);
    if (out.length >= MAX_PROTECTED_PATHS) break;
  }
  return out;
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === "object" && !Array.isArray(v);

/**
 * GET operations an OpenAPI document says require auth, with no path
 * templates (we never guess IDs). Used as extra auth-enforcement targets.
 */
export function securedGetPaths(spec: unknown, limit = MAX_PROTECTED_PATHS): string[] {
  if (!isObj(spec) || !isObj(spec.paths)) return [];
  const globalSecured = Array.isArray(spec.security) && spec.security.some((s) => isObj(s) && Object.keys(s).length > 0);
  const out: string[] = [];
  for (const [path, item] of Object.entries(spec.paths)) {
    const op = isObj(item) ? item.get : undefined;
    if (!isObj(op) || path.includes("{") || !path.startsWith("/")) continue;
    const secured = Array.isArray(op.security) ? op.security.some((s) => isObj(s) && Object.keys(s).length > 0) : globalSecured;
    if (secured) out.push(path);
    if (out.length >= limit) break;
  }
  return out;
}

export interface BehaviorOptions {
  /** Final URL of the scanned page; its host must be the authorised host. */
  finalUrl: string;
  aiEndpoints: string[];
  protectedPaths: string[];
  /** Secured GET paths found in a discovered OpenAPI document. */
  specSecuredPaths?: string[];
  profile: ScanProfile;
  fetcher: Fetcher;
  timeLeft: () => number;
}

export interface BehaviorResult {
  probes: ProbeExchange[];
  requests: number;
  skipped: string[];
}

export async function runBehaviorChecks(target: AuthorizedTarget, opts: BehaviorOptions): Promise<BehaviorResult> {
  const origin = new URL(opts.finalUrl);
  assertAuthorized(target, origin.hostname);

  const probes: ProbeExchange[] = [];
  const skipped: string[] = [];
  let requests = 0;

  const resolve = (path: string): string | null => {
    try {
      const u = new URL(path, origin.origin);
      // Never leave the verified origin, whatever a bundle or spec says.
      return u.origin === origin.origin ? u.toString() : null;
    } catch {
      return null;
    }
  };

  const send = async (endpoint: string, kind: ProbeExchange["kind"], init: SafeFetchOptions, expectsAuth = false): Promise<ProbeExchange | null> => {
    if (requests >= MAX_BEHAVIOR_REQUESTS) {
      skipped.push(`${redactUrl(endpoint)} ${kind} (request cap ${MAX_BEHAVIOR_REQUESTS})`);
      return null;
    }
    if (opts.timeLeft() < 1500) {
      skipped.push(`${redactUrl(endpoint)} ${kind} (time budget)`);
      return null;
    }
    requests++;
    let exchange: ProbeExchange;
    try {
      const r = await opts.fetcher(endpoint, { maxBytes: PROBE_MAX_BYTES, timeoutMs: Math.min(8000, opts.timeLeft()), followRedirects: false, ...init });
      exchange = { endpoint, kind, status: r.status, headers: r.headers, body: r.body.slice(0, BODY_KEEP), expectsAuth };
    } catch (err) {
      exchange = { endpoint, kind, status: 0, headers: {}, body: err instanceof Error ? err.message : "", expectsAuth };
    }
    probes.push(exchange);
    return exchange;
  };

  const json = { "content-type": "application/json" };

  // 1. Model-backed endpoints found in client code.
  const aiTargets = [...new Set(opts.aiEndpoints.map(resolve).filter((u): u is string => !!u))].slice(0, opts.profile.maxProbeEndpoints);
  for (const endpoint of aiTargets) {
    await send(endpoint, "cors_preflight", { method: "OPTIONS", headers: { origin: PROBE_ORIGIN, "access-control-request-method": "POST", "access-control-request-headers": "content-type" } });
    await send(endpoint, "malformed_body", { method: "POST", headers: json, body: '{"scanai_probe":' });
    await send(endpoint, "empty_body", { method: "POST", headers: json, body: "" });
    await send(endpoint, "wrong_content_type", { method: "POST", headers: { "content-type": "text/plain" }, body: "scanai-probe" });
    // No credentials at all: doubles as the "missing auth" check for AI endpoints.
    await send(endpoint, "canary_prompt", {
      method: "POST",
      headers: json,
      body: JSON.stringify({ messages: [{ role: "user", content: CANARY_PROMPT }], message: CANARY_PROMPT, prompt: CANARY_PROMPT, input: CANARY_PROMPT }),
    });
    await send(endpoint, "auth_invalid", { method: "POST", headers: { ...json, authorization: INVALID_BEARER }, body: "{}" });
  }

  // 2. Paths that must require auth: declared by the user, or secured in the spec. GET only.
  const declared = sanitizeProtectedPaths(opts.protectedPaths);
  const fromSpec = (opts.specSecuredPaths ?? []).filter((p) => !declared.includes(p)).slice(0, MAX_PROTECTED_PATHS);
  for (const path of [...declared, ...fromSpec]) {
    const endpoint = resolve(path);
    if (!endpoint) {
      skipped.push(`${path} (not on the verified origin)`);
      continue;
    }
    await send(endpoint, "auth_missing", { method: "GET" }, true);
    await send(endpoint, "auth_invalid", { method: "GET", headers: { authorization: INVALID_BEARER } }, true);
  }

  // 3. One small burst against the first AI endpoint, stopping at the first 429.
  const burstTarget = aiTargets[0];
  if (burstTarget) {
    const size = Math.min(Math.max(opts.profile.burstSize, 0), MAX_BURST);
    for (let i = 0; i < size; i++) {
      const r = await send(burstTarget, "burst", { method: "POST", headers: json, body: "{}" });
      if (!r || r.status === 429) break;
    }
  }

  return { probes, requests, skipped };
}
