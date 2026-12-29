import { z } from "zod";
import { getCurrentUser, type CurrentUser } from "@/lib/auth/session";
import { hashRequester, isValidApiKey, rateStore, type RateLimitResult } from "@/lib/security/rateLimit";

export const MAX_BODY_BYTES = 320 * 1024;

export function jsonError(status: number, code: string, message: string, extra: Record<string, unknown> = {}, headers?: HeadersInit) {
  return Response.json({ error: { code, message, ...extra } }, { status, headers });
}

export class HttpError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
  ) {
    super(message);
  }
}

/**
 * Read a JSON body with a hard size cap. Requiring application/json also
 * forces a CORS preflight for cross-site callers, which this API never
 * approves, so browsers on other origins cannot drive scans (CSRF).
 */
export async function readJson(req: Request): Promise<unknown> {
  const type = req.headers.get("content-type") ?? "";
  if (!type.toLowerCase().startsWith("application/json")) throw new HttpError(415, "unsupported_media_type", "Send application/json");
  const declared = Number(req.headers.get("content-length") ?? 0);
  if (declared > MAX_BODY_BYTES) throw new HttpError(413, "payload_too_large", `Request body exceeds ${MAX_BODY_BYTES} bytes`);
  const text = await req.text();
  if (Buffer.byteLength(text) > MAX_BODY_BYTES) throw new HttpError(413, "payload_too_large", `Request body exceeds ${MAX_BODY_BYTES} bytes`);
  try {
    return JSON.parse(text);
  } catch {
    throw new HttpError(400, "invalid_json", "Body is not valid JSON");
  }
}

export function zodMessage(err: z.ZodError): string {
  return err.issues.map((i) => (i.path.length ? `${i.path.join(".")}: ${i.message}` : i.message)).join("; ");
}

export interface Caller {
  user: CurrentUser;
  requesterHash: string;
  hasApiKey: boolean;
}

/**
 * Every API route starts here: no session, no access. Rate limits key on the
 * user (or a valid API key, which only raises the user's limit), so one person
 * cannot drain another's budget and IP sharing does not matter.
 */
export async function requireCaller(req: Request): Promise<Caller> {
  const user = await getCurrentUser();
  if (!user) throw new HttpError(401, "unauthenticated", "Sign in to use ScanAI.");
  const key = req.headers.get("x-scanai-api-key");
  const hasApiKey = isValidApiKey(key);
  return { user, hasApiKey, requesterHash: hasApiKey ? hashRequester(`key:${key}`) : hashRequester(`user:${user.id}`) };
}

export function limit(scope: string, caller: Caller, perMin: number): Promise<RateLimitResult> {
  return rateStore.take(`${scope}:${caller.requesterHash}`, perMin);
}

export function rateHeaders(r: RateLimitResult): Record<string, string> {
  const h: Record<string, string> = { "RateLimit-Limit": String(r.limit), "RateLimit-Remaining": String(r.remaining) };
  if (!r.allowed) h["Retry-After"] = String(r.retryAfterSec);
  return h;
}

export function handleError(err: unknown): Response {
  if (err instanceof HttpError) return jsonError(err.status, err.code, err.message);
  if (err instanceof z.ZodError) return jsonError(400, "invalid_request", zodMessage(err));
  return jsonError(500, "internal_error", "Unexpected error");
}
