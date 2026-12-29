import { HttpError, handleError, jsonError, limit, rateHeaders, readJson, requireCaller, type Caller } from "@/lib/api/http";
import { getVerification, upsertVerification } from "@/lib/scans/repository";
import { VerifyRequest } from "@/lib/scans/schemas";
import { rateLimitConfig } from "@/lib/security/rateLimit";
import { SsrfError, resolvePublicAddresses } from "@/lib/security/ssrf";
import { checkOwnership, instructions, isVerificationFresh, normalizeHost, VERIFY_TTL_DAYS } from "@/lib/verification/ownership";

export async function POST(req: Request) {
  let caller: Caller;
  try {
    caller = await requireCaller(req);
  } catch (err) {
    return handleError(err);
  }
  const rl = await limit("verify", caller, rateLimitConfig().verifyPerMin);
  if (!rl.allowed) return jsonError(429, "rate_limited", `Try again in ${rl.retryAfterSec}s.`, {}, rateHeaders(rl));

  try {
    const userId = caller.user.id;
    const body = VerifyRequest.parse(await readJson(req));
    const host = normalizeHost(new URL(body.url).hostname);
    await resolvePublicAddresses(host);
    const how = instructions(host, userId);

    if (body.action === "issue") {
      const existing = await getVerification(userId, host);
      await upsertVerification(userId, host, how.token, null);
      return Response.json({ host, verified: isVerificationFresh(existing?.verifiedAt), ttlDays: VERIFY_TTL_DAYS, instructions: how });
    }

    if (!body.method) throw new HttpError(400, "method_required", "Choose dns, meta or header");
    const result = await checkOwnership(host, userId, body.method);
    if (result.ok) await upsertVerification(userId, host, how.token, { method: body.method });
    return Response.json({ host, verified: result.ok, detail: result.detail });
  } catch (err) {
    if (err instanceof SsrfError) return jsonError(422, err.code, err.message);
    return handleError(err);
  }
}
