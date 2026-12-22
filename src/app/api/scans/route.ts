import { HttpError, handleError, jsonError, limit, rateHeaders, readJson, requireCaller, type Caller } from "@/lib/api/http";
import { runScan, type ScanInput } from "@/lib/scanner/engine";
import { completeScan, createScanRecord, failScan, getVerification, listRecentScans } from "@/lib/scans/repository";
import { ScanRequest } from "@/lib/scans/schemas";
import { log } from "@/lib/security/logger";
import { rateLimitConfig } from "@/lib/security/rateLimit";
import { SsrfError, resolvePublicAddresses } from "@/lib/security/ssrf";
import { isVerificationFresh, normalizeHost } from "@/lib/verification/ownership";

export async function GET(req: Request) {
  try {
    const { user } = await requireCaller(req);
    return Response.json({ scans: await listRecentScans(user.id, 25) });
  } catch (err) {
    return handleError(err);
  }
}

export async function POST(req: Request) {
  let caller: Caller;
  try {
    caller = await requireCaller(req);
  } catch (err) {
    return handleError(err);
  }
  const cfg = rateLimitConfig();
  const rl = limit("scan", caller, caller.hasApiKey ? cfg.scansPerMinApiKey : cfg.scansPerMin);
  if (!rl.allowed) return jsonError(429, "rate_limited", `Too many scans. Try again in ${rl.retryAfterSec}s.`, {}, rateHeaders(rl));

  let input: ScanInput;
  try {
    const body = ScanRequest.parse(await readJson(req));
    if (body.kind === "url") {
      const host = normalizeHost(new URL(body.url).hostname);
      // Resolve now so private/reserved targets are rejected before any record is written.
      await resolvePublicAddresses(host);
      if (body.mode === "active") {
        if (!body.consent) throw new HttpError(403, "consent_required", "Active checks require you to confirm you are authorised to test this target.");
        // The verification must be this user's own.
        const v = await getVerification(caller.user.id, host);
        if (!isVerificationFresh(v?.verifiedAt)) {
          throw new HttpError(403, "verification_required", `Verify ownership of ${host} before running active checks.`);
        }
      }
      input = { kind: "url", url: body.url, mode: body.mode, profile: body.profile };
    } else {
      input = { kind: body.kind, content: body.content, filename: body.filename, profile: body.profile };
    }
  } catch (err) {
    if (err instanceof SsrfError) return jsonError(422, err.code, err.message);
    return handleError(err);
  }

  const started = Date.now();
  const id = await createScanRecord(input, caller.requesterHash, caller.user.id);
  try {
    const result = await runScan(input);
    await completeScan(id, result, Date.now() - started);
    log.info("scan completed", { id, kind: input.kind, findings: result.findings.length, ms: Date.now() - started });
    return Response.json({ id, status: "completed", riskScore: result.riskScore }, { status: 201, headers: rateHeaders(rl) });
  } catch (err) {
    const message = err instanceof SsrfError ? err.message : err instanceof Error ? `Scan failed: ${err.message}` : "Scan failed";
    await failScan(id, message, Date.now() - started);
    log.warn("scan failed", { id, kind: input.kind, error: message });
    return Response.json({ id, status: "failed", error: { code: err instanceof SsrfError ? err.code : "scan_failed", message } }, { status: 201, headers: rateHeaders(rl) });
  }
}
