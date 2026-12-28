import { handleError, jsonError, limit, rateHeaders, readJson, requireCaller, type Caller } from "@/lib/api/http";
import { getProvider, ProviderDisabledError } from "@/lib/llm";
import { getScan, saveAiSummary } from "@/lib/scans/repository";
import { log } from "@/lib/security/logger";
import { rateLimitConfig } from "@/lib/security/rateLimit";

export async function POST(req: Request, ctx: RouteContext<"/api/scans/[id]/summary">) {
  let caller: Caller;
  try {
    caller = await requireCaller(req);
    await readJson(req); // enforce JSON content-type (CSRF guard); body unused
  } catch (err) {
    return handleError(err);
  }
  const provider = getProvider();
  if (!provider.enabled) return jsonError(409, "provider_disabled", new ProviderDisabledError().message);

  const rl = await limit("summary", caller, rateLimitConfig().summaryPerMin);
  if (!rl.allowed) return jsonError(429, "rate_limited", `Try again in ${rl.retryAfterSec}s.`, {}, rateHeaders(rl));

  const { id } = await ctx.params;
  const scan = await getScan(id, caller.user.id);
  if (!scan) return jsonError(404, "not_found", "Scan not found");
  if (scan.status !== "completed") return jsonError(409, "scan_not_complete", "Scan has not completed");

  try {
    const summary = await provider.summarize({
      targetLabel: scan.target.label,
      riskScore: scan.riskScore ?? 0,
      riskGrade: scan.riskGrade ?? "n/a",
      findings: scan.findings.map(({ ruleId, owaspCode, title, severity, confidence, evidence, affectedLocation }) => ({ ruleId, owaspCode, title, severity, confidence, evidence, affectedLocation })),
    });
    await saveAiSummary(id, caller.user.id, summary);
    return Response.json({ summary });
  } catch (err) {
    log.warn("ai summary failed", { id, error: err instanceof Error ? err.message : String(err) });
    return jsonError(502, "summary_failed", "Could not generate an AI summary. The deterministic summary is unaffected.");
  }
}
