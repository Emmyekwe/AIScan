import { createHash } from "node:crypto";
import { getProfile, SCAN_TIME_BUDGET_MS, type ScanProfile } from "@/lib/config/profiles";
import { redactText } from "@/lib/security/redact";
import type { AuthorizedTarget } from "./ai-behavior";
import { buildCodeContext, buildManifestContext, collectWeb, type CollectNotes, type Fetcher } from "./collect";
import { moduleForRuleId } from "./finding";
import { gradeHeaders, type HeaderGrade } from "./http-surface";
import { OWASP_BY_CODE } from "./owasp";
import { ALL_RULES } from "./rules";
import { CONFIDENCE_FACTOR, compareFindings, priorityFor, riskGrade, riskScore, severityCounts, type RiskGrade } from "./scoring";
import type { Finding, ScanContext, ScanMode } from "./types";

export type ScanInput =
  | {
      kind: "url";
      url: string;
      mode: ScanMode;
      profile: string;
      /** Required for active checks: issued by authorizeBehaviorTarget() after the ownership gate. */
      behavior?: { target: AuthorizedTarget; protectedPaths: string[] };
      /**
       * True when the requesting user holds a fresh ownership verification for
       * this host. Only then are sensitive paths (/.env, /actuator/env, /admin…)
       * requested: on anyone else's site those checks are left out.
       */
      ownerVerified?: boolean;
    }
  | { kind: "code"; content: string; filename?: string; profile: string }
  | { kind: "manifest"; content: string; filename?: string; profile: string };

export interface ChecklistEntry {
  ruleId: string;
  title: string;
  priority: "P0" | "P1" | "P2" | "P3";
  count: number;
  position: number;
}

export interface ScanResult {
  findings: Finding[];
  riskScore: number;
  riskGrade: RiskGrade;
  summary: string;
  checklist: ChecklistEntry[];
  stats: {
    rulesRun: number;
    ruleErrors: string[];
    collect?: CollectNotes;
    discoveredDocuments?: number;
    aiEndpoints?: string[];
    language?: string;
    manifestFormat?: string;
    manifestParseError?: string;
    headerGrades?: HeaderGrade[];
    tls?: { protocol: string | null; validTo: string | null; daysRemaining: number | null; issuer: string | null } | null;
    activeRequests?: number;
  };
}

function findingId(ruleId: string, location: string, evidence: string): string {
  return `f_${createHash("sha256").update(`${ruleId}|${location}|${evidence}`).digest("hex").slice(0, 16)}`;
}

/**
 * Run every applicable rule against one context. Pure and synchronous: the
 * unit tests drive rules through this function. Evidence and locations are
 * redacted here, so nothing downstream can persist a raw secret.
 */
export function runRules(ctx: ScanContext, opts: { mode?: ScanMode; profile?: ScanProfile } = {}): { findings: Finding[]; rulesRun: number; errors: string[] } {
  const mode = opts.mode ?? (ctx.kind === "url" ? ctx.mode : "passive");
  const minFactor = CONFIDENCE_FACTOR[opts.profile?.minConfidence ?? "low"];
  const findings = new Map<string, Finding>();
  const errors: string[] = [];
  let rulesRun = 0;

  for (const rule of ALL_RULES) {
    const { meta } = rule;
    if (!meta.appliesTo.includes(ctx.kind)) continue;
    if (meta.activeOnly && mode !== "active") continue;
    rulesRun++;
    let raw;
    try {
      raw = rule.check(ctx);
    } catch (err) {
      errors.push(`${meta.id}: ${err instanceof Error ? err.message : "rule failed"}`);
      continue;
    }
    for (const r of raw) {
      const confidence = r.confidence ?? meta.confidence;
      if (CONFIDENCE_FACTOR[confidence] < minFactor) continue;
      const evidence = redactText(r.evidence).slice(0, 600);
      const affectedLocation = redactText(r.affectedLocation).slice(0, 300);
      const id = findingId(meta.id, affectedLocation, evidence);
      if (findings.has(id)) continue;
      findings.set(id, {
        id,
        ruleId: meta.id,
        module: meta.module ?? moduleForRuleId(meta.id),
        owaspCode: meta.owaspCode,
        cwe: r.cwe ?? meta.cwe ?? null,
        title: meta.title,
        severity: r.severity ?? meta.severity,
        confidence,
        evidence,
        affectedLocation,
        businessImpact: meta.businessImpact,
        stepByStepFix: meta.steps,
        patch: meta.patch,
        references: meta.references,
      });
    }
  }
  return { findings: [...findings.values()].sort(compareFindings), rulesRun, errors };
}

export function buildChecklist(findings: Finding[]): ChecklistEntry[] {
  const byRule = new Map<string, ChecklistEntry>();
  for (const f of findings) {
    if (f.severity === "info") continue;
    const existing = byRule.get(f.ruleId);
    if (existing) existing.count++;
    else byRule.set(f.ruleId, { ruleId: f.ruleId, title: f.title, priority: priorityFor(f.severity), count: 1, position: 0 });
  }
  return [...byRule.values()]
    .sort((a, b) => a.priority.localeCompare(b.priority) || b.count - a.count)
    .map((e, i) => ({ ...e, position: i }));
}

export function summarize(findings: Finding[], score: number, grade: RiskGrade): string {
  if (findings.length === 0) return "No issues detected by the enabled rules. Absence of findings is not proof of security; review the OWASP categories marked manual in the rule catalog.";
  const c = severityCounts(findings);
  const parts = (["critical", "high", "medium", "low", "info"] as const).filter((s) => c[s] > 0).map((s) => `${c[s]} ${s}`);
  const byCat = new Map<string, number>();
  for (const f of findings) if (f.severity !== "info") byCat.set(f.owaspCode, (byCat.get(f.owaspCode) ?? 0) + 1);
  const topCat = [...byCat.entries()].sort((a, b) => b[1] - a[1])[0];
  const top = findings.filter((f) => f.severity !== "info").slice(0, 3).map((f) => f.title);
  return [
    `Risk ${score}/100 (${grade}). ${findings.length} finding${findings.length === 1 ? "" : "s"}: ${parts.join(", ")}.`,
    topCat ? `Most affected area: ${topCat[0]} ${OWASP_BY_CODE[topCat[0] as keyof typeof OWASP_BY_CODE]?.name ?? ""}.` : "",
    top.length ? `Fix first: ${top.join("; ")}.` : "",
  ]
    .filter(Boolean)
    .join(" ");
}

export async function runScan(input: ScanInput, deps: { fetcher?: Fetcher } = {}): Promise<ScanResult> {
  const profile = getProfile(input.profile);
  const deadline = Date.now() + SCAN_TIME_BUDGET_MS;
  const all: Finding[] = [];
  const stats: ScanResult["stats"] = { rulesRun: 0, ruleErrors: [] };

  const absorb = (r: ReturnType<typeof runRules>) => {
    all.push(...r.findings);
    stats.rulesRun += r.rulesRun;
    stats.ruleErrors.push(...r.errors);
  };

  if (input.kind === "url") {
    const { ctx, notes, activeRequests } = await collectWeb(input.url, input.mode, profile, deps.fetcher, deadline, input.behavior, input.ownerVerified ?? false);
    absorb(runRules(ctx, { mode: input.mode, profile }));
    // Discovered OpenAPI/MCP documents get the full manifest rule set.
    for (const doc of ctx.discovered) {
      const m = buildManifestContext(doc.body, new URL(doc.path, ctx.finalUrl).toString());
      if (m.format !== "unknown") absorb(runRules(m, { profile }));
    }
    stats.collect = notes;
    stats.discoveredDocuments = ctx.discovered.length;
    stats.aiEndpoints = ctx.aiEndpoints;
    stats.headerGrades = gradeHeaders(ctx.headers, ctx.finalUrl);
    stats.tls = ctx.transport?.tls ?? null;
    if (input.mode === "active") stats.activeRequests = activeRequests;
  } else if (input.kind === "code") {
    const ctx = buildCodeContext(input.content, input.filename);
    stats.language = ctx.language;
    absorb(runRules(ctx, { profile }));
  } else {
    const ctx = buildManifestContext(input.content, input.filename);
    stats.manifestFormat = ctx.format;
    if (ctx.parseError) stats.manifestParseError = ctx.parseError.slice(0, 200);
    absorb(runRules(ctx, { profile }));
  }

  const unique = [...new Map(all.map((f) => [f.id, f])).values()].sort(compareFindings);
  const score = riskScore(unique);
  const grade = riskGrade(score, unique);
  return { findings: unique, riskScore: score, riskGrade: grade, summary: summarize(unique, score, grade), checklist: buildChecklist(unique), stats };
}
