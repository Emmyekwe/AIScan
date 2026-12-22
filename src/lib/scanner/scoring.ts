import type { Confidence, Finding, Severity } from "./types";
import { SEVERITIES } from "./types";

export const SEVERITY_WEIGHT: Record<Severity, number> = {
  critical: 40,
  high: 20,
  medium: 8,
  low: 3,
  info: 0,
};

export const CONFIDENCE_FACTOR: Record<Confidence, number> = {
  high: 1,
  medium: 0.7,
  low: 0.4,
};

export type RiskGrade = "Critical" | "High" | "Elevated" | "Low" | "Minimal";

/**
 * 0-100 risk score (higher is worse). Weighted findings are summed then put
 * through a saturating curve so one critical lands ~49 and the score never
 * exceeds 100 regardless of finding count. Repeated hits of the same rule add
 * diminishing weight so one noisy rule cannot dominate.
 */
export function riskScore(findings: Pick<Finding, "ruleId" | "severity" | "confidence">[]): number {
  const perRule = new Map<string, number>();
  let total = 0;
  for (const f of findings) {
    const n = perRule.get(f.ruleId) ?? 0;
    perRule.set(f.ruleId, n + 1);
    const decay = 1 / (n + 1);
    total += SEVERITY_WEIGHT[f.severity] * CONFIDENCE_FACTOR[f.confidence] * decay;
  }
  return Math.round(100 * (1 - Math.exp(-total / 60)));
}

export function riskGrade(score: number, findings: Pick<Finding, "severity">[]): RiskGrade {
  if (findings.some((f) => f.severity === "critical") || score >= 70) return "Critical";
  if (score >= 40) return "High";
  if (score >= 15) return "Elevated";
  if (score > 0) return "Low";
  return "Minimal";
}

export function severityCounts(findings: Pick<Finding, "severity">[]): Record<Severity, number> {
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;
  for (const f of findings) counts[f.severity] += 1;
  return counts;
}

export function compareFindings(a: Pick<Finding, "severity" | "confidence">, b: Pick<Finding, "severity" | "confidence">) {
  const s = SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity);
  if (s !== 0) return s;
  return CONFIDENCE_FACTOR[b.confidence] - CONFIDENCE_FACTOR[a.confidence];
}

export function priorityFor(severity: Severity): "P0" | "P1" | "P2" | "P3" {
  return severity === "critical" ? "P0" : severity === "high" ? "P1" : severity === "medium" ? "P2" : "P3";
}
