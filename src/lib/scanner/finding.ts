import { z } from "zod";
import { redactText } from "@/lib/security/redact";
import { SCANNER_MODULES, SEVERITIES, type Finding } from "./types";

/**
 * The normalised, public shape every scanner module's findings are reported
 * in (JSON export, API). Internally the engine keeps the richer `Finding`
 * (rule id, references); `toScanFinding` is the one projection between them,
 * and it redacts again so nothing that reaches this shape can carry a secret.
 */
export const ScanFindingSchema = z.object({
  id: z.string().min(1),
  module: z.enum(SCANNER_MODULES as [string, ...string[]]),
  ruleId: z.string().min(1),
  owaspCode: z.string().regex(/^(LLM(0[1-9]|10)|WEB|INFRA)$/),
  cwe: z
    .string()
    .regex(/^CWE-\d+$/)
    .nullable(),
  severity: z.enum(SEVERITIES as [string, ...string[]]),
  confidence: z.enum(["high", "medium", "low"]),
  title: z.string().min(1),
  /** Redacted. */
  evidence: z.string(),
  location: z.string(),
  impact: z.string(),
  remediation: z.array(z.string()),
  patch: z.object({ language: z.string(), code: z.string() }),
});

export type ScanFinding = z.infer<typeof ScanFindingSchema>;

export function toScanFinding(f: Finding): ScanFinding {
  return ScanFindingSchema.parse({
    id: f.id,
    module: f.module,
    ruleId: f.ruleId,
    owaspCode: f.owaspCode,
    cwe: f.cwe ?? null,
    severity: f.severity,
    confidence: f.confidence,
    title: f.title,
    evidence: redactText(f.evidence),
    location: redactText(f.affectedLocation),
    impact: f.businessImpact,
    remediation: f.stepByStepFix,
    patch: f.patch,
  });
}

/** Module for findings stored before the column existed (derived from the rule id prefix). */
export function moduleForRuleId(ruleId: string): Finding["module"] {
  if (/^(HDR|WEB|TLS|EXP)-/.test(ruleId)) return "http-surface";
  if (/^ACT-/.test(ruleId)) return "ai-behavior";
  if (/^(MAN|CFG)-/.test(ruleId)) return "static-config";
  return "code";
}
