import { z } from "zod";
import type { Finding } from "@/lib/scanner/types";

export const ThreatSummarySchema = z.object({
  executiveSummary: z.string().max(2000),
  attackNarrative: z.string().max(2000),
  prioritizedActions: z.array(z.string().max(400)).max(8),
});
export type ThreatSummary = z.infer<typeof ThreatSummarySchema>;

export interface SummaryInput {
  targetLabel: string;
  riskScore: number;
  riskGrade: string;
  /** Already redacted by the engine; the provider redacts again defensively. */
  findings: Pick<Finding, "ruleId" | "owaspCode" | "title" | "severity" | "confidence" | "evidence" | "affectedLocation">[];
}

/**
 * Optional LLM assistance. Scanners stay deterministic; providers only write
 * narrative on top of findings that already exist, never create findings.
 */
export interface LLMProvider {
  readonly id: string;
  readonly enabled: boolean;
  /** Human-readable credential status; never includes the credential. */
  status(): string;
  summarize(input: SummaryInput): Promise<ThreatSummary>;
}

export class ProviderDisabledError extends Error {
  constructor() {
    super("LLM provider is not configured. Set LLM_PROVIDER=anthropic and credentials to enable AI summaries.");
    this.name = "ProviderDisabledError";
  }
}
