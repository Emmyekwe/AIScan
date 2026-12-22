export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "high" | "medium" | "low";
export type TargetKind = "url" | "code" | "manifest";
export type ScanMode = "passive" | "active";

export type OwaspCode =
  | "LLM01"
  | "LLM02"
  | "LLM03"
  | "LLM04"
  | "LLM05"
  | "LLM06"
  | "LLM07"
  | "LLM08"
  | "LLM09"
  | "LLM10"
  | "WEB";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export interface Patch {
  language: string;
  code: string;
}

export interface RuleMeta {
  id: string;
  title: string;
  owaspCode: OwaspCode;
  severity: Severity;
  confidence: Confidence;
  appliesTo: TargetKind[];
  /** Only runs when the scan is active (verified ownership + consent). */
  activeOnly?: boolean;
  description: string;
  businessImpact: string;
  steps: string[];
  patch: Patch;
  references: string[];
}

/** What a rule emits. Engine merges it with RuleMeta to build a Finding. */
export interface RawFinding {
  evidence: string;
  affectedLocation: string;
  severity?: Severity;
  confidence?: Confidence;
}

export interface Finding {
  id: string;
  ruleId: string;
  owaspCode: OwaspCode;
  title: string;
  severity: Severity;
  confidence: Confidence;
  evidence: string;
  affectedLocation: string;
  businessImpact: string;
  stepByStepFix: string[];
  patch: Patch;
  references: string[];
}

// ---------------------------------------------------------------- contexts

export interface FetchedScript {
  url: string;
  body: string;
}

export interface ProbeExchange {
  endpoint: string;
  kind: "cors_preflight" | "malformed_body" | "canary_prompt" | "burst";
  status: number;
  headers: Record<string, string>;
  body: string;
}

export interface WebContext {
  kind: "url";
  mode: ScanMode;
  url: string;
  finalUrl: string;
  status: number;
  headers: Record<string, string>;
  html: string;
  scripts: FetchedScript[];
  /** Well-known AI/API documents found during passive discovery. */
  discovered: Array<{ path: string; status: number; body: string }>;
  /** Same-origin endpoints that look like AI/chat APIs. */
  aiEndpoints: string[];
  probes: ProbeExchange[];
}

export interface CodeContext {
  kind: "code";
  filename: string;
  language: "typescript" | "javascript" | "python" | "other";
  content: string;
}

export interface ManifestContext {
  kind: "manifest";
  filename: string;
  content: string;
  format: "openapi" | "mcp" | "unknown";
  parsed: unknown;
}

export type ScanContext = WebContext | CodeContext | ManifestContext;

export interface Rule<C extends ScanContext = ScanContext> {
  meta: RuleMeta;
  check(ctx: C): RawFinding[];
}
