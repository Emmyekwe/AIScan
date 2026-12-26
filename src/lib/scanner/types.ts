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
  | "WEB"
  | "INFRA";

/** Which scanner engine produced a finding. */
export type ScannerModule = "http-surface" | "static-config" | "ai-behavior" | "code";
export const SCANNER_MODULES: ScannerModule[] = ["http-surface", "static-config", "ai-behavior", "code"];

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
  /** Set for every rule by rules/index.ts from the list it belongs to. */
  module?: ScannerModule;
  /** Primary CWE, e.g. "CWE-798". A finding can override it. */
  cwe?: string;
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
  cwe?: string;
}

export interface Finding {
  id: string;
  ruleId: string;
  module: ScannerModule;
  owaspCode: OwaspCode;
  cwe: string | null;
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
  kind:
    | "cors_preflight"
    | "malformed_body"
    | "empty_body"
    | "wrong_content_type"
    | "canary_prompt"
    | "auth_missing"
    | "auth_invalid"
    | "burst";
  /** The endpoint was declared protected (by the user or an OpenAPI security requirement). */
  expectsAuth?: boolean;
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
  /** HTTPS enforcement and TLS details (absent when not collected). */
  transport?: TransportInfo;
  /** Passive GETs to commonly exposed paths (absent when discovery is off). */
  exposedRoutes?: RouteProbe[];
}

export interface TlsDetails {
  protocol: string | null;
  validTo: string | null;
  daysRemaining: number | null;
  issuer: string | null;
}

export interface TransportInfo {
  /** Result of GET http://host/ with redirects off. null when not checked or unreachable. */
  plainHttp: { status: number; location: string | null } | null;
  tls: TlsDetails | null;
}

export interface RouteProbe {
  path: string;
  status: number;
  contentType: string;
  /** First 4 KB only. Never persisted; rules redact what they quote. */
  body: string;
  /** Looks like the site's catch-all response rather than a real page at this path. */
  softNotFound: boolean;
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
  format: ConfigFormat;
  /** First document (JSON or YAML), or null. */
  parsed: unknown;
  /** Every YAML/JSON document with a path→line lookup. Empty for line-based formats. */
  docs: YamlDoc[];
  /** Why YAML/JSON parsing failed (e.g. alias limit), when it did. */
  parseError?: string | null;
}

export type ConfigFormat = "openapi" | "mcp" | "dockerfile" | "compose" | "k8s" | "nginx" | "apache" | "env" | "unknown";

export interface YamlDoc {
  value: unknown;
  /** 1-based line of the node at this path, or of the nearest ancestor that exists. */
  line(path: Array<string | number>): number;
}

export type ScanContext = WebContext | CodeContext | ManifestContext;

export interface Rule<C extends ScanContext = ScanContext> {
  meta: RuleMeta;
  check(ctx: C): RawFinding[];
}
