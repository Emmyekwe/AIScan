import type { OwaspCode } from "./types";

/**
 * OWASP Top 10 for LLM Applications, 2025 edition (the latest list we could
 * confirm). Codes are kept in this one file so a future revision is a data
 * change, not a refactor.
 */
export interface OwaspCategory {
  code: OwaspCode;
  name: string;
  summary: string;
  url: string;
  /** Some categories need human review rather than static detection. */
  automation: "automated" | "partial" | "manual";
}

const BASE = "https://genai.owasp.org/llmrisk";

export const OWASP_CATEGORIES: OwaspCategory[] = [
  { code: "LLM01", name: "Prompt Injection", summary: "Untrusted input changes model behaviour: direct user prompts, or indirect content such as tool descriptions, documents and web pages.", url: `${BASE}/llm01-prompt-injection/`, automation: "automated" },
  { code: "LLM02", name: "Sensitive Information Disclosure", summary: "Keys, PII, internal data or credentials exposed through prompts, client bundles, responses or errors.", url: `${BASE}/llm022025-sensitive-information-disclosure/`, automation: "automated" },
  { code: "LLM03", name: "Supply Chain", summary: "Unpinned or untrusted models, packages, MCP servers and plugins that run with your privileges.", url: `${BASE}/llm032025-supply-chain/`, automation: "automated" },
  { code: "LLM04", name: "Data and Model Poisoning", summary: "Manipulated training, fine-tuning or retrieval data. A data-provenance control that needs manual review; unsafe model loaders are covered under LLM03.", url: `${BASE}/llm042025-data-and-model-poisoning/`, automation: "manual" },
  { code: "LLM05", name: "Improper Output Handling", summary: "Model output reaching eval, shells, SQL or the DOM without validation or encoding.", url: `${BASE}/llm052025-improper-output-handling/`, automation: "automated" },
  { code: "LLM06", name: "Excessive Agency", summary: "Tools with more capability, permission or autonomy than the task needs, or no human confirmation for destructive actions.", url: `${BASE}/llm062025-excessive-agency/`, automation: "automated" },
  { code: "LLM07", name: "System Prompt Leakage", summary: "System prompts that ship to clients, can be echoed back, or contain secrets and access rules.", url: `${BASE}/llm072025-system-prompt-leakage/`, automation: "automated" },
  { code: "LLM08", name: "Vector and Embedding Weaknesses", summary: "Retrieval without tenant isolation or access filtering, leaking data across users.", url: `${BASE}/llm082025-vector-and-embedding-weaknesses/`, automation: "partial" },
  { code: "LLM09", name: "Misinformation", summary: "Ungrounded output presented as fact. Requires evaluation and UX review; not statically detectable.", url: `${BASE}/llm092025-misinformation/`, automation: "manual" },
  { code: "LLM10", name: "Unbounded Consumption", summary: "No token caps, timeouts, auth or rate limits on model-backed endpoints, enabling cost and capacity abuse.", url: `${BASE}/llm102025-unbounded-consumption/`, automation: "automated" },
  { code: "WEB", name: "Web hardening (AI-compounding)", summary: "Classic web controls (CSP, CORS, Referrer-Policy, framing) whose absence turns model-output bugs into exploitable ones.", url: "https://owasp.org/www-project-secure-headers/", automation: "automated" },
  { code: "INFRA", name: "Deployment hardening", summary: "Container, orchestration and web-server settings (root users, privileged pods, broad mounts, RBAC wildcards, debug flags) that decide how far a compromised AI service can reach. Each finding also carries a CWE.", url: "https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html", automation: "automated" },
];

export const OWASP_BY_CODE = Object.fromEntries(OWASP_CATEGORIES.map((c) => [c.code, c])) as Record<
  OwaspCode,
  OwaspCategory
>;
