import { httpSurfaceRules } from "../http-surface";
import type { Rule, RuleMeta, ScanContext, ScannerModule } from "../types";
import { activeRules } from "./active";
import { codeRules } from "./code";
import { configRules } from "./config";
import { manifestRules } from "./manifest";
import { webRules } from "./web";

/** Stamp each rule with the scanner module it belongs to. */
function tag<C extends ScanContext>(rules: Rule<C>[], module: ScannerModule): Rule<ScanContext>[] {
  return rules.map((r) => ({ ...r, meta: { ...r.meta, module } })) as unknown as Rule<ScanContext>[];
}

export const ALL_RULES: Rule<ScanContext>[] = [
  ...tag(httpSurfaceRules, "http-surface"),
  ...tag(webRules, "http-surface"),
  ...tag(activeRules, "ai-behavior"),
  ...tag(codeRules, "code"),
  ...tag(manifestRules, "static-config"),
  ...tag(configRules, "static-config"),
];

export const RULE_CATALOG: RuleMeta[] = ALL_RULES.map((r) => r.meta);

export const RULES_BY_ID = new Map(ALL_RULES.map((r) => [r.meta.id, r]));

// Fail fast on duplicate IDs at module load (caught by unit tests too).
if (RULES_BY_ID.size !== ALL_RULES.length) {
  throw new Error("Duplicate rule IDs in scanner catalog");
}
