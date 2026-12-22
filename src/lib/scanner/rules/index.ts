import type { Rule, RuleMeta, ScanContext } from "../types";
import { activeRules } from "./active";
import { codeRules } from "./code";
import { manifestRules } from "./manifest";
import { webRules } from "./web";

export const ALL_RULES = [...webRules, ...activeRules, ...codeRules, ...manifestRules] as unknown as Rule<ScanContext>[];

export const RULE_CATALOG: RuleMeta[] = ALL_RULES.map((r) => r.meta);

export const RULES_BY_ID = new Map(ALL_RULES.map((r) => [r.meta.id, r]));

// Fail fast on duplicate IDs at module load (caught by unit tests too).
if (RULES_BY_ID.size !== ALL_RULES.length) {
  throw new Error("Duplicate rule IDs in scanner catalog");
}
