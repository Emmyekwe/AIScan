import type { Confidence } from "@/lib/scanner/types";

export interface ScanProfile {
  id: "quick" | "standard" | "deep";
  name: string;
  description: string;
  /** External same-site scripts fetched from the page. */
  maxScripts: number;
  maxScriptBytes: number;
  /** Findings below this confidence are dropped. */
  minConfidence: Confidence;
  /** Passive discovery of well-known AI/API documents. */
  discovery: boolean;
  /** Active probes: max AI endpoints tested (verified targets only). */
  maxProbeEndpoints: number;
  burstSize: number;
}

export const SCAN_PROFILES: ScanProfile[] = [
  {
    id: "quick",
    name: "Quick",
    description: "Headers, page HTML and a few scripts. High/medium-confidence findings only.",
    maxScripts: 3,
    maxScriptBytes: 256 * 1024,
    minConfidence: "medium",
    discovery: false,
    maxProbeEndpoints: 1,
    burstSize: 5,
  },
  {
    id: "standard",
    name: "Standard",
    description: "Headers, HTML, up to 8 same-site scripts, well-known AI documents. All confidence levels.",
    maxScripts: 8,
    maxScriptBytes: 512 * 1024,
    minConfidence: "low",
    discovery: true,
    maxProbeEndpoints: 2,
    burstSize: 8,
  },
  {
    id: "deep",
    name: "Deep",
    description: "Up to 15 scripts and 3 probed endpoints. Slower; use on your own properties.",
    maxScripts: 15,
    maxScriptBytes: 768 * 1024,
    minConfidence: "low",
    discovery: true,
    maxProbeEndpoints: 3,
    burstSize: 10,
  },
];

export const PROFILE_IDS = ["quick", "standard", "deep"] as const;

export function getProfile(id: string): ScanProfile {
  return SCAN_PROFILES.find((p) => p.id === id) ?? SCAN_PROFILES[1];
}

export const CONTENT_MAX_BYTES = 256 * 1024;
export const SCAN_TIME_BUDGET_MS = 25_000;
