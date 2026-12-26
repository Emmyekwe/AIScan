import { describe, expect, it } from "vitest";
import { buildCodeContext } from "@/lib/scanner/collect";
import { runRules } from "@/lib/scanner/engine";
import { ScanFindingSchema, moduleForRuleId, toScanFinding } from "@/lib/scanner/finding";
import { RULE_CATALOG } from "@/lib/scanner/rules";
import { SAMPLE_CODE_PY, SAMPLE_CODE_TS, SAMPLE_DOCKERFILE, SAMPLE_K8S, SAMPLE_MCP, SAMPLE_NGINX, SAMPLE_OPENAPI } from "@/lib/samples";
import { buildConfigContext } from "@/lib/scanner/static-configs";
import type { Finding } from "@/lib/scanner/types";

const AWS = ["AKIA", "Z7QW3RT5YU8IOP2A"].join("");
const ANTHROPIC = ["sk", "ant", "api03", "Qx7Lp2Vn8Rt4Ws6Yb1Zc9Fh5Jk0MgDd3Ee"].join("-");
const STRIPE = ["sk", "live", "51HqZx8Kp2Lm4Nv6Rt0Wy9Ab"].join("_");
const BEARER = ["Bearer", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlLXZhbHVl"].join(" ");

describe("ScanFinding (normalised output)", () => {
  const all = [
    ...runRules(buildCodeContext(SAMPLE_CODE_TS, "route.ts")).findings,
    ...runRules(buildCodeContext(SAMPLE_CODE_PY, "app.py")).findings,
    ...[SAMPLE_MCP, SAMPLE_OPENAPI].flatMap((c) => runRules(buildConfigContext(c)).findings),
    ...runRules(buildConfigContext(SAMPLE_DOCKERFILE, "Dockerfile")).findings,
    ...runRules(buildConfigContext(SAMPLE_K8S, "k8s.yaml")).findings,
    ...runRules(buildConfigContext(SAMPLE_NGINX, "nginx.conf")).findings,
  ];

  it("every engine finding converts to a valid ScanFinding", () => {
    expect(all.length).toBeGreaterThan(30);
    for (const f of all) expect(() => ScanFindingSchema.parse(toScanFinding(f))).not.toThrow();
  });

  it("carries the fields the spec names", () => {
    const s = toScanFinding(all[0]);
    expect(Object.keys(s).sort()).toEqual(["confidence", "cwe", "evidence", "id", "impact", "location", "module", "owaspCode", "patch", "remediation", "ruleId", "severity", "title"]);
  });

  it("re-redacts evidence and location even if a rule forgot to", () => {
    const leaky: Finding = {
      ...all[0],
      evidence: `key=${AWS} auth: ${ANTHROPIC} stripe ${STRIPE} Authorization: ${BEARER}`,
      affectedLocation: `https://x.example.com/?k=${ANTHROPIC}`,
    };
    const json = JSON.stringify(toScanFinding(leaky));
    for (const secret of [AWS, ANTHROPIC, STRIPE, BEARER.split(" ")[1]]) expect(json).not.toContain(secret);
    expect(json).toContain("[REDACTED:");
  });

  it("every rule has a module, and almost every rule a CWE", () => {
    expect(RULE_CATALOG.every((r) => r.module)).toBe(true);
    const missing = RULE_CATALOG.filter((r) => !r.cwe).map((r) => r.id);
    // Informational inventory rules have no single weakness.
    expect(missing).toEqual(["WEB-AI-ENDPOINTS"]);
    expect(RULE_CATALOG.every((r) => !r.cwe || /^CWE-\d+$/.test(r.cwe))).toBe(true);
  });

  it("derives a module for findings stored before the column existed", () => {
    expect(moduleForRuleId("HDR-CSP-MISSING")).toBe("http-surface");
    expect(moduleForRuleId("EXP-METRICS")).toBe("http-surface");
    expect(moduleForRuleId("ACT-UNAUTH-AI")).toBe("ai-behavior");
    expect(moduleForRuleId("MAN-MCP-UNPINNED")).toBe("static-config");
    expect(moduleForRuleId("CFG-PRIVILEGED")).toBe("static-config");
    expect(moduleForRuleId("CODE-OUTPUT-EXEC")).toBe("code");
  });
});

describe("generic credentials (no vendor prefix) never reach evidence", () => {
  // Same shape as a real-world miss: a 32-char hex key assigned in a bundle.
  const GENERIC = "aacb0014b3334f1d90ce4a04de5a4f9e";

  it("in a client bundle", () => {
    const ctx = {
      kind: "url" as const,
      mode: "passive" as const,
      url: "https://app.example.com/",
      finalUrl: "https://app.example.com/",
      status: 200,
      headers: {},
      html: "",
      scripts: [{ url: "https://app.example.com/main.js", body: `const cfg={apiKey:"${GENERIC}",region:"eu"}` }],
      discovered: [],
      aiEndpoints: [],
      probes: [],
    };
    const f = runRules(ctx).findings.filter((x) => x.ruleId === "WEB-CLIENT-SECRET");
    expect(f).toHaveLength(1);
    expect(f[0].evidence).toContain("[REDACTED:generic_secret]");
    expect(JSON.stringify(f)).not.toContain(GENERIC);
  });

  it("in pasted code", () => {
    const f = runRules(buildCodeContext(`const API_KEY = "${GENERIC}";\n`, "config.ts")).findings;
    expect(f.length).toBeGreaterThan(0);
    expect(JSON.stringify(f)).not.toContain(GENERIC);
  });

  it("in an error response", async () => {
    const { detectLeaks } = await import("@/lib/scanner/probes");
    expect(JSON.stringify(detectLeaks(`{"token": "${["ghp", "Zq3xV9mK2pL7wR4tY8uN1bC6dF0gH5jA1b2c"].join("_")}"}`))).not.toMatch(/Zq3xV9mK2pL7/);
  });
});
