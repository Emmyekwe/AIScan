import { describe, expect, it } from "vitest";
import { OWASP_BY_CODE } from "@/lib/scanner/owasp";
import { ALL_RULES, RULE_CATALOG } from "@/lib/scanner/rules";
import { riskGrade, riskScore } from "@/lib/scanner/scoring";
import type { safeFetch } from "@/lib/security/safeFetch";
import { HEADER_NAME, checkOwnership, metaMatches, tokenForHost, txtMatches, isVerificationFresh } from "@/lib/verification/ownership";

describe("scoring", () => {
  it("is 0 with no findings and saturates below 100", () => {
    expect(riskScore([])).toBe(0);
    const many = Array.from({ length: 50 }, (_, i) => ({ ruleId: `R${i}`, severity: "critical" as const, confidence: "high" as const }));
    expect(riskScore(many)).toBeLessThanOrEqual(100);
    expect(riskScore(many)).toBeGreaterThan(95);
  });
  it("weights severity and confidence", () => {
    const hi = riskScore([{ ruleId: "a", severity: "high", confidence: "high" }]);
    const lo = riskScore([{ ruleId: "a", severity: "high", confidence: "low" }]);
    const med = riskScore([{ ruleId: "a", severity: "medium", confidence: "high" }]);
    expect(hi).toBeGreaterThan(lo);
    expect(hi).toBeGreaterThan(med);
  });
  it("gives diminishing weight to repeats of the same rule", () => {
    const one = riskScore([{ ruleId: "a", severity: "low", confidence: "high" }]);
    const tenSame = riskScore(Array.from({ length: 10 }, () => ({ ruleId: "a", severity: "low" as const, confidence: "high" as const })));
    const tenDistinct = riskScore(Array.from({ length: 10 }, (_, i) => ({ ruleId: `r${i}`, severity: "low" as const, confidence: "high" as const })));
    expect(tenSame).toBeGreaterThan(one);
    expect(tenSame).toBeLessThan(tenDistinct);
  });
  it("grades any critical as Critical", () => {
    expect(riskGrade(5, [{ severity: "critical" }])).toBe("Critical");
    expect(riskGrade(0, [])).toBe("Minimal");
  });
});

describe("rule catalog", () => {
  it("has unique ids, valid OWASP codes and complete remediation", () => {
    const seen = new Set<string>();
    for (const r of RULE_CATALOG) {
      expect(seen.has(r.id)).toBe(false);
      seen.add(r.id);
      expect(OWASP_BY_CODE[r.owaspCode]).toBeDefined();
      expect(r.steps.length).toBeGreaterThan(0);
      expect(r.patch.code.length).toBeGreaterThan(0);
      expect(r.businessImpact.length).toBeGreaterThan(10);
    }
    expect(ALL_RULES.length).toBe(RULE_CATALOG.length);
  });
});

describe("ownership verification", () => {
  const U = "user-1";
  it("derives a stable, host-specific token", () => {
    expect(tokenForHost("Example.COM.", U)).toBe(tokenForHost("example.com", U));
    expect(tokenForHost("a.example.com", U)).not.toBe(tokenForHost("b.example.com", U));
  });
  it("gives each user a different token for the same host", () => {
    expect(tokenForHost("example.com", "user-a")).not.toBe(tokenForHost("example.com", "user-b"));
  });
  it("matches meta tags regardless of attribute order", () => {
    const t = tokenForHost("example.com", U);
    expect(metaMatches(`<meta content="${t}" name="scanai-verify">`, t)).toBe(true);
    expect(metaMatches(`<meta name="scanai-verify" content="wrong">`, t)).toBe(false);
  });
  it("matches split TXT records", () => {
    const t = tokenForHost("example.com", U);
    expect(txtMatches([["unrelated"], [t.slice(0, 10), t.slice(10)]], t)).toBe(true);
    expect(txtMatches([["nope"]], t)).toBe(false);
  });
  describe("checkOwnership over HTTP", () => {
    const t = tokenForHost("owned.example.com", U);
    const page = (finalUrl: string): typeof safeFetch => async (url) => ({
      url,
      finalUrl,
      status: 200,
      headers: { [HEADER_NAME]: t },
      body: `<meta name="scanai-verify" content="${t}">`,
      truncated: false,
      redirects: finalUrl === url ? [] : [finalUrl],
      bytes: 0,
    });

    it.each(["meta", "header"] as const)("rejects %s proof served after a cross-host redirect", async (method) => {
      const r = await checkOwnership("owned.example.com", U, method, { fetcher: page("https://attacker.example.net/") });
      expect(r.ok).toBe(false);
      expect(r.detail).toMatch(/redirects to attacker\.example\.net/);
    });

    it.each(["meta", "header"] as const)("accepts %s proof after a same-host redirect", async (method) => {
      const r = await checkOwnership("owned.example.com", U, method, { fetcher: page("https://owned.example.com/en/") });
      expect(r.ok).toBe(true);
    });
  });

  it("expires verification after the TTL", () => {
    const now = new Date("2026-06-01T00:00:00Z");
    expect(isVerificationFresh(new Date("2026-05-20T00:00:00Z"), now)).toBe(true);
    expect(isVerificationFresh(new Date("2026-04-01T00:00:00Z"), now)).toBe(false);
    expect(isVerificationFresh(null, now)).toBe(false);
  });
});
