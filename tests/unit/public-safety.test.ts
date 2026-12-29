import { afterEach, describe, expect, it, vi } from "vitest";
import { CONSENT_MESSAGE, ScanRequest } from "@/lib/scans/schemas";

vi.mock("@/lib/db", () => ({ prisma: {} }));

describe("website scans require the requester's permission statement", () => {
  const base = { kind: "url", url: "https://example.com/" };

  it("refuses a URL scan without consent", () => {
    for (const body of [base, { ...base, consent: false }]) {
      const r = ScanRequest.safeParse(body);
      expect(r.success).toBe(false);
      expect(r.error?.issues.map((i) => i.message)).toContain(CONSENT_MESSAGE);
    }
  });

  it("accepts a URL scan with consent, and code scans need none", () => {
    expect(ScanRequest.safeParse({ ...base, consent: true }).success).toBe(true);
    expect(ScanRequest.safeParse({ kind: "code", content: "x" }).success).toBe(true);
  });
});

describe("scan report retention", () => {
  afterEach(() => vi.unstubAllEnvs());

  it("defaults to 30 days and clamps configured values", async () => {
    const { scanRetentionDays, retentionCutoff } = await import("@/lib/scans/retention");
    vi.stubEnv("SCAN_RETENTION_DAYS", "");
    expect(scanRetentionDays()).toBe(30); // an empty value means the default, not 0 days
    vi.stubEnv("SCAN_RETENTION_DAYS", "nonsense");
    expect(scanRetentionDays()).toBe(30);
    vi.stubEnv("SCAN_RETENTION_DAYS", "9999");
    expect(scanRetentionDays()).toBe(365);
    vi.stubEnv("SCAN_RETENTION_DAYS", "7");
    const now = new Date("2026-12-29T00:00:00Z");
    expect(retentionCutoff(now).toISOString()).toBe("2026-12-22T00:00:00.000Z");
  });
});
