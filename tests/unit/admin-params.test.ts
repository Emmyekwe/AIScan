import { describe, expect, it } from "vitest";
import { parsePage, parseScanFilter, parseUserFilter, withParams } from "@/lib/admin/params";

describe("admin search params", () => {
  it("parses valid user filters", () => {
    expect(parseUserFilter({ q: "  ada ", role: "admin", status: "suspended", page: "3" })).toEqual({ q: "ada", role: "admin", status: "suspended", page: 3 });
  });

  it("drops invalid values instead of failing", () => {
    expect(parseUserFilter({ role: "root", status: ["x"], page: "-2", q: "   " })).toEqual({ q: undefined, role: undefined, status: undefined, page: 1 });
    expect(parsePage({ page: "abc" })).toBe(1);
    expect(parsePage({ page: "99999999" })).toBe(1);
  });

  it("takes the first value of repeated params", () => {
    expect(parseScanFilter({ status: ["failed", "completed"] }).status).toBe("failed");
  });

  it("only accepts id-shaped owner filters", () => {
    expect(parseScanFilter({ owner: "cmabc123" }).owner).toBe("cmabc123");
    expect(parseScanFilter({ owner: "none" }).owner).toBe("none");
    expect(parseScanFilter({ owner: "x' OR 1=1" }).owner).toBeUndefined();
  });

  it("builds links that keep filters and drop empty values", () => {
    expect(withParams("/admin/scans", { q: "a b", status: undefined, page: 1 })).toBe("/admin/scans?q=a+b");
    expect(withParams("/admin/scans", { page: 2 })).toBe("/admin/scans?page=2");
    expect(withParams("/admin/users", {})).toBe("/admin/users");
  });
});
