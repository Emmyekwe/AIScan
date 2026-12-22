import { describe, expect, it } from "vitest";
import { dummyHash, hashPassword, verifyPassword } from "@/lib/auth/password";
import { SignInSchema, SignUpSchema, safeNextPath } from "@/lib/auth/schemas";

describe("password hashing", () => {
  it("verifies the right password and rejects a wrong one", async () => {
    const stored = await hashPassword("correct horse battery");
    expect(stored).toMatch(/^scrypt\$32768\$8\$1\$/);
    expect(await verifyPassword("correct horse battery", stored)).toBe(true);
    expect(await verifyPassword("correct horse batterY", stored)).toBe(false);
  });

  it("salts every hash", async () => {
    const [a, b] = await Promise.all([hashPassword("same password"), hashPassword("same password")]);
    expect(a).not.toBe(b);
  });

  it("treats Unicode-equivalent passwords as equal", async () => {
    const stored = await hashPassword("caf\u00e9-password");
    expect(await verifyPassword("cafe\u0301-password", stored)).toBe(true);
  });

  it("rejects malformed stored hashes instead of throwing", async () => {
    expect(await verifyPassword("x", "")).toBe(false);
    expect(await verifyPassword("x", "bcrypt$a$b$c$d$e")).toBe(false);
    expect(await verifyPassword("x", "scrypt$abc$8$1$c2FsdA==$aGFzaA==")).toBe(false);
  });

  it("caches a dummy hash that matches no real password", async () => {
    const d = await dummyHash();
    expect(await dummyHash()).toBe(d);
    expect(await verifyPassword("", d)).toBe(false);
  });
});

describe("auth schemas", () => {
  it("normalises email and enforces password length on sign-up", () => {
    const ok = SignUpSchema.safeParse({ email: "  Ada@Example.COM ", password: "a".repeat(10) });
    expect(ok.success && ok.data.email).toBe("ada@example.com");
    expect(SignUpSchema.safeParse({ email: "ada@example.com", password: "short" }).success).toBe(false);
    expect(SignUpSchema.safeParse({ email: "not-an-email", password: "a".repeat(10) }).success).toBe(false);
  });

  it("does not apply the sign-up length rule on sign-in", () => {
    expect(SignInSchema.safeParse({ email: "ada@example.com", password: "short" }).success).toBe(true);
    expect(SignInSchema.safeParse({ email: "ada@example.com", password: "" }).success).toBe(false);
  });
});

describe("safeNextPath", () => {
  it("keeps same-site paths", () => {
    expect(safeNextPath("/scans/abc?tab=1")).toBe("/scans/abc?tab=1");
    expect(safeNextPath("/settings")).toBe("/settings");
  });

  it.each([
    "https://evil.example",
    "//evil.example",
    "/\\evil.example",
    "javascript:alert(1)",
    "/scan\n",
    "",
    undefined,
    42,
    "/" + "a".repeat(600),
  ])("falls back for %j", (raw) => {
    expect(safeNextPath(raw)).toBe("/scan");
  });
});
