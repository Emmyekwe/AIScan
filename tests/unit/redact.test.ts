import { describe, expect, it } from "vitest";
import { redactDeep, redactHeaders, redactText, redactUrl } from "@/lib/security/redact";
import { findSecrets } from "@/lib/security/secretPatterns";

// Assembled at runtime so this test file is not itself a secret-scanner hit.
const j = (...p: string[]) => p.join("");
const SECRETS = {
  anthropic: j("sk-ant-api03-", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcdEFGH"),
  openai: j("sk-proj-", "Zq3xV9mK2pL7wR4tY8uN1bC6dF0gH5jA"),
  aws: j("AKIA", "IOSFODNN7EXAMPLE"),
  google: j("AIza", "SyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY"),
  github: j("ghp_", "R8mN2xK9pQ4vL7wT3yU6zB1cD5fG0hJ8sA2e"),
  stripe: j("sk_live_", "4eC39HqLyjWDarjtT1zdp7dc"),
  slack: j("xoxb-", "123456789012-1234567890123-AbCdEfGhIjKlMnOp"),
  jwt: j("eyJhbGciOiJIUzI1NiJ9", ".", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", ".", "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"),
};

describe("findSecrets", () => {
  it.each(Object.entries(SECRETS))("detects %s", (_name, secret) => {
    const found = findSecrets(`const x = "${secret}";`);
    expect(found.length).toBeGreaterThan(0);
    expect(found[0].secret).toBe(secret);
  });

  it("labels Anthropic keys as Anthropic, not OpenAI", () => {
    const [m] = findSecrets(SECRETS.anthropic);
    expect(m.patternId).toBe("anthropic_key");
  });

  it("detects bearer tokens in Authorization headers", () => {
    const found = findSecrets(`Authorization: Bearer abcdef1234567890ghijkl`);
    expect(found[0].patternId).toBe("auth_header");
  });

  it("ignores placeholders and env references for generic assignments", () => {
    expect(findSecrets(`api_key = "your-api-key-here"`)).toHaveLength(0);
    expect(findSecrets(`password: "changeme"`)).toHaveLength(0);
    expect(findSecrets(`const token = process.env.TOKEN`)).toHaveLength(0);
  });

  it("flags high-entropy generic credentials", () => {
    expect(findSecrets(`db_password = "Xk9#mQ2$vL8pR4wZ"`)).toHaveLength(1);
  });

  it("detects private key blocks", () => {
    const pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----";
    expect(findSecrets(pem)[0].patternId).toBe("private_key");
  });
});

describe("redactText", () => {
  it("removes every secret value from text", () => {
    const text = Object.values(SECRETS).join(" and ");
    const out = redactText(text);
    for (const s of Object.values(SECRETS)) expect(out).not.toContain(s);
    expect(out).toContain("[REDACTED:");
  });

  it("keeps at most a 4-char prefix of long secrets", () => {
    expect(redactText(SECRETS.openai)).toBe("sk-p…[REDACTED:openai_key]");
  });

  it("is idempotent", () => {
    const once = redactText(`key=${SECRETS.github}`);
    expect(redactText(once)).toBe(once);
  });

  it("leaves ordinary text alone", () => {
    expect(redactText("The quick brown fox")).toBe("The quick brown fox");
  });
});

describe("redactUrl", () => {
  it("strips credentials and sensitive query params", () => {
    const out = redactUrl(`https://bob:hunter2@example.com/cb?code=abc123&state=ok&api_key=${SECRETS.openai}`);
    expect(out).not.toContain("hunter2");
    expect(out).not.toContain("abc123");
    expect(out).not.toContain(SECRETS.openai);
    expect(out).toContain("state=ok");
  });
});

describe("redactHeaders / redactDeep", () => {
  it("masks sensitive headers entirely", () => {
    const out = redactHeaders({ Authorization: "Bearer abc", Cookie: "sid=1", "X-Api-Key": "k", Accept: "text/html" });
    expect(out).toEqual({ Authorization: "[REDACTED]", Cookie: "[REDACTED]", "X-Api-Key": "[REDACTED]", Accept: "text/html" });
  });

  it("deep-redacts nested structures", () => {
    const out = redactDeep({ a: [{ note: `leaked ${SECRETS.aws}` }], headers: { authorization: "Bearer zzz" }, n: 3 });
    expect(JSON.stringify(out)).not.toContain(SECRETS.aws);
    expect(out.headers.authorization).toBe("[REDACTED]");
    expect(out.n).toBe(3);
  });
});
