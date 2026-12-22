import { describe, expect, it } from "vitest";
import { buildManifestContext } from "@/lib/scanner/collect";
import { runRules } from "@/lib/scanner/engine";
import { SAMPLE_MCP, SAMPLE_OPENAPI } from "@/lib/samples";

const run = (content: string, filename?: string) => runRules(buildManifestContext(content, filename)).findings;
const ids = (content: string) => new Set(run(content).map((f) => f.ruleId));

describe("manifest parsing", () => {
  it("detects MCP JSON and OpenAPI YAML", () => {
    expect(buildManifestContext(SAMPLE_MCP).format).toBe("mcp");
    expect(buildManifestContext(SAMPLE_OPENAPI).format).toBe("openapi");
  });
  it("accepts JSONC with line comments", () => {
    expect(buildManifestContext(`// my config\n{ "mcpServers": {} }`).format).toBe("mcp");
  });
  it("refuses YAML alias bombs", () => {
    const bomb = `a: &a ["x","x"]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]\nd: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c]\ne: [*d,*d,*d,*d,*d,*d,*d,*d,*d]`;
    expect(buildManifestContext(bomb).format).toBe("unknown");
  });
});

describe("MCP rules", () => {
  const found = ids(SAMPLE_MCP);
  it.each([
    "MAN-MCP-UNPINNED",
    "MAN-MCP-INLINE-SECRET",
    "MAN-MCP-REMOTE-PLAINTEXT",
    "MAN-MCP-BROAD-FS",
    "MAN-MCP-DESTRUCTIVE-UNANNOTATED",
    "MAN-MCP-TOOL-POISONING",
  ])("finds %s in the sample", (id) => {
    expect(found).toContain(id);
  });

  it("never stores the inline token in evidence", () => {
    const f = run(SAMPLE_MCP).find((x) => x.ruleId === "MAN-MCP-INLINE-SECRET")!;
    expect(f.evidence).toContain("REDACTED");
    expect(f.evidence).not.toMatch(/ghp_[A-Za-z0-9]{20}/);
  });

  it("treats exact versions and env references as safe", () => {
    const safe = JSON.stringify({
      mcpServers: {
        fs: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21", "/Users/me/project"] },
        gh: { command: "npx", args: ["-y", "github-mcp@1.4.2"], env: { GITHUB_TOKEN: "${env:GITHUB_TOKEN}" } },
        remote: { url: "https://mcp.example.com/mcp" },
      },
      tools: [{ name: "delete_row", description: "Delete one row.", annotations: { destructiveHint: true } }],
    });
    expect(run(safe)).toEqual([]);
  });

  it("rates unpinned unscoped packages higher than scoped ones", () => {
    const f = run(SAMPLE_MCP).filter((x) => x.ruleId === "MAN-MCP-UNPINNED");
    expect(f.find((x) => x.evidence.includes("mcp-github-tools"))?.severity).toBe("high");
    expect(f.find((x) => x.evidence.includes("@modelcontextprotocol"))?.severity).toBe("medium");
  });
});

describe("OpenAPI rules", () => {
  const found = ids(SAMPLE_OPENAPI);
  it("flags unauthenticated writes, missing 429 on AI paths, and http servers", () => {
    expect(found).toContain("MAN-OAS-UNAUTH-WRITE");
    expect(found).toContain("MAN-OAS-AI-NO-LIMIT");
    expect(found).toContain("MAN-OAS-PLAINTEXT-SERVER");
  });

  it("clears auth findings when global security is declared", () => {
    const secured = `${SAMPLE_OPENAPI}components:\n  securitySchemes:\n    bearer: { type: http, scheme: bearer }\nsecurity:\n  - bearer: []\n`;
    expect(ids(secured)).not.toContain("MAN-OAS-UNAUTH-WRITE");
  });

  it("respects per-operation security: [] overrides", () => {
    const doc = `openapi: 3.1.0\nsecurity: [{ bearer: [] }]\npaths:\n  /x:\n    post:\n      security: []\n      responses: {}\n`;
    expect(ids(doc)).toContain("MAN-OAS-UNAUTH-WRITE");
  });
});
