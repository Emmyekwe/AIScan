import { describe, expect, it } from "vitest";
import { buildCodeContext } from "@/lib/scanner/collect";
import { runRules } from "@/lib/scanner/engine";
import { SAMPLE_CODE_PY, SAMPLE_CODE_TS } from "@/lib/samples";

const ruleIds = (content: string, filename?: string) => new Set(runRules(buildCodeContext(content, filename)).findings.map((f) => f.ruleId));
const findingsFor = (content: string, filename?: string) => runRules(buildCodeContext(content, filename)).findings;

describe("LLM01 prompt injection: user input in system prompt", () => {
  it("flags template-literal interpolation of request data into role:system (AST)", () => {
    const code = `const r = await client.chat.completions.create({ model, max_tokens: 100, messages: [{ role: "system", content: \`Help \${req.body.name}\` }] });`;
    expect(ruleIds(code, "route.ts")).toContain("CODE-PI-SYSTEM-CONCAT");
  });
  it("flags Anthropic-style system: with concatenated user input", () => {
    const code = `await anthropic.messages.create({ model, max_tokens: 100, system: "You help " + userInput, messages });`;
    expect(ruleIds(code, "a.ts")).toContain("CODE-PI-SYSTEM-CONCAT");
  });
  it("does not flag a static system prompt or non-user interpolation", () => {
    const code = `const today = new Date().toISOString();
await anthropic.messages.create({ model, max_tokens: 100, system: \`Today is \${today}\`, messages: [{ role: "user", content: req.body.q }] });`;
    expect(ruleIds(code, "a.ts")).not.toContain("CODE-PI-SYSTEM-CONCAT");
  });
  it("flags Python f-string system prompts", () => {
    expect(ruleIds(SAMPLE_CODE_PY, "app.py")).toContain("CODE-PI-SYSTEM-CONCAT");
  });
});

describe("LLM05 improper output handling", () => {
  it("flags model output passed to exec in a file that calls an LLM", () => {
    const f = findingsFor(SAMPLE_CODE_TS, "route.ts").find((x) => x.ruleId === "CODE-OUTPUT-EXEC");
    expect(f).toBeDefined();
    expect(f!.severity).toBe("critical");
    expect(f!.affectedLocation).toMatch(/route\.ts:\d+/);
  });
  it("ignores exec with literal arguments", () => {
    const code = `import OpenAI from "openai"; const o = new OpenAI(); exec("ls -la");`;
    expect(ruleIds(code, "x.ts")).not.toContain("CODE-OUTPUT-EXEC");
  });
  it("ignores exec in files with no LLM usage", () => {
    expect(ruleIds(`exec(cmd)`, "x.ts")).not.toContain("CODE-OUTPUT-EXEC");
  });
  it("flags Python subprocess shell=True and SQL f-strings", () => {
    const ids = ruleIds(SAMPLE_CODE_PY, "app.py");
    expect(ids).toContain("CODE-OUTPUT-EXEC");
    expect(ids).toContain("CODE-OUTPUT-SQL");
  });
  it("flags unsanitised dangerouslySetInnerHTML of model output", () => {
    const code = `const answer = completion.choices[0].message.content;\nreturn <div dangerouslySetInnerHTML={{ __html: answer }} />;`;
    expect(ruleIds(code, "Chat.tsx")).toContain("CODE-OUTPUT-HTML");
  });
  it("does not flag DOMPurify-sanitised HTML", () => {
    const code = `const answer = completion.choices[0].message.content;\nreturn <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(answer) }} />;`;
    expect(ruleIds(code, "Chat.tsx")).not.toContain("CODE-OUTPUT-HTML");
  });
});

describe("LLM06 excessive agency", () => {
  it("flags shell-capable tools without confirmation", () => {
    const code = `import { execSync } from "child_process";
const tools = [{ name: "run", description: "run cmd", input_schema: {} }];
function run(cmd) { return execSync(cmd).toString(); }`;
    expect(ruleIds(code, "agent.ts")).toContain("CODE-AGENCY-DANGEROUS-TOOL");
  });
  it("accepts tools guarded by an approval step", () => {
    const code = `import { execSync } from "child_process";
const tools = [{ name: "run" }];
async function run(cmd) { if (!(await requestUserApproval(cmd))) return; return execSync(cmd); }`;
    expect(ruleIds(code, "agent.ts")).not.toContain("CODE-AGENCY-DANGEROUS-TOOL");
  });
  it("flags permission-bypass flags", () => {
    expect(ruleIds(`const agent = createAgent({ autoApprove: true })`, "a.ts")).toContain("CODE-AGENCY-AUTO-APPROVE");
    expect(ruleIds(`claude --dangerously-skip-permissions`, "run.sh")).toContain("CODE-AGENCY-AUTO-APPROVE");
  });
});

describe("LLM10 unbounded consumption", () => {
  it("flags OpenAI calls without a token cap", () => {
    expect(ruleIds(SAMPLE_CODE_TS, "route.ts")).toContain("CODE-UNBOUNDED-NO-MAX-TOKENS");
  });
  it("accepts calls with max_completion_tokens", () => {
    const code = `await openai.chat.completions.create({ model, messages, max_completion_tokens: 500 });`;
    expect(ruleIds(code, "x.ts")).not.toContain("CODE-UNBOUNDED-NO-MAX-TOKENS");
  });
  it("flags route handlers with model calls and no rate limiting, and clears when a limiter is used", () => {
    expect(ruleIds(SAMPLE_CODE_TS, "route.ts")).toContain("CODE-UNBOUNDED-NO-RATE-LIMIT");
    expect(ruleIds(`${SAMPLE_CODE_TS}\nconst limiter = new Ratelimit({});`, "route.ts")).not.toContain("CODE-UNBOUNDED-NO-RATE-LIMIT");
  });
});

describe("LLM02 / LLM07 secrets", () => {
  it("reports hard-coded keys with redacted evidence", () => {
    const f = findingsFor(SAMPLE_CODE_TS, "route.ts").find((x) => x.ruleId === "CODE-SECRET-HARDCODED");
    expect(f).toBeDefined();
    expect(f!.evidence).toContain("[REDACTED:openai_key]");
    expect(f!.evidence).not.toMatch(/sk-proj-[A-Za-z0-9]{20}/);
  });
  it("flags public-prefixed model keys and dangerouslyAllowBrowser", () => {
    expect(ruleIds(`const k = process.env.NEXT_PUBLIC_OPENAI_API_KEY`, "x.ts")).toContain("CODE-CLIENT-EXPOSED-KEY");
    expect(ruleIds(`new OpenAI({ dangerouslyAllowBrowser: true })`, "x.ts")).toContain("CODE-CLIENT-EXPOSED-KEY");
  });
  it("flags secrets and secrecy rules inside system prompts", () => {
    expect(ruleIds(SAMPLE_CODE_TS, "route.ts")).toContain("CODE-SYSTEM-PROMPT-SENSITIVE");
  });
});

describe("LLM08 / LLM03", () => {
  it("flags unfiltered vector search and clears with a tenant filter", () => {
    expect(ruleIds(SAMPLE_CODE_PY, "app.py")).toContain("CODE-RAG-NO-TENANT-FILTER");
    expect(ruleIds(`docs = store.similarity_search(q, k=5, filter={"tenant_id": t})`, "a.py")).not.toContain("CODE-RAG-NO-TENANT-FILTER");
  });
  it("flags pickle and trust_remote_code but not weights_only torch.load", () => {
    expect(ruleIds(SAMPLE_CODE_PY, "app.py")).toContain("CODE-SUPPLY-UNSAFE-LOAD");
    expect(ruleIds(`AutoModel.from_pretrained("x", trust_remote_code=True)`, "m.py")).toContain("CODE-SUPPLY-UNSAFE-LOAD");
    expect(ruleIds(`torch.load(p, weights_only=True)`, "m.py")).not.toContain("CODE-SUPPLY-UNSAFE-LOAD");
  });
});

describe("clean code", () => {
  it("produces no findings for a well-built handler", () => {
    const code = `import Anthropic from "@anthropic-ai/sdk";
import { limiter } from "./rate";
const client = new Anthropic();
const SYSTEM = "You are a support assistant.";
export async function POST(req: Request) {
  const { success } = await limiter.limit(await userId(req));
  if (!success) return new Response("slow down", { status: 429 });
  const { q } = await req.json();
  const res = await client.messages.create({ model: "claude-opus-5-5", max_tokens: 800, system: SYSTEM, messages: [{ role: "user", content: String(q).slice(0, 4000) }] });
  return Response.json(res.content);
}`;
    expect(findingsFor(code, "route.ts")).toEqual([]);
  });
});
