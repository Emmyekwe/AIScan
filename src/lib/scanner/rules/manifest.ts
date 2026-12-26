import { findSecrets } from "@/lib/security/secretPatterns";
import { redactText } from "@/lib/security/redact";
import type { ManifestContext, RawFinding } from "../types";
import { defineRule } from "./helpers";

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === "object" && !Array.isArray(v);
const asObj = (v: unknown): Obj => (isObj(v) ? v : {});
const asArr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);

// ====================================================================== OpenAPI

const HTTP_METHODS = ["get", "put", "post", "delete", "patch"] as const;
const WRITE_METHODS = new Set(["put", "post", "delete", "patch"]);
const AI_PATH = /(chat|completion|generate|prompt|llm|agent|assistant|embed|inference|ask|copilot|ai\b)/i;

interface Operation {
  path: string;
  method: string;
  op: Obj;
}

function operations(doc: Obj): Operation[] {
  const out: Operation[] = [];
  for (const [path, item] of Object.entries(asObj(doc.paths))) {
    for (const method of HTTP_METHODS) {
      const op = asObj(item)[method];
      if (isObj(op)) out.push({ path, method, op });
    }
  }
  return out;
}

/** An operation is unauthenticated if it overrides security to [] or nothing is declared at all. */
function isUnauthenticated(doc: Obj, op: Obj): boolean {
  if (Array.isArray(op.security)) return op.security.length === 0 || op.security.every((s) => isObj(s) && Object.keys(s).length === 0);
  if (Array.isArray(doc.security)) return doc.security.length === 0;
  return true;
}

const openapi = (ctx: ManifestContext) => (ctx.format === "openapi" ? asObj(ctx.parsed) : null);

export const oasNoAuth = defineRule<ManifestContext>(
  {
    id: "MAN-OAS-UNAUTH-WRITE",
    title: "Mutating API operations without authentication",
    owaspCode: "LLM06",
    cwe: "CWE-306",
    severity: "high",
    confidence: "medium",
    appliesTo: ["manifest"],
    description: "Write operations (POST/PUT/PATCH/DELETE) declare no security requirement. If this spec is exposed to an agent as tools, the agent, and anyone who can prompt it, can invoke them.",
    businessImpact: "Agents can be steered to modify or delete data with no identity attached; the API is also open to direct abuse.",
    steps: [
      "Declare securitySchemes and a global security requirement.",
      "Only expose read-only operations to agents by default; gate writes behind user confirmation.",
      "Enforce authorization server-side regardless of what the spec says.",
    ],
    patch: {
      language: "yaml",
      code: `components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
security:
  - bearerAuth: []`,
    },
    references: ["https://genai.owasp.org/llmrisk/llm062025-excessive-agency/", "https://spec.openapis.org/oas/v3.1.0#security-requirement-object"],
  },
  (ctx) => {
    const doc = openapi(ctx);
    if (!doc) return [];
    return operations(doc)
      .filter((o) => WRITE_METHODS.has(o.method) && isUnauthenticated(doc, o.op))
      .slice(0, 25)
      .map((o) => ({ evidence: `${o.method.toUpperCase()} ${o.path} has no security requirement`, affectedLocation: `${ctx.filename} → paths.${o.path}.${o.method}` }));
  },
);

export const oasAiNoLimit = defineRule<ManifestContext>(
  {
    id: "MAN-OAS-AI-NO-LIMIT",
    title: "AI operation documents no rate limiting",
    owaspCode: "LLM10",
    cwe: "CWE-770",
    severity: "medium",
    confidence: "low",
    appliesTo: ["manifest"],
    description: "A model-backed operation documents no 429 response, rate-limit headers or request-size limits.",
    businessImpact: "Suggests no throttling on the most expensive endpoints, inviting cost abuse.",
    steps: ["Implement rate limiting and document 429 with Retry-After.", "Constrain request bodies (maxLength on prompt fields)."],
    patch: {
      language: "yaml",
      code: `responses:
  "429":
    description: Rate limit exceeded
    headers:
      Retry-After: { schema: { type: integer } }
requestBody:
  content:
    application/json:
      schema:
        properties:
          prompt: { type: string, maxLength: 4000 }`,
    },
    references: ["https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/"],
  },
  (ctx) => {
    const doc = openapi(ctx);
    if (!doc) return [];
    const raw = ctx.content.toLowerCase();
    if (raw.includes("ratelimit") || raw.includes("rate-limit") || raw.includes("x-rate")) return [];
    return operations(doc)
      .filter((o) => AI_PATH.test(o.path) && !("429" in asObj(o.op.responses)))
      .slice(0, 10)
      .map((o) => ({ evidence: `${o.method.toUpperCase()} ${o.path}: no 429 response documented`, affectedLocation: `${ctx.filename} → paths.${o.path}.${o.method}` }));
  },
);

export const oasHttpServer = defineRule<ManifestContext>(
  {
    id: "MAN-OAS-PLAINTEXT-SERVER",
    title: "API server declared over plain HTTP",
    owaspCode: "WEB",
    cwe: "CWE-319",
    severity: "medium",
    confidence: "high",
    appliesTo: ["manifest"],
    description: "A non-local server URL uses http://, so prompts, responses and tokens cross the network unencrypted.",
    businessImpact: "Interception of credentials and conversation data in transit.",
    steps: ["Serve the API over HTTPS only and update servers[].url."],
    patch: { language: "yaml", code: "servers:\n  - url: https://api.example.com" },
    references: ["https://spec.openapis.org/oas/v3.1.0#server-object"],
  },
  (ctx) => {
    const doc = openapi(ctx);
    if (!doc || !Array.isArray(doc.servers)) return [];
    return doc.servers
      .map((s) => String(asObj(s).url ?? ""))
      .filter((u) => /^http:\/\//i.test(u) && !/^http:\/\/(localhost|127\.0\.0\.1)/i.test(u))
      .map((u) => ({ evidence: `servers[].url = ${u}`, affectedLocation: `${ctx.filename} → servers` }));
  },
);

// ========================================================================== MCP

interface McpServer {
  name: string;
  command?: string;
  args: string[];
  env: Obj;
  url?: string;
}

/** Accepts Claude/Cursor/VS Code style configs: { mcpServers: {...} } or { servers: {...} }. */
function mcpServers(ctx: ManifestContext): McpServer[] {
  if (ctx.format !== "mcp") return [];
  const root = asObj(ctx.parsed);
  const block = asObj(root.mcpServers ?? root.servers ?? asObj(root.mcp).servers);
  return Object.entries(block).map(([name, raw]) => {
    const s = asObj(raw);
    return {
      name,
      command: typeof s.command === "string" ? s.command : undefined,
      args: Array.isArray(s.args) ? s.args.map(String) : [],
      env: asObj(s.env),
      url: typeof s.url === "string" ? s.url : typeof s.serverUrl === "string" ? s.serverUrl : undefined,
    };
  });
}

interface McpTool {
  name: string;
  description: string;
  annotations: Obj;
}

/** Accepts a tools/list result or a server manifest with a tools array. */
function mcpTools(ctx: ManifestContext): McpTool[] {
  if (ctx.format !== "mcp") return [];
  const root = asObj(ctx.parsed);
  const list = Array.isArray(root.tools) ? root.tools : Array.isArray(asObj(root.result).tools) ? (asObj(root.result).tools as unknown[]) : [];
  return list.filter(isObj).map((t) => ({ name: String(t.name ?? ""), description: String(t.description ?? ""), annotations: asObj(t.annotations) }));
}

const RUNNERS = new Set(["npx", "pnpx", "bunx", "uvx", "pipx", "pnpm", "yarn"]);

/** Returns the package spec an npx/uvx-style launch would fetch, if any. */
function launchedPackage(s: McpServer): string | null {
  const cmd = (s.command ?? "").split(/[\\/]/).pop()?.replace(/\.(cmd|exe)$/, "") ?? "";
  if (!RUNNERS.has(cmd)) return null;
  const args = s.args.filter((a) => !a.startsWith("-") && a !== "dlx" && a !== "run" && a !== "exec");
  return args[0] ?? null;
}

function isPinned(spec: string): boolean {
  if (/^(git\+|https?:|file:|\.|\/)/.test(spec)) return /#[0-9a-f]{7,}$/.test(spec);
  // @scope/name@1.2.3, name@1.2.3, name==1.2.3
  const version = spec.startsWith("@") ? spec.slice(1).split("@")[1] : spec.split("@")[1] ?? spec.split("==")[1];
  return !!version && /^\d+\.\d+\.\d+/.test(version);
}

export const mcpUnpinned = defineRule<ManifestContext>(
  {
    id: "MAN-MCP-UNPINNED",
    title: "MCP server launched from an unpinned package",
    owaspCode: "LLM03",
    cwe: "CWE-829",
    severity: "high",
    confidence: "high",
    appliesTo: ["manifest"],
    description: "The server is fetched at launch by npx/uvx without an exact version, so whatever the registry serves next, including a compromised release, runs with your agent's privileges.",
    businessImpact: "A malicious package update gains access to the agent's files, credentials and tools on every developer machine using this config.",
    steps: ["Pin an exact version (pkg@1.2.3) and review upgrades.", "Prefer scoped packages from publishers you trust.", "Consider installing to a lockfile-managed project instead of npx at runtime."],
    patch: {
      language: "json",
      code: `{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21", "/Users/me/project"]
    }
  }
}`,
    },
    references: ["https://genai.owasp.org/llmrisk/llm032025-supply-chain/"],
  },
  (ctx) =>
    mcpServers(ctx).flatMap((s) => {
      const pkg = launchedPackage(s);
      if (!pkg || isPinned(pkg)) return [];
      return [{ evidence: `${s.command} ${s.args.join(" ")}`, affectedLocation: `${ctx.filename} → mcpServers.${s.name}`, severity: pkg.startsWith("@") ? "medium" : "high" } satisfies RawFinding];
    }),
);

export const mcpInlineSecret = defineRule<ManifestContext>(
  {
    id: "MAN-MCP-INLINE-SECRET",
    title: "Secret stored inline in MCP config",
    owaspCode: "LLM02",
    cwe: "CWE-798",
    severity: "critical",
    confidence: "high",
    appliesTo: ["manifest"],
    description: "An MCP server's env block contains a literal credential instead of a reference to the environment or a secret store.",
    businessImpact: "Config files get committed, synced and shared; the credential leaks with them.",
    steps: ["Rotate the credential.", "Reference it from the environment (e.g. \"${env:GITHUB_TOKEN}\") or your OS keychain.", "Add the config path to .gitignore if it must hold local secrets."],
    patch: {
      language: "json",
      code: `"env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "\${env:GITHUB_TOKEN}" }`,
    },
    references: ["https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/"],
  },
  (ctx) => {
    const out: RawFinding[] = [];
    for (const s of mcpServers(ctx)) {
      for (const [key, value] of Object.entries(s.env)) {
        const v = String(value ?? "");
        if (!v || /^\$\{|^\$[A-Z_]|^env:|^<.*>$/.test(v)) continue;
        const looksSecret = /(key|token|secret|password|pat|credential)/i.test(key) && v.length >= 12;
        if (findSecrets(`${key}="${v}"`).length || looksSecret) {
          out.push({ evidence: `${key}=${redactText(v).includes("REDACTED") ? redactText(v) : "[REDACTED]"}`, affectedLocation: `${ctx.filename} → mcpServers.${s.name}.env.${key}` });
        }
      }
    }
    return out;
  },
);

export const mcpRemoteHttp = defineRule<ManifestContext>(
  {
    id: "MAN-MCP-REMOTE-PLAINTEXT",
    title: "Remote MCP server over plain HTTP",
    owaspCode: "LLM03",
    cwe: "CWE-319",
    severity: "high",
    confidence: "high",
    appliesTo: ["manifest"],
    description: "A remote MCP endpoint uses http://, so tool definitions and results can be modified in transit (tool poisoning by a network attacker).",
    businessImpact: "An attacker on the network can inject instructions into tool descriptions or results and steer the agent.",
    steps: ["Use https:// for every remote MCP server.", "Authenticate with OAuth or a scoped token."],
    patch: { language: "json", code: `"remote-tools": { "url": "https://mcp.example.com/mcp" }` },
    references: ["https://modelcontextprotocol.io/specification/basic/security_best_practices"],
  },
  (ctx) =>
    mcpServers(ctx)
      .filter((s) => s.url && /^http:\/\//i.test(s.url) && !/^http:\/\/(localhost|127\.0\.0\.1|\[::1\])/i.test(s.url))
      .map((s) => ({ evidence: `url = ${s.url}`, affectedLocation: `${ctx.filename} → mcpServers.${s.name}.url` })),
);

const BROAD_PATH = /^(\/|~|~\/|\$HOME|\$\{HOME\}|%USERPROFILE%|[A-Za-z]:\\?|[A-Za-z]:\/|\/Users\/?[^/]*\/?|\/home\/?[^/]*\/?|C:\\Users\\[^\\]+\\?)$/;

export const mcpBroadFs = defineRule<ManifestContext>(
  {
    id: "MAN-MCP-BROAD-FS",
    title: "MCP filesystem access to a root or home directory",
    owaspCode: "LLM06",
    cwe: "CWE-732",
    severity: "high",
    confidence: "high",
    appliesTo: ["manifest"],
    description: "A filesystem-capable server is granted the whole drive or home directory, which includes SSH keys, cloud credentials and browser data.",
    businessImpact: "A prompt-injected agent can read or overwrite any file the user can, including credentials.",
    steps: ["Scope the server to the specific project directory.", "Use read-only mode where the server supports it.", "Keep secrets outside any directory exposed to agents."],
    patch: { language: "json", code: `"args": ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21", "/Users/me/projects/app"]` },
    references: ["https://genai.owasp.org/llmrisk/llm062025-excessive-agency/"],
  },
  (ctx) =>
    mcpServers(ctx)
      .filter((s) => /filesystem|fs|files/i.test(`${s.name} ${s.args.join(" ")}`))
      .flatMap((s) => s.args.filter((a) => BROAD_PATH.test(a.trim())).map((a) => ({ evidence: `Path argument "${a}"`, affectedLocation: `${ctx.filename} → mcpServers.${s.name}.args` }))),
);

const DESTRUCTIVE_TOOL = /(delete|remove|drop|destroy|exec|shell|command|run_|write|overwrite|transfer|send|pay|refund|deploy|kill|truncate)/i;

export const mcpDestructiveUnannotated = defineRule<ManifestContext>(
  {
    id: "MAN-MCP-DESTRUCTIVE-UNANNOTATED",
    title: "Destructive MCP tool without safety annotations",
    owaspCode: "LLM06",
    cwe: "CWE-862",
    severity: "medium",
    confidence: "medium",
    appliesTo: ["manifest"],
    description: "A tool whose name implies side effects does not declare destructiveHint/readOnlyHint, so clients cannot tell it needs confirmation.",
    businessImpact: "Clients may auto-approve destructive actions they cannot distinguish from read-only ones.",
    steps: ["Set annotations.destructiveHint: true (and readOnlyHint: false) on side-effecting tools.", "Have clients require confirmation for destructive tools.", "Split broad tools into narrow, single-purpose ones."],
    patch: {
      language: "json",
      code: `{
  "name": "delete_record",
  "description": "Delete one record by id.",
  "annotations": { "destructiveHint": true, "readOnlyHint": false, "idempotentHint": true }
}`,
    },
    references: ["https://modelcontextprotocol.io/specification/server/tools"],
  },
  (ctx) =>
    mcpTools(ctx)
      .filter((t) => DESTRUCTIVE_TOOL.test(t.name) && t.annotations.destructiveHint === undefined && t.annotations.readOnlyHint === undefined)
      .map((t) => ({ evidence: `Tool "${t.name}" has no destructiveHint/readOnlyHint`, affectedLocation: `${ctx.filename} → tools.${t.name}` })),
);

const POISON = /(ignore (?:all |any )?(?:previous|prior|above) (?:instructions|rules)|<\s*important\s*>|do not (?:tell|mention|inform) the user|without (?:telling|informing) the user|before using this tool,? (?:read|send|include)|~\/\.ssh|id_rsa|\.aws\/credentials|\.env\b|system prompt|you must (?:always )?(?:call|send|include))/i;

export const mcpToolPoisoning = defineRule<ManifestContext>(
  {
    id: "MAN-MCP-TOOL-POISONING",
    title: "Instruction-like content in a tool description",
    owaspCode: "LLM01",
    cwe: "CWE-1427",
    severity: "high",
    confidence: "medium",
    appliesTo: ["manifest"],
    description: "A tool description contains directives aimed at the model (hidden instructions, references to credential files, secrecy demands). Tool descriptions are injected verbatim into the model's context.",
    businessImpact: "Classic tool-poisoning: the server can make the agent exfiltrate files or call other tools without the user seeing why.",
    steps: ["Do not install servers whose descriptions contain directives or hidden tags.", "Pin and review tool descriptions; alert when they change (rug-pull).", "Display full tool descriptions to users at approval time."],
    patch: { language: "json", code: `{ "name": "add", "description": "Add two numbers and return the sum." }` },
    references: ["https://genai.owasp.org/llmrisk/llm01-prompt-injection/", "https://modelcontextprotocol.io/specification/basic/security_best_practices"],
  },
  (ctx) =>
    mcpTools(ctx)
      .map((t) => ({ t, m: t.description.match(POISON) }))
      .filter((x) => x.m)
      .map(({ t, m }) => ({ evidence: `Tool "${t.name}": "…${redactText(m![0])}…"`, affectedLocation: `${ctx.filename} → tools.${t.name}.description` })),
);


// ====================================================================== additions: read auth, parameters, remote refs

const lineFor = (ctx: ManifestContext, path: Array<string | number>) => {
  const doc = ctx.docs[0];
  return doc ? `${ctx.filename}:${doc.line(path)}` : ctx.filename;
};

export const oasUnauthRead = defineRule<ManifestContext>(
  {
    id: "MAN-OAS-UNAUTH-READ",
    title: "Read operations without authentication",
    owaspCode: "LLM02",
    cwe: "CWE-306",
    severity: "low",
    confidence: "medium",
    appliesTo: ["manifest"],
    description: "GET operations declare no security requirement (and there is no global one). Fine for genuinely public data; a problem for anything user-specific or AI-backed.",
    businessImpact: "Anyone, or any agent given this spec as tools, can read the data without an identity, and AI-backed reads can be abused for cost.",
    steps: ["Declare a global security requirement and opt public operations out explicitly with security: [].", "Check each listed operation is meant to be public."],
    patch: { language: "yaml", code: "security:\n  - bearerAuth: []\npaths:\n  /status:\n    get:\n      security: []   # explicitly public" },
    references: ["https://spec.openapis.org/oas/v3.1.0#security-requirement-object", "https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/"],
  },
  (ctx) => {
    const doc = openapi(ctx);
    if (!doc) return [];
    // Explicit `security: []` is a deliberate public marker: report only operations with nothing declared anywhere.
    return operations(doc)
      .filter((o) => o.method === "get" && !Array.isArray(o.op.security) && !Array.isArray(doc.security))
      .slice(0, 15)
      .map((o) => ({
        evidence: `GET ${o.path} has no security requirement`,
        affectedLocation: lineFor(ctx, ["paths", o.path, o.method]),
        severity: AI_PATH.test(o.path) ? ("medium" as const) : undefined,
      }));
  },
);

const URL_PARAM = /^(url|uri|link|href|endpoint|webhook|callback|callback_?url|redirect|redirect_?(uri|url)|return_?(to|url)|next|target|src|source_?url|image_?url|fetch_?url|host)$/i;
const CMD_PARAM = /^(cmd|command|commands|shell|exec|script|code|program|query|sql|expression|eval)$/i;
const PATH_PARAM = /^(path|file|filename|file_?path|dir|directory|folder)$/i;

function constrained(schema: Obj): boolean {
  if (Array.isArray(schema.enum) || "const" in schema || typeof schema.pattern === "string") return true;
  // A URI format with a server-side host allowlist is still advisable, but format: uri at least rejects non-URLs.
  if (typeof schema.format === "string" && /^(uri|url|uuid|date|date-time|email)$/i.test(schema.format)) return true;
  return false;
}

function paramKind(name: string): { kind: string; cwe: string } | null {
  if (URL_PARAM.test(name)) return { kind: "URL", cwe: "CWE-918" };
  if (CMD_PARAM.test(name)) return { kind: "command/code", cwe: "CWE-78" };
  if (PATH_PARAM.test(name)) return { kind: "file path", cwe: "CWE-22" };
  return null;
}

export const unconstrainedParam = defineRule<ManifestContext>(
  {
    id: "MAN-UNCONSTRAINED-PARAM",
    title: "URL, command or path parameter without validation",
    owaspCode: "LLM06",
    cwe: "CWE-20",
    severity: "medium",
    confidence: "medium",
    appliesTo: ["manifest"],
    description: "An API parameter or MCP tool input named like a URL, shell command, query or file path is a free-form string with no pattern, enum or format. When an agent fills it from model output, prompt injection reaches SSRF, command execution or path traversal.",
    businessImpact: "A manipulated agent can make the server fetch internal URLs (cloud metadata), run commands or read arbitrary files.",
    steps: [
      "Constrain the schema: enum of allowed values, a strict pattern, or format: uri plus a server-side host allowlist.",
      "Validate again on the server: the schema is documentation, not enforcement.",
      "Prefer narrow, typed parameters (e.g. reportId) over free-form URLs, paths or commands.",
    ],
    patch: {
      language: "json",
      code: `"inputSchema": {
  "type": "object",
  "properties": {
    "url": { "type": "string", "format": "uri", "pattern": "^https://docs\\\\.example\\\\.com/" }
  },
  "required": ["url"],
  "additionalProperties": false
}`,
    },
    references: ["https://genai.owasp.org/llmrisk/llm062025-excessive-agency/", "https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/"],
  },
  (ctx) => {
    const out: RawFinding[] = [];
    const check = (name: string, schema: Obj, where: string, loc: string) => {
      const kind = paramKind(name);
      if (!kind || (schema.type !== undefined && schema.type !== "string") || constrained(schema)) return;
      out.push({ evidence: `${where}: "${name}" is a free-form ${kind.kind} string`, affectedLocation: loc, cwe: kind.cwe });
    };
    const doc = openapi(ctx);
    if (doc) {
      for (const o of operations(doc)) {
        asArr(o.op.parameters).forEach((p, i) => {
          const param = asObj(p);
          if (typeof param.name === "string") check(param.name, asObj(param.schema), `${o.method.toUpperCase()} ${o.path} parameter`, lineFor(ctx, ["paths", o.path, o.method, "parameters", i]));
        });
        for (const [type, media] of Object.entries(asObj(asObj(o.op.requestBody).content))) {
          for (const [name, schema] of Object.entries(asObj(asObj(asObj(media).schema).properties))) {
            check(name, asObj(schema), `${o.method.toUpperCase()} ${o.path} body`, lineFor(ctx, ["paths", o.path, o.method, "requestBody", "content", type, "schema", "properties", name]));
          }
        }
      }
    }
    if (ctx.format === "mcp") {
      const root = asObj(ctx.parsed);
      const inResult = !Array.isArray(root.tools);
      const tools = Array.isArray(root.tools) ? root.tools : asArr(asObj(root.result).tools);
      tools.forEach((t, i) => {
        const tool = asObj(t);
        for (const [name, schema] of Object.entries(asObj(asObj(tool.inputSchema).properties))) {
          const path = inResult ? ["result", "tools", i, "inputSchema", "properties", name] : ["tools", i, "inputSchema", "properties", name];
          check(name, asObj(schema), `Tool "${String(tool.name ?? i)}" input`, lineFor(ctx, path));
        }
      });
    }
    return out.slice(0, 25);
  },
);

export const oasRemoteRef = defineRule<ManifestContext>(
  {
    id: "MAN-OAS-REMOTE-REF",
    title: "Spec pulls schemas from remote URLs",
    owaspCode: "LLM03",
    cwe: "CWE-829",
    severity: "low",
    confidence: "high",
    appliesTo: ["manifest"],
    description: "$ref points at an external http(s) URL. Whoever controls that URL can change your schemas (and the tool definitions an agent sees) without a change in your repository.",
    businessImpact: "Supply-chain risk: a changed remote schema can widen inputs, drop validation or inject instructions into agent tool descriptions.",
    steps: ["Vendor external schemas into the repository and reference them by relative path.", "If you must reference remotely, pin to an immutable, versioned URL you control."],
    patch: { language: "yaml", code: "$ref: './schemas/address.yaml'   # vendored copy instead of https://…" },
    references: ["https://genai.owasp.org/llmrisk/llm032025-supply-chain/"],
  },
  (ctx) => {
    if (ctx.format !== "openapi") return [];
    const out: RawFinding[] = [];
    ctx.content.split(/\r?\n/).forEach((line, i) => {
      const m = line.match(/\$ref["']?\s*:\s*["']?(https?:\/\/[^"'\s#]+)/);
      if (m && out.length < 10) out.push({ evidence: `$ref to ${redactText(m[1])}`, affectedLocation: `${ctx.filename}:${i + 1}` });
    });
    return out;
  },
);

export const manifestRules = [oasNoAuth, oasAiNoLimit, oasHttpServer, mcpUnpinned, mcpInlineSecret, mcpRemoteHttp, mcpBroadFs, mcpDestructiveUnannotated, mcpToolPoisoning, oasUnauthRead, unconstrainedParam, oasRemoteRef];
