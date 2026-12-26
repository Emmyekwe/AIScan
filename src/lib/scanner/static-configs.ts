import "server-only";
import { LineCounter, parseAllDocuments } from "yaml";
import type { ConfigFormat, ManifestContext, YamlDoc } from "./types";

/**
 * Static server-config and manifest scanning: detect the file type, then parse
 * it in memory with data-only parsers. Nothing is executed, no includes or
 * remote references are followed, and YAML alias expansion is capped so an
 * alias bomb cannot exhaust memory. Size is capped before this point
 * (CONTENT_MAX_BYTES in the request schema).
 */

export const MAX_YAML_DOCUMENTS = 50;
export const MAX_YAML_ALIASES = 50;

// ====================================================================== YAML / JSON

export interface ParsedDocs {
  docs: YamlDoc[];
  error: string | null;
}

export function parseYamlDocs(text: string): ParsedDocs {
  const lineCounter = new LineCounter();
  let raw;
  try {
    raw = parseAllDocuments(text, { lineCounter, prettyErrors: false, uniqueKeys: false });
  } catch (err) {
    return { docs: [], error: err instanceof Error ? err.message : "YAML parse failed" };
  }
  if (!Array.isArray(raw)) return { docs: [], error: null }; // empty stream
  if (raw.length > MAX_YAML_DOCUMENTS) return { docs: [], error: `More than ${MAX_YAML_DOCUMENTS} YAML documents` };
  const docs: YamlDoc[] = [];
  for (const doc of raw) {
    if (doc.errors.length) return { docs: [], error: doc.errors[0].message };
    let value: unknown;
    try {
      // toJS expands aliases; maxAliasCount turns a billion-laughs document into an error.
      value = doc.toJS({ maxAliasCount: MAX_YAML_ALIASES });
    } catch (err) {
      return { docs: [], error: err instanceof Error ? err.message : "YAML alias limit exceeded" };
    }
    if (value === null || value === undefined) continue;
    docs.push({
      value,
      line(path) {
        for (let i = path.length; i >= 0; i--) {
          const node = (i === 0 ? doc.contents : doc.getIn(path.slice(0, i), true)) as { range?: [number, number, number] } | null | undefined;
          if (node && Array.isArray(node.range)) return lineCounter.linePos(node.range[0]).line;
        }
        return 1;
      },
    });
  }
  return { docs, error: null };
}

// ====================================================================== detection

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === "object" && !Array.isArray(v);

function baseName(filename: string): string {
  return filename.trim().split(/[\\/]/).pop()?.toLowerCase() ?? "";
}

export function formatFromFilename(filename = ""): ConfigFormat | null {
  const name = baseName(filename);
  if (!name) return null;
  if (/^(docker|container)file(\.[\w.-]+)?$|\.dockerfile$/.test(name)) return "dockerfile";
  if (/^(docker-)?compose(\.[\w-]+)?\.ya?ml$/.test(name)) return "compose";
  if (/^\.env(\.[\w-]+)?$|^[\w-]+\.env$|^env\.(example|sample|template)$/.test(name)) return "env";
  if (/\.htaccess$|^(httpd|apache2?)(-[\w-]+)?\.conf$/.test(name)) return "apache";
  if (/^nginx(-[\w-]+)?\.conf$|\.nginx(\.conf)?$/.test(name)) return "nginx";
  return null;
}

function formatFromDocs(docs: YamlDoc[]): ConfigFormat | null {
  const first = docs[0]?.value;
  if (!isObj(first)) return null;
  if ("openapi" in first || "swagger" in first) return "openapi";
  if (docs.some((d) => isObj(d.value) && typeof d.value.apiVersion === "string" && typeof d.value.kind === "string")) return "k8s";
  if (isObj(first.services) && Object.values(first.services).some((s) => isObj(s) && ("image" in s || "build" in s))) return "compose";
  if ("mcpServers" in first || "servers" in first || "mcp" in first || "tools" in first || (isObj(first.result) && "tools" in first.result)) return "mcp";
  return null;
}

function formatFromText(text: string): ConfigFormat | null {
  if (/^\s*FROM\s+\S+/im.test(text) && /^\s*(RUN|CMD|ENTRYPOINT|COPY|ADD|USER|WORKDIR|EXPOSE)\b/im.test(text)) return "dockerfile";
  if (/<VirtualHost\b|<Directory\b|^\s*(DocumentRoot|ServerName|SSLEngine|RewriteEngine)\s/im.test(text)) return "apache";
  if (/\bserver\s*\{|\blocation\s+[^{;]+\{|^\s*(proxy_pass|listen|server_name|ssl_protocols)\s/im.test(text)) return "nginx";
  const lines = text.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith("#"));
  const assignments = lines.filter((l) => /^\s*(export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=/.test(l));
  if (assignments.length >= 2 && assignments.length >= lines.length * 0.8) return "env";
  return null;
}

export function detectConfigType(content: string, filename?: string, docs?: YamlDoc[]): ConfigFormat {
  const byName = formatFromFilename(filename);
  // A compose file name is a hint; the documents decide between compose and k8s.
  if (byName && byName !== "compose") return byName;
  const parsedDocs = docs ?? parseYamlDocs(stripJsonComments(content)).docs;
  return formatFromDocs(parsedDocs) ?? byName ?? formatFromText(content) ?? "unknown";
}

/** JSONC (VS Code style) → plain JSON/YAML. Keeps line numbers by blanking, not removing, lines. */
function stripJsonComments(text: string): string {
  return text.replace(/^\s*\/\/.*$/gm, "");
}

const DEFAULT_NAMES: Record<ConfigFormat, string> = {
  openapi: "openapi.yaml",
  mcp: "mcp.json",
  dockerfile: "Dockerfile",
  compose: "compose.yaml",
  k8s: "manifest.yaml",
  nginx: "nginx.conf",
  apache: "httpd.conf",
  env: ".env.example",
  unknown: "config.txt",
};

/** Parse a pasted or uploaded config/manifest into a context the rules read. */
export function buildConfigContext(content: string, filename?: string): ManifestContext {
  const trimmed = content.trim();
  const lineBased = ["dockerfile", "env", "nginx", "apache"].includes(formatFromFilename(filename) ?? "");
  const { docs, error } = lineBased ? { docs: [], error: null } : parseYamlDocs(stripJsonComments(content));
  let parsed: unknown = docs[0]?.value ?? null;
  if (parsed === null && !lineBased) {
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      parsed = null;
    }
  }
  const format = detectConfigType(content, filename, docs);
  const textFormat = format === "dockerfile" || format === "env" || format === "nginx" || format === "apache";
  return {
    kind: "manifest",
    filename: filename?.trim() || DEFAULT_NAMES[format],
    content,
    format,
    parsed: textFormat ? null : parsed,
    docs: textFormat ? [] : docs,
    parseError: textFormat ? null : error,
  };
}

// ====================================================================== line-based parsers

export interface DockerInstruction {
  line: number;
  instr: string;
  args: string;
  /** Index of the build stage (FROM) this instruction belongs to. */
  stage: number;
}

export function parseDockerfile(text: string): DockerInstruction[] {
  const out: DockerInstruction[] = [];
  const lines = text.split(/\r?\n/);
  let stage = -1;
  for (let i = 0; i < lines.length; i++) {
    const startLine = i + 1;
    let line = lines[i];
    if (!line.trim() || line.trim().startsWith("#")) continue;
    while (/\\\s*$/.test(line) && i + 1 < lines.length) {
      i++;
      const next = lines[i];
      line = line.replace(/\\\s*$/, " ") + (next.trim().startsWith("#") ? "" : next);
    }
    const m = line.trim().match(/^([A-Za-z]+)\s+([\s\S]*)$/);
    if (!m) continue;
    const instr = m[1].toUpperCase();
    if (instr === "FROM") stage++;
    out.push({ line: startLine, instr, args: m[2].trim(), stage: Math.max(stage, 0) });
  }
  return out;
}

/** ENV/ARG pairs: `ENV A=1 B="two words"`, legacy `ENV A value`, `ARG A=1`. */
export function dockerPairs(ins: DockerInstruction): Array<{ key: string; value: string | null }> {
  if (ins.instr !== "ENV" && ins.instr !== "ARG") return [];
  if (!ins.args.includes("=")) {
    const [key, ...rest] = ins.args.split(/\s+/);
    return [{ key, value: ins.instr === "ENV" ? rest.join(" ") : null }];
  }
  const out: Array<{ key: string; value: string | null }> = [];
  for (const m of ins.args.matchAll(/([A-Za-z_][A-Za-z0-9_]*)(?:=("(?:[^"\\]|\\.)*"|'[^']*'|\S*))?/g)) {
    out.push({ key: m[1], value: m[2] === undefined ? null : unquote(m[2]) });
  }
  return out;
}

export function unquote(v: string): string {
  const t = v.trim();
  if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))) return t.slice(1, -1);
  return t;
}

export interface EnvPair {
  line: number;
  key: string;
  value: string;
}

export function parseEnvFile(text: string): EnvPair[] {
  const out: EnvPair[] = [];
  text.split(/\r?\n/).forEach((raw, i) => {
    const m = raw.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*=\s*(.*)$/);
    if (!m) return;
    let value = m[2];
    // Strip trailing comments from unquoted values.
    if (!/^["']/.test(value.trim())) value = value.replace(/\s+#.*$/, "");
    out.push({ line: i + 1, key: m[1], value: unquote(value) });
  });
  return out;
}

/** One nginx directive or block. Blocks have children. */
export interface NginxNode {
  name: string;
  args: string[];
  line: number;
  children?: NginxNode[];
}

/**
 * Small nginx tokenizer: words, quoted strings, `;`, `{`, `}` and `#`
 * comments. Unbalanced braces are tolerated (pasted fragments are common).
 */
export function parseNginx(text: string): NginxNode[] {
  const root: NginxNode = { name: "#root", args: [], line: 0, children: [] };
  const stack: NginxNode[] = [root];
  let words: string[] = [];
  let wordsLine = 0;
  let line = 1;
  let i = 0;
  const emit = (block: boolean) => {
    if (!words.length) return null;
    const node: NginxNode = { name: words[0], args: words.slice(1), line: wordsLine, ...(block ? { children: [] } : {}) };
    stack[stack.length - 1].children!.push(node);
    words = [];
    return node;
  };
  while (i < text.length) {
    const ch = text[i];
    if (ch === "\n") {
      line++;
      i++;
    } else if (/\s/.test(ch)) {
      i++;
    } else if (ch === "#") {
      while (i < text.length && text[i] !== "\n") i++;
    } else if (ch === ";") {
      emit(false);
      i++;
    } else if (ch === "{") {
      const node = emit(true);
      if (node) stack.push(node);
      i++;
    } else if (ch === "}") {
      emit(false);
      if (stack.length > 1) stack.pop();
      i++;
    } else {
      if (!words.length) wordsLine = line;
      let word = "";
      if (ch === '"' || ch === "'") {
        const q = ch;
        i++;
        while (i < text.length && text[i] !== q) {
          if (text[i] === "\\" && i + 1 < text.length) word += text[i++];
          if (text[i] === "\n") line++;
          word += text[i++];
        }
        i++;
      } else {
        while (i < text.length && !/[\s;{}]/.test(text[i])) word += text[i++];
      }
      words.push(word);
    }
  }
  emit(false);
  return root.children!;
}

/** Depth-first walk with the chain of enclosing blocks. */
export function walkNginx(nodes: NginxNode[], fn: (node: NginxNode, parents: NginxNode[]) => void, parents: NginxNode[] = []): void {
  for (const n of nodes) {
    fn(n, parents);
    if (n.children) walkNginx(n.children, fn, [...parents, n]);
  }
}

export interface ApacheDirective {
  line: number;
  name: string;
  args: string;
  /** Enclosing sections, outermost first, e.g. ["VirtualHost *:443", "Directory /var/www"]. */
  sections: string[];
}

export function parseApache(text: string): ApacheDirective[] {
  const out: ApacheDirective[] = [];
  const sections: string[] = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const startLine = i + 1;
    let line = lines[i];
    while (/\\\s*$/.test(line) && i + 1 < lines.length) line = line.replace(/\\\s*$/, " ") + lines[++i];
    const t = line.trim();
    if (!t || t.startsWith("#")) continue;
    const close = t.match(/^<\/\s*([\w:]+)\s*>/);
    if (close) {
      sections.pop();
      continue;
    }
    const open = t.match(/^<\s*([\w:]+)\s*([^>]*)>/);
    if (open) {
      sections.push(`${open[1]} ${open[2]}`.trim());
      continue;
    }
    const m = t.match(/^([\w:]+)\s*(.*)$/);
    if (m) out.push({ line: startLine, name: m[1], args: m[2], sections: [...sections] });
  }
  return out;
}

/** The text of a 1-based line, trimmed and length-capped (not redacted: callers redact). */
export function lineAt(text: string, line: number): string {
  const l = text.split(/\r?\n/)[line - 1] ?? "";
  const t = l.trim().replace(/\s+/g, " ");
  return t.length > 200 ? `${t.slice(0, 200)}…` : t;
}
