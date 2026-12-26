import { redactText } from "@/lib/security/redact";
import { findSecrets, isLikelyRealSecret } from "@/lib/security/secretPatterns";
import { dockerPairs, lineAt, parseApache, parseDockerfile, parseEnvFile, parseNginx, walkNginx, type NginxNode } from "../static-configs";
import type { ManifestContext, RawFinding, Severity, YamlDoc } from "../types";
import { defineRule } from "./helpers";

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === "object" && !Array.isArray(v);
const asObj = (v: unknown): Obj => (isObj(v) ? v : {});
const asArr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const str = (v: unknown): string | null => (typeof v === "string" ? v : typeof v === "number" || typeof v === "boolean" ? String(v) : null);

/** `file:line` plus a redacted one-line snippet. */
function at(ctx: ManifestContext, line: number): { affectedLocation: string; snippet: string } {
  return { affectedLocation: `${ctx.filename}:${line}`, snippet: redactText(lineAt(ctx.content, line)) };
}

function ev(ctx: ManifestContext, line: number, message: string, extra: Partial<RawFinding> = {}): RawFinding {
  const { affectedLocation, snippet } = at(ctx, line);
  return { evidence: snippet ? `${message}. Line ${line}: ${snippet}` : message, affectedLocation, ...extra };
}

// ====================================================================== shared extraction

/** A key/value setting from any supported format, with where it came from. */
interface Setting {
  key: string;
  value: string;
  line: number;
  where: string;
}

const K8S_POD_PATHS: Record<string, string[]> = {
  Pod: ["spec"],
  Deployment: ["spec", "template", "spec"],
  StatefulSet: ["spec", "template", "spec"],
  DaemonSet: ["spec", "template", "spec"],
  ReplicaSet: ["spec", "template", "spec"],
  ReplicationController: ["spec", "template", "spec"],
  Job: ["spec", "template", "spec"],
  CronJob: ["spec", "jobTemplate", "spec", "template", "spec"],
};

interface Workload {
  doc: YamlDoc;
  kind: string;
  name: string;
  specPath: string[];
  spec: Obj;
}

function getPath(v: unknown, path: Array<string | number>): unknown {
  let cur = v;
  for (const p of path) cur = Array.isArray(cur) ? cur[p as number] : asObj(cur)[p as string];
  return cur;
}

function workloads(ctx: ManifestContext): Workload[] {
  if (ctx.format !== "k8s") return [];
  const out: Workload[] = [];
  for (const doc of ctx.docs) {
    const v = asObj(doc.value);
    const kind = str(v.kind) ?? "";
    // `kind: List` wraps several objects.
    const items = kind === "List" ? asArr(v.items).map((item, i) => ({ value: asObj(item), prefix: ["items", i] as Array<string | number> })) : [{ value: v, prefix: [] as Array<string | number> }];
    for (const { value, prefix } of items) {
      const k = str(value.kind) ?? "";
      const specPath = K8S_POD_PATHS[k];
      if (!specPath) continue;
      const spec = asObj(getPath(value, specPath));
      out.push({ doc, kind: k, name: str(asObj(value.metadata).name) ?? "(unnamed)", specPath: [...prefix.map(String), ...specPath], spec });
    }
  }
  return out;
}

interface Container {
  w: Workload;
  c: Obj;
  name: string;
  path: Array<string | number>;
}

function containers(ctx: ManifestContext): Container[] {
  const out: Container[] = [];
  for (const w of workloads(ctx)) {
    for (const field of ["initContainers", "containers"] as const) {
      asArr(w.spec[field]).forEach((c, i) => {
        if (isObj(c)) out.push({ w, c, name: str(c.name) ?? `#${i + 1}`, path: [...w.specPath, field, i] });
      });
    }
  }
  return out;
}

function composeServices(ctx: ManifestContext): Array<{ name: string; s: Obj; doc: YamlDoc }> {
  if (ctx.format !== "compose" || !ctx.docs[0]) return [];
  const doc = ctx.docs[0];
  return Object.entries(asObj(asObj(doc.value).services)).map(([name, s]) => ({ name, s: asObj(s), doc }));
}

/** Environment variables declared in any format. */
function settings(ctx: ManifestContext): Setting[] {
  const out: Setting[] = [];
  if (ctx.format === "env") {
    for (const p of parseEnvFile(ctx.content)) out.push({ key: p.key, value: p.value, line: p.line, where: "" });
  } else if (ctx.format === "dockerfile") {
    for (const ins of parseDockerfile(ctx.content)) {
      for (const p of dockerPairs(ins)) if (p.value !== null) out.push({ key: p.key, value: p.value, line: ins.line, where: ins.instr });
    }
  } else if (ctx.format === "compose") {
    for (const { name, s, doc } of composeServices(ctx)) {
      const env = s.environment;
      if (Array.isArray(env)) {
        env.forEach((entry, i) => {
          const m = typeof entry === "string" ? entry.match(/^([^=]+)=(.*)$/) : null;
          if (m) out.push({ key: m[1].trim(), value: m[2], line: doc.line(["services", name, "environment", i]), where: `service ${name}` });
        });
      } else if (isObj(env)) {
        for (const [key, value] of Object.entries(env)) {
          const v = str(value);
          if (v !== null) out.push({ key, value: v, line: doc.line(["services", name, "environment", key]), where: `service ${name}` });
        }
      }
    }
  } else if (ctx.format === "k8s") {
    for (const { w, c, name, path } of containers(ctx)) {
      asArr(c.env).forEach((e, j) => {
        const entry = asObj(e);
        const v = str(entry.value);
        if (typeof entry.name === "string" && v !== null) out.push({ key: entry.name, value: v, line: w.doc.line([...path, "env", j, "value"]), where: `${w.kind} ${w.name}, container ${name}` });
      });
    }
  }
  return out;
}

// ====================================================================== secrets

const SECRET_NAME = /(pass(word|wd)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth[_-]?key|signing[_-]?key|client[_-]?secret|dsn)/i;
const NOT_A_SECRET_NAME = /(_|^)(URL|URI|ENDPOINT|HOST|PORT|PATH|FILE|DIR|LENGTH|TTL|EXPIRY|EXPIRES|ENABLED|HEADER|NAME|ID|TYPE|MODE|REGION|ALGORITHM|ISSUER|AUDIENCE)$/i;
const PLACEHOLDER_VALUE =
  /^(|changeme|change[-_]?me.*|your[-_ ].*|.*\byour\b.*|replace[-_ ]?me.*|<[^>]*>|\$\{[^}]*\}|\$\(.*\)|\$[A-Za-z_][A-Za-z0-9_]*|x+|\*+|\.\.\.|example.*|dummy.*|placeholder|todo|tbd|null|none|secret|password|test|sample|fake.*|redacted)$/i;

export function isSecretName(key: string): boolean {
  return SECRET_NAME.test(key) && !NOT_A_SECRET_NAME.test(key);
}

export function isPlaceholder(value: string): boolean {
  return PLACEHOLDER_VALUE.test(value.trim());
}

/** Never quote the value: name and length only. */
const masked = (key: string, value: string) => `${key}=…[REDACTED, ${value.length} chars]`;

export const configSecret = defineRule<ManifestContext>(
  {
    id: "CFG-SECRET-IN-CONFIG",
    title: "Credential hard-coded in a config file",
    owaspCode: "LLM02",
    cwe: "CWE-798",
    severity: "high",
    confidence: "high",
    appliesTo: ["manifest"],
    description:
      "A credential is written into a Dockerfile, compose file, Kubernetes manifest, server config or .env example instead of being injected at runtime. Dockerfile ENV/ARG values are also baked into image layers anyone with the image can read.",
    businessImpact: "Anyone with repository or image access gets the key: model spend, data access and impersonation of your service.",
    steps: [
      "Rotate the credential now: assume it is compromised.",
      "Inject secrets at runtime: Kubernetes Secret + secretKeyRef, Docker/compose secrets, or your cloud secret manager.",
      "Never pass secrets through Dockerfile ENV or ARG; use BuildKit --mount=type=secret for build-time secrets.",
      "Keep .env.example values as obvious placeholders and add secret scanning (e.g. gitleaks) to CI.",
    ],
    patch: {
      language: "yaml",
      code: `# Kubernetes: reference a Secret instead of an inline value
env:
  - name: OPENAI_API_KEY
    valueFrom:
      secretKeyRef:
        name: llm-provider
        key: openai-api-key`,
    },
    references: ["https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html", "https://docs.docker.com/build/building/secrets/"],
  },
  (ctx) => {
    const out: RawFinding[] = [];
    const seenLines = new Set<number>();
    for (const s of settings(ctx)) {
      if (!s.value || isPlaceholder(s.value)) continue;
      const vendor = findSecrets(s.value).find((m) => m.patternId !== "generic_secret");
      // .env examples are templates: only real-looking values count. Elsewhere any literal for a secret-named key is hard-coded.
      const looksReal = vendor || (isSecretName(s.key) && (ctx.format !== "env" || isLikelyRealSecret("generic_secret", s.value)));
      if (!looksReal) continue;
      seenLines.add(s.line);
      const what = vendor ? vendor.label : "Secret-named variable with a literal value";
      out.push({
        evidence: `${what}${s.where ? ` (${s.where})` : ""}: ${masked(s.key, s.value)}`,
        affectedLocation: `${ctx.filename}:${s.line}`,
        severity: ctx.format === "env" && !vendor ? "medium" : "high",
        confidence: vendor ? "high" : "medium",
      });
    }
    // Anything the settings view missed (command args, labels, proxy headers): vendor key patterns anywhere in the text.
    if (["nginx", "apache", "dockerfile", "compose", "k8s", "env"].includes(ctx.format)) {
      ctx.content.split(/\r?\n/).forEach((line, i) => {
        if (seenLines.has(i + 1) || line.trim().startsWith("#")) return;
        const m = findSecrets(line).find((x) => x.patternId !== "generic_secret");
        if (m) out.push({ evidence: `${m.label} in config: ${redactText(line.trim()).slice(0, 160)}`, affectedLocation: `${ctx.filename}:${i + 1}` });
      });
    }
    return out.slice(0, 25);
  },
);

export const debugEnabled = defineRule<ManifestContext>(
  {
    id: "CFG-DEBUG-ENABLED",
    title: "Debug or development mode enabled in config",
    owaspCode: "LLM02",
    cwe: "CWE-489",
    severity: "low",
    confidence: "medium",
    appliesTo: ["manifest"],
    description:
      "A debug flag or development environment is set (DEBUG=true, NODE_ENV=development, FLASK_DEBUG=1, …). Debug modes return stack traces, enable interactive consoles and relax security checks.",
    businessImpact: "Error pages can reveal prompts, keys and file paths; some debug consoles (Werkzeug) allow remote code execution.",
    steps: [
      "Set production values in deployed configs: NODE_ENV=production, DEBUG=false.",
      "In example files, ship safe defaults and document how to enable debug locally.",
      "Fail startup if debug is on while the app binds to a public interface.",
    ],
    patch: { language: "bash", code: "NODE_ENV=production\nDEBUG=false\nFLASK_DEBUG=0" },
    references: ["https://cwe.mitre.org/data/definitions/489.html"],
  },
  (ctx) =>
    settings(ctx)
      .filter(
        (s) =>
          (/(^|_)DEBUG$/i.test(s.key) && /^(true|1|yes|on|\*)$/i.test(s.value.trim())) ||
          (/^(NODE_ENV|APP_ENV|RAILS_ENV|RACK_ENV|FLASK_ENV|ENVIRONMENT|ENV|ASPNETCORE_ENVIRONMENT|DJANGO_ENV)$/i.test(s.key) && /^(dev|development|debug|local)$/i.test(s.value.trim())),
      )
      .slice(0, 10)
      .map((s) => ({ evidence: `${s.key}=${s.value.trim()}${s.where ? ` (${s.where})` : ""}`, affectedLocation: `${ctx.filename}:${s.line}` })),
);

// ====================================================================== images

/** True when an image reference can silently change: no tag, or :latest. Digests and explicit tags pass. */
export function isUnpinnedImage(ref: string): boolean {
  const r = ref.trim();
  if (!r || r.includes("@sha256:") || /^scratch$/i.test(r) || r.includes("$")) return false;
  const lastSlash = r.lastIndexOf("/");
  const colon = r.lastIndexOf(":");
  const tag = colon > lastSlash ? r.slice(colon + 1) : null;
  return tag === null || tag.toLowerCase() === "latest";
}

export const imageUnpinned = defineRule<ManifestContext>(
  {
    id: "CFG-IMAGE-UNPINNED",
    title: "Container image not pinned (:latest or no tag)",
    owaspCode: "LLM03",
    cwe: "CWE-829",
    severity: "medium",
    confidence: "high",
    appliesTo: ["manifest"],
    description: "An image is referenced as :latest or with no tag, so every build or pod restart can pull different code, including a compromised upstream release.",
    businessImpact: "Builds are not reproducible and a poisoned or breaking upstream image reaches production without review.",
    steps: ["Pin to an explicit version tag at minimum.", "Better: pin by digest (image@sha256:…) and let Renovate/Dependabot propose updates.", "Pull from a registry you control."],
    patch: { language: "dockerfile", code: "FROM node:22.11-alpine@sha256:<digest>" },
    references: ["https://docs.docker.com/build/building/best-practices/#pin-base-image-versions", "https://genai.owasp.org/llmrisk/llm032025-supply-chain/"],
  },
  (ctx) => {
    const out: RawFinding[] = [];
    if (ctx.format === "dockerfile") {
      const stages = new Set<string>();
      for (const ins of parseDockerfile(ctx.content)) {
        if (ins.instr !== "FROM") continue;
        const parts = ins.args.split(/\s+/).filter((p) => !p.startsWith("--"));
        const image = parts[0] ?? "";
        // `FROM build` refers to an earlier stage, not a registry image.
        if (!stages.has(image.toLowerCase()) && isUnpinnedImage(image)) out.push(ev(ctx, ins.line, `Base image ${image} is not pinned`));
        if (parts[1]?.toUpperCase() === "AS" && parts[2]) stages.add(parts[2].toLowerCase());
      }
    }
    for (const { name, s, doc } of composeServices(ctx)) {
      const image = str(s.image);
      if (image && isUnpinnedImage(image)) out.push(ev(ctx, doc.line(["services", name, "image"]), `Service ${name} uses ${image}`));
    }
    for (const { w, c, name, path } of containers(ctx)) {
      const image = str(c.image);
      if (image && isUnpinnedImage(image)) out.push(ev(ctx, w.doc.line([...path, "image"]), `${w.kind} ${w.name}, container ${name} uses ${image}`));
    }
    return out;
  },
);

// ====================================================================== container privileges

export const containerRoot = defineRule<ManifestContext>(
  {
    id: "CFG-CONTAINER-ROOT",
    title: "Container runs as root",
    owaspCode: "INFRA",
    cwe: "CWE-250",
    severity: "medium",
    confidence: "high",
    appliesTo: ["manifest"],
    description: "The final image stage has no USER instruction (or sets root), or the compose service overrides user to root. Processes in the container then run as UID 0.",
    businessImpact: "If the AI service is compromised (for example through a tool or output-handling bug), the attacker is root inside the container, one kernel or runtime bug away from the host.",
    steps: ["Create an unprivileged user in the image and switch to it with USER.", "Make application files read-only to that user.", "In Kubernetes, also set runAsNonRoot: true."],
    patch: {
      language: "dockerfile",
      code: `RUN addgroup -S app && adduser -S -G app app
COPY --chown=app:app . /app
USER app`,
    },
    references: ["https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html#rule-2-set-a-user"],
  },
  (ctx) => {
    if (ctx.format === "dockerfile") {
      const ins = parseDockerfile(ctx.content);
      if (!ins.length) return [];
      const lastStage = Math.max(...ins.map((i) => i.stage));
      const users = ins.filter((i) => i.stage === lastStage && i.instr === "USER");
      const last = users.at(-1);
      if (!last) {
        const from = ins.filter((i) => i.instr === "FROM").at(-1);
        return [ev(ctx, from?.line ?? 1, "Final stage has no USER instruction, so it runs as root")];
      }
      if (/^(root|0)(:.*)?$/i.test(last.args.trim())) return [ev(ctx, last.line, "Final USER is root")];
      return [];
    }
    return composeServices(ctx)
      .filter(({ s }) => /^(root|0)(:.*)?$/i.test(str(s.user) ?? ""))
      .map(({ name, doc }) => ev(ctx, doc.line(["services", name, "user"]), `Service ${name} runs as root`));
  },
);

const DANGEROUS_CAPS = /^(ALL|SYS_ADMIN|SYS_PTRACE|SYS_MODULE|NET_ADMIN|DAC_READ_SEARCH)$/i;

export const privileged = defineRule<ManifestContext>(
  {
    id: "CFG-PRIVILEGED",
    title: "Privileged container or dangerous capabilities",
    owaspCode: "INFRA",
    cwe: "CWE-250",
    severity: "high",
    confidence: "high",
    appliesTo: ["manifest"],
    description: "privileged: true (or capabilities such as SYS_ADMIN or ALL) gives the container almost all of the host's kernel powers.",
    businessImpact: "A compromise of this container is effectively a compromise of the node or host and every other workload on it.",
    steps: ["Remove privileged: true.", "Drop all capabilities and add back only the specific ones needed.", "Use a dedicated, isolated node pool for anything that truly needs privileges."],
    patch: {
      language: "yaml",
      code: `securityContext:
  privileged: false
  allowPrivilegeEscalation: false
  capabilities:
    drop: ["ALL"]`,
    },
    references: ["https://kubernetes.io/docs/concepts/security/pod-security-standards/#baseline"],
  },
  (ctx) => {
    const out: RawFinding[] = [];
    for (const { name, s, doc } of composeServices(ctx)) {
      if (s.privileged === true) out.push(ev(ctx, doc.line(["services", name, "privileged"]), `Service ${name} is privileged`));
      asArr(s.cap_add).forEach((cap, i) => {
        if (typeof cap === "string" && DANGEROUS_CAPS.test(cap)) out.push(ev(ctx, doc.line(["services", name, "cap_add", i]), `Service ${name} adds capability ${cap}`));
      });
    }
    for (const { w, c, name, path } of containers(ctx)) {
      const sc = asObj(c.securityContext);
      if (sc.privileged === true) out.push(ev(ctx, w.doc.line([...path, "securityContext", "privileged"]), `${w.kind} ${w.name}, container ${name} is privileged`));
      asArr(asObj(sc.capabilities).add).forEach((cap, i) => {
        if (typeof cap === "string" && DANGEROUS_CAPS.test(cap)) out.push(ev(ctx, w.doc.line([...path, "securityContext", "capabilities", "add", i]), `${w.kind} ${w.name}, container ${name} adds capability ${cap}`));
      });
    }
    return out;
  },
);

export const hostNamespace = defineRule<ManifestContext>(
  {
    id: "CFG-HOST-NAMESPACE",
    title: "Container shares the host network, PID or IPC namespace",
    owaspCode: "INFRA",
    cwe: "CWE-668",
    severity: "medium",
    confidence: "high",
    appliesTo: ["manifest"],
    description: "network_mode: host, pid: host, hostNetwork, hostPID or hostIPC removes the isolation between the container and the host.",
    businessImpact: "The container can reach services bound to the host's localhost (including cloud metadata and other AI backends) and see or signal host processes.",
    steps: ["Remove host namespace sharing and publish only the ports you need.", "If host networking is truly required, isolate the workload on its own node."],
    patch: { language: "yaml", code: "# compose\nservices:\n  api:\n    ports: [\"8080:8080\"]   # instead of network_mode: host" },
    references: ["https://kubernetes.io/docs/concepts/security/pod-security-standards/#baseline"],
  },
  (ctx) => {
    const out: RawFinding[] = [];
    for (const { name, s, doc } of composeServices(ctx)) {
      for (const key of ["network_mode", "pid", "ipc"] as const) {
        if (str(s[key]) === "host") out.push(ev(ctx, doc.line(["services", name, key]), `Service ${name}: ${key}: host`));
      }
    }
    for (const w of workloads(ctx)) {
      for (const key of ["hostNetwork", "hostPID", "hostIPC"] as const) {
        if (w.spec[key] === true) out.push(ev(ctx, w.doc.line([...w.specPath, key]), `${w.kind} ${w.name}: ${key}: true`));
      }
    }
    return out;
  },
);

const SENSITIVE_HOST_PATH = /^(\/|\/(etc|root|proc|sys|boot|dev|home|var\/lib\/docker|var\/lib\/kubelet|var\/run|run)(\/.*)?|.*docker\.sock|.*containerd\.sock|[A-Za-z]:\\?)$/i;

export const sensitiveMount = defineRule<ManifestContext>(
  {
    id: "CFG-SENSITIVE-MOUNT",
    title: "Sensitive host path mounted into a container",
    owaspCode: "INFRA",
    cwe: "CWE-668",
    severity: "high",
    confidence: "high",
    appliesTo: ["manifest"],
    description: "A bind mount or hostPath volume exposes the Docker socket, the host root, /etc, /proc, /sys or another system path to the container.",
    businessImpact: "Mounting the Docker socket or host root is equivalent to giving the container root on the host.",
    steps: ["Remove the mount.", "Use a named volume or a narrowly scoped directory instead.", "If a tool needs the Docker API, put an authorising proxy in front of it."],
    patch: { language: "yaml", code: "volumes:\n  - app-data:/app/data   # named volume instead of a host path" },
    references: ["https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html#rule-1-do-not-expose-the-docker-daemon-socket-even-to-the-containers"],
  },
  (ctx) => {
    const out: RawFinding[] = [];
    for (const { name, s, doc } of composeServices(ctx)) {
      asArr(s.volumes).forEach((v, i) => {
        const source = typeof v === "string" ? (v.match(/^([^:]+(?::\\[^:]*)?):/)?.[1] ?? null) : isObj(v) && v.type === "bind" ? str(v.source) : null;
        if (source && SENSITIVE_HOST_PATH.test(source.trim())) out.push(ev(ctx, doc.line(["services", name, "volumes", i]), `Service ${name} mounts host path ${source}`));
      });
    }
    for (const w of workloads(ctx)) {
      asArr(w.spec.volumes).forEach((v, i) => {
        const p = str(asObj(asObj(v).hostPath).path);
        if (p && SENSITIVE_HOST_PATH.test(p)) out.push(ev(ctx, w.doc.line([...w.specPath, "volumes", i, "hostPath", "path"]), `${w.kind} ${w.name} mounts hostPath ${p}`));
      });
    }
    return out;
  },
);

// ====================================================================== Kubernetes

export const k8sRunAsRoot = defineRule<ManifestContext>(
  {
    id: "CFG-K8S-RUN-AS-ROOT",
    title: "Pod is allowed to run as root",
    owaspCode: "INFRA",
    cwe: "CWE-250",
    severity: "medium",
    confidence: "medium",
    appliesTo: ["manifest"],
    description: "Neither the pod nor the container sets runAsNonRoot: true (or it is false, or runAsUser is 0), so the container runs as root whenever the image does.",
    businessImpact: "A compromised AI workload gets root inside the container, widening the blast radius of any escape.",
    steps: ["Set runAsNonRoot: true and a non-zero runAsUser in the pod securityContext.", "Build images with a non-root USER so the setting does not break start-up."],
    patch: {
      language: "yaml",
      code: `spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    seccompProfile:
      type: RuntimeDefault`,
    },
    references: ["https://kubernetes.io/docs/concepts/security/pod-security-standards/#restricted"],
  },
  (ctx) => {
    const out: RawFinding[] = [];
    for (const { w, c, name, path } of containers(ctx)) {
      const pod = asObj(w.spec.securityContext);
      const own = asObj(c.securityContext);
      const nonRoot = own.runAsNonRoot ?? pod.runAsNonRoot;
      const user = own.runAsUser ?? pod.runAsUser;
      const label = `${w.kind} ${w.name}, container ${name}`;
      if (user === 0) {
        out.push(ev(ctx, w.doc.line(own.runAsUser !== undefined ? [...path, "securityContext", "runAsUser"] : [...w.specPath, "securityContext", "runAsUser"]), `${label}: runAsUser: 0`, { confidence: "high" }));
      } else if (nonRoot === false) {
        out.push(ev(ctx, w.doc.line(own.runAsNonRoot !== undefined ? [...path, "securityContext", "runAsNonRoot"] : [...w.specPath, "securityContext", "runAsNonRoot"]), `${label}: runAsNonRoot: false`, { confidence: "high" }));
      } else if (nonRoot !== true && !(typeof user === "number" && user > 0)) {
        out.push(ev(ctx, w.doc.line(path), `${label}: runAsNonRoot is not set`));
      }
    }
    return out;
  },
);

export const k8sPrivEscalation = defineRule<ManifestContext>(
  {
    id: "CFG-K8S-PRIV-ESCALATION",
    title: "Privilege escalation allowed",
    owaspCode: "INFRA",
    cwe: "CWE-269",
    severity: "medium",
    confidence: "high",
    appliesTo: ["manifest"],
    description: "allowPrivilegeEscalation is true or unset (it defaults to true), so a process can gain more privileges than its parent through setuid binaries.",
    businessImpact: "Lets an attacker inside the container climb from the app user to root.",
    steps: ["Set allowPrivilegeEscalation: false on every container.", "Drop all capabilities."],
    patch: { language: "yaml", code: "securityContext:\n  allowPrivilegeEscalation: false\n  capabilities:\n    drop: [\"ALL\"]" },
    references: ["https://kubernetes.io/docs/concepts/security/pod-security-standards/#restricted"],
  },
  (ctx) =>
    containers(ctx).flatMap(({ w, c, name, path }) => {
      const v = asObj(c.securityContext).allowPrivilegeEscalation;
      const label = `${w.kind} ${w.name}, container ${name}`;
      if (v === true) return [ev(ctx, w.doc.line([...path, "securityContext", "allowPrivilegeEscalation"]), `${label}: allowPrivilegeEscalation: true`)];
      if (v === undefined) return [ev(ctx, w.doc.line(path), `${label}: allowPrivilegeEscalation is not set (defaults to true)`, { severity: "low" as Severity })];
      return [];
    }),
);

export const k8sNoLimits = defineRule<ManifestContext>(
  {
    id: "CFG-K8S-NO-LIMITS",
    title: "Container has no CPU or memory limits",
    owaspCode: "LLM10",
    cwe: "CWE-770",
    severity: "low",
    confidence: "high",
    appliesTo: ["manifest"],
    description: "Without resources.limits, one container can use all of a node's CPU or memory. Model inference and embedding jobs are especially prone to this.",
    businessImpact: "A traffic spike or abusive prompt can starve or evict other workloads on the node (denial of service).",
    steps: ["Set resources.requests and resources.limits for cpu and memory.", "Add a LimitRange per namespace so new workloads get defaults."],
    patch: { language: "yaml", code: "resources:\n  requests:\n    cpu: 250m\n    memory: 512Mi\n  limits:\n    cpu: \"1\"\n    memory: 1Gi" },
    references: ["https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/"],
  },
  (ctx) =>
    containers(ctx).flatMap(({ w, c, name, path }) => {
      const limits = asObj(asObj(c.resources).limits);
      const missing = (["cpu", "memory"] as const).filter((k) => limits[k] === undefined);
      return missing.length ? [ev(ctx, w.doc.line(c.resources ? [...path, "resources"] : path), `${w.kind} ${w.name}, container ${name}: no ${missing.join(" or ")} limit`)] : [];
    }),
);

export const k8sRbacWildcard = defineRule<ManifestContext>(
  {
    id: "CFG-K8S-RBAC-WILDCARD",
    title: "RBAC role grants wildcard permissions",
    owaspCode: "INFRA",
    cwe: "CWE-269",
    severity: "high",
    confidence: "high",
    appliesTo: ["manifest"],
    description: 'A Role or ClusterRole uses "*" in verbs, resources or apiGroups, granting every current and future permission in that scope.',
    businessImpact: "Any pod bound to this role (for example an agent with a Kubernetes tool) can read secrets or take over the namespace or cluster.",
    steps: ["List the exact apiGroups, resources and verbs the workload needs.", "Prefer namespaced Roles over ClusterRoles.", "Audit with kubectl auth can-i --list --as=system:serviceaccount:<ns>:<sa>."],
    patch: {
      language: "yaml",
      code: `rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get", "list"]`,
    },
    references: ["https://kubernetes.io/docs/concepts/security/rbac-good-practices/"],
  },
  (ctx) => {
    if (ctx.format !== "k8s") return [];
    const out: RawFinding[] = [];
    for (const doc of ctx.docs) {
      const v = asObj(doc.value);
      if (v.kind !== "Role" && v.kind !== "ClusterRole") continue;
      asArr(v.rules).forEach((rule, i) => {
        for (const field of ["verbs", "resources", "apiGroups"] as const) {
          const list = asArr(asObj(rule)[field]);
          const idx = list.indexOf("*");
          if (idx >= 0) {
            out.push(ev(ctx, doc.line(["rules", i, field, idx]), `${v.kind} ${str(asObj(v.metadata).name) ?? ""}: ${field} contains "*"`, { severity: v.kind === "ClusterRole" ? "critical" : "high" }));
          }
        }
      });
    }
    return out;
  },
);

// ====================================================================== nginx / Apache

const WEAK_PROTOCOL = /^(SSLv2|SSLv3|TLSv1|TLSv1\.0|TLSv1\.1)$/i;
const WEAK_CIPHER = /(^|[:+!\s-])(RC4|DES|3DES|NULL|EXPORT|EXP|MD5|aNULL|eNULL|ADH|AECDH)([:\s-]|$)/;

function nginxTree(ctx: ManifestContext): NginxNode[] {
  return ctx.format === "nginx" ? parseNginx(ctx.content) : [];
}

function nginxAll(nodes: NginxNode[]): Array<{ node: NginxNode; parents: NginxNode[] }> {
  const out: Array<{ node: NginxNode; parents: NginxNode[] }> = [];
  walkNginx(nodes, (node, parents) => out.push({ node, parents }));
  return out;
}

const apache = (ctx: ManifestContext) => (ctx.format === "apache" ? parseApache(ctx.content) : []);

export const webWeakTls = defineRule<ManifestContext>(
  {
    id: "CFG-WEB-WEAK-TLS",
    title: "Web server allows outdated TLS protocols or weak ciphers",
    owaspCode: "WEB",
    cwe: "CWE-327",
    severity: "high",
    confidence: "high",
    appliesTo: ["manifest"],
    description: "ssl_protocols / SSLProtocol enables SSLv3, TLS 1.0 or TLS 1.1, or the cipher list includes RC4, DES, 3DES, NULL, EXPORT or MD5 suites.",
    businessImpact: "Traffic (prompts, responses, tokens) can be downgraded and decrypted by a network attacker; also fails PCI DSS and most compliance baselines.",
    steps: ["Allow only TLS 1.2 and 1.3.", "Use a modern cipher list (e.g. Mozilla's intermediate profile).", "Re-test with an external TLS scanner after reload."],
    patch: { language: "nginx", code: "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;\nssl_prefer_server_ciphers off;" },
    references: ["https://ssl-config.mozilla.org/", "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"],
  },
  (ctx) => {
    const out: RawFinding[] = [];
    for (const { node } of nginxAll(nginxTree(ctx))) {
      if (node.name === "ssl_protocols") {
        const weak = node.args.filter((a) => WEAK_PROTOCOL.test(a));
        if (weak.length) out.push(ev(ctx, node.line, `ssl_protocols enables ${weak.join(", ")}`));
      } else if (node.name === "ssl_ciphers" && WEAK_CIPHER.test(node.args.join(" ").replace(/!\w+/g, ""))) {
        out.push(ev(ctx, node.line, "ssl_ciphers includes weak cipher suites"));
      }
    }
    for (const d of apache(ctx)) {
      if (/^SSLProtocol$/i.test(d.name)) {
        const tokens = d.args.split(/\s+/);
        const enabled = tokens.filter((t) => /^\+?(SSLv3|TLSv1|TLSv1\.1)$/i.test(t));
        const all = tokens.some((t) => /^\+?all$/i.test(t));
        const excluded = (p: string) => tokens.some((t) => t.toLowerCase() === `-${p.toLowerCase()}`);
        const viaAll = all ? ["TLSv1", "TLSv1.1"].filter((p) => !excluded(p)) : [];
        const weak = [...new Set([...enabled.map((t) => t.replace(/^\+/, "")), ...viaAll])];
        if (weak.length) out.push(ev(ctx, d.line, `SSLProtocol enables ${weak.join(", ")}`, all && !enabled.length ? { confidence: "medium" } : {}));
      } else if (/^SSLCipherSuite$/i.test(d.name) && WEAK_CIPHER.test(d.args.replace(/!\w+/g, ""))) {
        out.push(ev(ctx, d.line, "SSLCipherSuite includes weak cipher suites"));
      }
    }
    return out;
  },
);

export const webNoHsts = defineRule<ManifestContext>(
  {
    id: "CFG-WEB-NO-HSTS",
    title: "TLS server block does not send HSTS",
    owaspCode: "WEB",
    cwe: "CWE-319",
    severity: "low",
    confidence: "medium",
    appliesTo: ["manifest"],
    description: "A server that terminates TLS never adds a Strict-Transport-Security header, so browsers can be downgraded to HTTP on first visit.",
    businessImpact: "Network attackers can strip TLS for users who type the bare domain.",
    steps: ["Add Strict-Transport-Security with max-age of at least one year in every TLS server block (or at http level)."],
    patch: { language: "nginx", code: 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;' },
    references: ["https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security"],
  },
  (ctx) => {
    const out: RawFinding[] = [];
    const tree = nginxTree(ctx);
    const hasHsts = (nodes: NginxNode[] | undefined): boolean =>
      (nodes ?? []).some((n) => (n.name === "add_header" && /^strict-transport-security$/i.test(n.args[0] ?? "")) || (n.children ? hasHsts(n.children) : false));
    const globalHsts = tree.some((n) => n.name === "add_header" && /^strict-transport-security$/i.test(n.args[0] ?? "")) || tree.some((n) => n.name === "http" && (n.children ?? []).some((c) => c.name === "add_header" && /^strict-transport-security$/i.test(c.args[0] ?? "")));
    for (const { node } of nginxAll(tree)) {
      if (node.name !== "server" || !node.children) continue;
      const tls = node.children.some((c) => (c.name === "listen" && c.args.some((a) => /^(ssl|quic)$/i.test(a) || /:?443$/.test(a))) || c.name === "ssl_certificate");
      if (tls && !globalHsts && !hasHsts(node.children)) out.push(ev(ctx, node.line, "TLS server block without Strict-Transport-Security"));
    }
    const dirs = apache(ctx);
    if (dirs.some((d) => /^SSLEngine$/i.test(d.name) && /^on$/i.test(d.args.trim())) && !dirs.some((d) => /^Header$/i.test(d.name) && /strict-transport-security/i.test(d.args))) {
      const first = dirs.find((d) => /^SSLEngine$/i.test(d.name))!;
      out.push(ev(ctx, first.line, "SSLEngine on without a Strict-Transport-Security header"));
    }
    return out;
  },
);

export const webCors = defineRule<ManifestContext>(
  {
    id: "CFG-WEB-CORS",
    title: "Web server sets permissive CORS",
    owaspCode: "WEB",
    cwe: "CWE-942",
    severity: "medium",
    confidence: "high",
    appliesTo: ["manifest"],
    description: 'The server config sends Access-Control-Allow-Origin "*" or echoes the request Origin ($http_origin / %{HTTP:Origin}) without checking it against an allowlist.',
    businessImpact: "Other websites can call your API from visitors' browsers and read the responses; with credentials allowed, as the signed-in user.",
    steps: ["Map allowed origins explicitly and only echo those.", "Never pair a wildcard or reflected origin with Access-Control-Allow-Credentials: true.", "Add Vary: Origin."],
    patch: {
      language: "nginx",
      code: `map $http_origin $cors_origin {
  default "";
  "https://app.example.com" $http_origin;
}
add_header Access-Control-Allow-Origin $cors_origin always;
add_header Vary Origin always;`,
    },
    references: ["https://portswigger.net/web-security/cors"],
  },
  (ctx) => {
    const out: RawFinding[] = [];
    const nodes = nginxAll(nginxTree(ctx));
    const mapsOrigin = nodes.some(({ node }) => node.name === "map" && node.args[0] === "$http_origin");
    const creds = nodes.some(({ node }) => node.name === "add_header" && /^access-control-allow-credentials$/i.test(node.args[0] ?? "") && /true/i.test(node.args[1] ?? ""));
    for (const { node } of nodes) {
      if (node.name !== "add_header" || !/^access-control-allow-origin$/i.test(node.args[0] ?? "")) continue;
      const value = node.args[1] ?? "";
      if (value === "*") out.push(ev(ctx, node.line, `Access-Control-Allow-Origin "*"${creds ? " with credentials" : ""}`, { severity: creds ? "high" : "medium" }));
      else if (value === "$http_origin" && !mapsOrigin) out.push(ev(ctx, node.line, `Origin reflected without an allowlist${creds ? " with credentials" : ""}`, { severity: creds ? "critical" : "high" }));
    }
    const dirs = apache(ctx);
    const aCreds = dirs.some((d) => /^Header$/i.test(d.name) && /access-control-allow-credentials\s+"?true/i.test(d.args));
    for (const d of dirs) {
      if (!/^Header$/i.test(d.name) || !/access-control-allow-origin/i.test(d.args)) continue;
      if (/access-control-allow-origin\s+"?\*"?/i.test(d.args)) out.push(ev(ctx, d.line, `Access-Control-Allow-Origin "*"${aCreds ? " with credentials" : ""}`, { severity: aCreds ? "high" : "medium" }));
      else if (/%\{(HTTP_ORIGIN|HTTP:Origin)\}|%\{ORIGIN_\w+\}e/i.test(d.args) && !/env=/i.test(d.args)) out.push(ev(ctx, d.line, "Origin reflected without an allowlist", { severity: aCreds ? "critical" : "high" }));
    }
    return out;
  },
);

export const webDotfiles = defineRule<ManifestContext>(
  {
    id: "CFG-WEB-DOTFILES",
    title: "Hidden files and directories are not blocked",
    owaspCode: "LLM02",
    cwe: "CWE-538",
    severity: "medium",
    confidence: "medium",
    appliesTo: ["manifest"],
    description: "The server serves files from a document root but has no rule denying dotfiles, so .env, .git/ and similar files are downloadable if they end up in that directory.",
    businessImpact: "A stray .env or .git directory exposes API keys, database credentials and full source code.",
    steps: ["Deny every path segment starting with a dot, except /.well-known/.", "Keep secrets and VCS metadata out of the web root."],
    patch: { language: "nginx", code: "location ~ /\\.(?!well-known/) {\n  deny all;\n  return 404;\n}" },
    references: ["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/03-Test_File_Extensions_Handling_for_Sensitive_Information"],
  },
  (ctx) => {
    const nodes = nginxAll(nginxTree(ctx));
    const root = nodes.find(({ node }) => node.name === "root" || node.name === "alias");
    if (root) {
      const blocked = nodes.some(({ node }) => node.name === "location" && node.args.some((a) => a.includes("/\\.") || a.includes("\\.git") || a.includes("\\.env")));
      return blocked ? [] : [ev(ctx, root.node.line, `Static files are served from ${root.node.args[0] ?? "a root"} with no dotfile deny rule`)];
    }
    const dirs = apache(ctx);
    const docRoot = dirs.find((d) => /^DocumentRoot$/i.test(d.name));
    if (!docRoot) return [];
    const blocked =
      dirs.some((d) => /^RedirectMatch$/i.test(d.name) && /\\\./.test(d.args)) ||
      dirs.some((d) => /^RewriteRule$/i.test(d.name) && /\\\./.test(d.args)) ||
      ctx.content.match(/<(FilesMatch|Files\s+~|DirectoryMatch|LocationMatch)\s+"?[^>]*\\\./i) !== null;
    return blocked ? [] : [ev(ctx, docRoot.line, `DocumentRoot ${docRoot.args} has no rule denying dotfiles`)];
  },
);

export const webNoRateLimit = defineRule<ManifestContext>(
  {
    id: "CFG-WEB-NO-RATE-LIMIT",
    title: "Reverse proxy has no request rate limiting",
    owaspCode: "LLM10",
    cwe: "CWE-770",
    severity: "medium",
    confidence: "medium",
    appliesTo: ["manifest"],
    description: "nginx proxies requests upstream but no location applies limit_req (a limit_req_zone on its own does nothing).",
    businessImpact: "Model-backed routes can be called as fast as a script can send requests: denial of wallet and capacity exhaustion.",
    steps: ["Define a limit_req_zone keyed on client IP or API key.", "Apply limit_req to AI routes with a small burst, and return 429.", "Keep per-user limits in the application as well."],
    patch: {
      language: "nginx",
      code: `limit_req_zone $binary_remote_addr zone=ai:10m rate=10r/m;

location /api/chat {
  limit_req zone=ai burst=5 nodelay;
  limit_req_status 429;
  proxy_pass http://app;
}`,
    },
    references: ["https://nginx.org/en/docs/http/ngx_http_limit_req_module.html", "https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/"],
  },
  (ctx) => {
    const nodes = nginxAll(nginxTree(ctx));
    const upstream = nodes.find(({ node }) => /^(proxy_pass|fastcgi_pass|uwsgi_pass|grpc_pass|scgi_pass)$/.test(node.name));
    if (!upstream || nodes.some(({ node }) => node.name === "limit_req")) return [];
    const zone = nodes.find(({ node }) => node.name === "limit_req_zone");
    return [ev(ctx, (zone ?? upstream).node.line, zone ? "limit_req_zone is defined but no location applies limit_req" : `${upstream.node.name} with no limit_req anywhere in the config`)];
  },
);

export const webServerTokens = defineRule<ManifestContext>(
  {
    id: "CFG-WEB-SERVER-TOKENS",
    title: "Web server advertises its version",
    owaspCode: "WEB",
    cwe: "CWE-200",
    severity: "low",
    confidence: "medium",
    appliesTo: ["manifest"],
    description: "nginx server_tokens is on (the default when unset in this file), or Apache ServerTokens is not Prod / ServerSignature is On. Responses and error pages then name the exact server version.",
    businessImpact: "Attackers can match the version to known CVEs without probing.",
    steps: ["nginx: server_tokens off; in the http block.", "Apache: ServerTokens Prod and ServerSignature Off."],
    patch: { language: "nginx", code: "http {\n  server_tokens off;\n}" },
    references: ["https://nginx.org/en/docs/http/ngx_http_core_module.html#server_tokens"],
  },
  (ctx) => {
    if (ctx.format === "nginx") {
      const nodes = nginxAll(nginxTree(ctx));
      const st = nodes.filter(({ node }) => node.name === "server_tokens");
      const on = st.find(({ node }) => node.args[0] === "on");
      if (on) return [ev(ctx, on.node.line, "server_tokens on", { confidence: "high" })];
      if (!st.length) {
        const anchor = nodes.find(({ node }) => node.name === "http" || node.name === "server");
        // A conf.d fragment may inherit "off" from the main nginx.conf: low confidence.
        return anchor ? [ev(ctx, anchor.node.line, "server_tokens is not set (nginx defaults to on)", { confidence: "low" })] : [];
      }
      return [];
    }
    const out: RawFinding[] = [];
    for (const d of apache(ctx)) {
      if (/^ServerTokens$/i.test(d.name) && !/^(Prod|ProductOnly)$/i.test(d.args.trim())) out.push(ev(ctx, d.line, `ServerTokens ${d.args.trim()}`, { confidence: "high" }));
      if (/^ServerSignature$/i.test(d.name) && /^(On|EMail)$/i.test(d.args.trim())) out.push(ev(ctx, d.line, `ServerSignature ${d.args.trim()}`, { confidence: "high" }));
    }
    return out;
  },
);

export const configRules = [
  configSecret,
  debugEnabled,
  imageUnpinned,
  containerRoot,
  privileged,
  hostNamespace,
  sensitiveMount,
  k8sRunAsRoot,
  k8sPrivEscalation,
  k8sNoLimits,
  k8sRbacWildcard,
  webWeakTls,
  webNoHsts,
  webCors,
  webDotfiles,
  webNoRateLimit,
  webServerTokens,
];
