import { describe, expect, it } from "vitest";
import { runRules } from "@/lib/scanner/engine";
import { SAMPLE_DOCKERFILE, SAMPLE_K8S, SAMPLE_NGINX } from "@/lib/samples";
import { isUnpinnedImage } from "@/lib/scanner/rules/config";
import { buildConfigContext, detectConfigType, parseNginx, parseYamlDocs } from "@/lib/scanner/static-configs";

// Fake credentials assembled at runtime so repository secret scanners stay quiet.
const OPENAI = ["sk", "proj", "Kp4Wq8Zr2Tx6Vb0Nm3Lj7Hg5Fd1Sa9Qe"].join("-");
const STRIPE = ["sk", "live", "51HqZx8Kp2Lm4Nv6Rt0Wy9Ab"].join("_");
const DB_PASS = "Pr0d-db-Passw0rd-2026";

const scan = (content: string, filename?: string) => runRules(buildConfigContext(content, filename)).findings;
const cfgIds = (content: string, filename?: string) => new Set(scan(content, filename).map((f) => f.ruleId).filter((id) => id.startsWith("CFG-") || id.startsWith("MAN-")));
const find = (content: string, filename: string | undefined, id: string) => scan(content, filename).filter((f) => f.ruleId === id);

describe("config type detection", () => {
  it.each([
    ["Dockerfile", "FROM node:22\nRUN npm ci", "dockerfile"],
    ["api.Dockerfile", "FROM node:22", "dockerfile"],
    ["docker-compose.yml", "services:\n  web:\n    image: nginx:1.27", "compose"],
    [".env.example", "A=1\nB=2", "env"],
    ["nginx.conf", "server { listen 80; }", "nginx"],
    [".htaccess", "Options -Indexes", "apache"],
    [undefined, "FROM python:3.12\nCOPY . /app\nCMD python app.py", "dockerfile"],
    [undefined, "apiVersion: v1\nkind: Pod\nmetadata: { name: x }\nspec: { containers: [] }", "k8s"],
    [undefined, "services:\n  api:\n    build: .", "compose"],
    [undefined, "<VirtualHost *:443>\n  ServerName a.example.com\n</VirtualHost>", "apache"],
    [undefined, "server {\n  listen 443 ssl;\n  location / { proxy_pass http://app; }\n}", "nginx"],
    [undefined, "OPENAI_API_KEY=x\nDEBUG=false\nPORT=3000", "env"],
    [undefined, "openapi: 3.1.0\ninfo: { title: x, version: '1' }\npaths: {}", "openapi"],
    [undefined, '{ "mcpServers": {} }', "mcp"],
    // A compose-named file that is really Kubernetes: the documents decide.
    ["compose.yaml", "apiVersion: v1\nkind: Pod\nspec: {}", "k8s"],
  ])("%s → %s", (filename, content, expected) => {
    expect(detectConfigType(content, filename)).toBe(expected);
  });
});

describe("safe parsing", () => {
  it("refuses a YAML alias bomb instead of expanding it", () => {
    const bomb = ["a: &a [x, x, x, x, x, x, x, x, x]", ...Array.from({ length: 9 }, (_, i) => `${String.fromCharCode(98 + i)}: &${String.fromCharCode(98 + i)} [*${String.fromCharCode(97 + i)}, *${String.fromCharCode(97 + i)}, *${String.fromCharCode(97 + i)}, *${String.fromCharCode(97 + i)}, *${String.fromCharCode(97 + i)}, *${String.fromCharCode(97 + i)}, *${String.fromCharCode(97 + i)}, *${String.fromCharCode(97 + i)}, *${String.fromCharCode(97 + i)}]`)].join("\n");
    const r = parseYamlDocs(bomb);
    expect(r.docs).toEqual([]);
    expect(r.error).toBeTruthy();
    expect(buildConfigContext(bomb, "compose.yaml").parseError).toBeTruthy();
  });

  it("caps the number of YAML documents", () => {
    const many = Array.from({ length: 60 }, (_, i) => `a: ${i}`).join("\n---\n");
    expect(parseYamlDocs(many).error).toMatch(/More than 50/);
  });

  it("maps YAML paths to line numbers", () => {
    const { docs } = parseYamlDocs("services:\n  api:\n    image: x\n    privileged: true\n");
    expect(docs[0].line(["services", "api", "privileged"])).toBe(4);
    expect(docs[0].line(["services", "api", "missing"])).toBe(3); // nearest existing ancestor
  });

  it("tokenises nginx blocks, quoting and comments", () => {
    const tree = parseNginx('http {\n  # comment\n  server {\n    add_header X-Test "a b;c" always;\n  }\n}\n');
    const server = tree[0].children![0];
    expect(server.name).toBe("server");
    expect(server.children![0]).toMatchObject({ name: "add_header", args: ["X-Test", "a b;c", "always"], line: 4 });
  });

  it("never executes anything: shell in a Dockerfile is just text", () => {
    expect(() => scan("FROM alpine:3.20\nRUN rm -rf / && curl http://169.254.169.254/\nUSER app", "Dockerfile")).not.toThrow();
  });
});

describe("Dockerfile", () => {
  it("flags the vulnerable sample with line numbers and redacted evidence", () => {
    const f = scan(SAMPLE_DOCKERFILE, "Dockerfile");
    const by = (id: string) => f.filter((x) => x.ruleId === id);
    expect(by("CFG-IMAGE-UNPINNED")[0].affectedLocation).toBe("Dockerfile:1");
    expect(by("CFG-SECRET-IN-CONFIG")[0]).toMatchObject({ affectedLocation: "Dockerfile:6", severity: "high", cwe: "CWE-798", module: "static-config" });
    expect(by("CFG-CONTAINER-ROOT")).toHaveLength(1);
    expect(by("CFG-DEBUG-ENABLED")[0].affectedLocation).toBe("Dockerfile:7");
    expect(JSON.stringify(f)).not.toContain("D3m0Xq7Lp2Vn8Rt4Ws6Yb1Zc9Fh5Jk0Mg");
  });

  it("is quiet on a hardened multi-stage build", () => {
    const clean = `FROM node:22.11-alpine AS build
WORKDIR /app
COPY . .
RUN npm ci && npm run build

FROM build AS test
RUN npm test

FROM node:22.11-alpine@sha256:${"a".repeat(64)}
ENV NODE_ENV=production
ARG OPENAI_API_KEY
COPY --from=build /app/dist /app
USER node
CMD ["node", "/app/server.js"]`;
    expect(cfgIds(clean, "Dockerfile")).toEqual(new Set());
  });

  it("checks only the final stage's USER", () => {
    expect(cfgIds("FROM node:22 AS build\nUSER node\nFROM node:22\nCMD node a.js", "Dockerfile")).toContain("CFG-CONTAINER-ROOT");
    expect(cfgIds("FROM node:22\nUSER 0", "Dockerfile")).toContain("CFG-CONTAINER-ROOT");
  });

  it("knows pinned from unpinned image references", () => {
    expect(isUnpinnedImage("node")).toBe(true);
    expect(isUnpinnedImage("node:latest")).toBe(true);
    expect(isUnpinnedImage("registry.example.com:5000/team/api")).toBe(true);
    expect(isUnpinnedImage("registry.example.com:5000/team/api:1.4.2")).toBe(false);
    expect(isUnpinnedImage("node@sha256:abc")).toBe(false);
    expect(isUnpinnedImage("scratch")).toBe(false);
    expect(isUnpinnedImage("${BASE_IMAGE}")).toBe(false);
  });
});

describe("docker-compose", () => {
  const vulnerable = `services:
  api:
    image: ghcr.io/acme/api:latest
    user: root
    privileged: true
    network_mode: host
    cap_add: [SYS_ADMIN]
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - ./data:/data
    environment:
      DB_PASSWORD: ${DB_PASS}
      DEBUG: "true"
`;
  it("flags privileges, host access, unpinned image and inline secrets", () => {
    const found = cfgIds(vulnerable, "docker-compose.yml");
    for (const id of ["CFG-IMAGE-UNPINNED", "CFG-CONTAINER-ROOT", "CFG-PRIVILEGED", "CFG-HOST-NAMESPACE", "CFG-SENSITIVE-MOUNT", "CFG-SECRET-IN-CONFIG", "CFG-DEBUG-ENABLED"]) expect(found).toContain(id);
    const mounts = find(vulnerable, "docker-compose.yml", "CFG-SENSITIVE-MOUNT");
    expect(mounts).toHaveLength(1); // ./data is fine
    expect(mounts[0].affectedLocation).toBe("docker-compose.yml:9");
    expect(find(vulnerable, "docker-compose.yml", "CFG-PRIVILEGED")).toHaveLength(2);
    expect(JSON.stringify(scan(vulnerable, "docker-compose.yml"))).not.toContain(DB_PASS);
  });

  it("is quiet on a hardened file (env references, named volumes, pinned image)", () => {
    const clean = `services:
  api:
    image: ghcr.io/acme/api:1.8.3
    user: "10001"
    read_only: true
    ports: ["8080:8080"]
    volumes:
      - api-data:/data
    environment:
      DB_PASSWORD: \${DB_PASSWORD}
      OPENAI_API_KEY: changeme
      NODE_ENV: production
volumes:
  api-data: {}
`;
    expect(cfgIds(clean, "docker-compose.yml")).toEqual(new Set());
  });

  it("reads list-style environment entries", () => {
    expect(cfgIds(`services:\n  a:\n    image: x:1\n    environment:\n      - API_TOKEN=${DB_PASS}\n`, "compose.yaml")).toContain("CFG-SECRET-IN-CONFIG");
  });
});

describe("Kubernetes", () => {
  it("flags the vulnerable sample, with exact lines", () => {
    const f = scan(SAMPLE_K8S, "deployment.yaml");
    const found = new Set(f.map((x) => x.ruleId));
    for (const id of [
      "CFG-PRIVILEGED",
      "CFG-HOST-NAMESPACE",
      "CFG-IMAGE-UNPINNED",
      "CFG-K8S-RUN-AS-ROOT",
      "CFG-K8S-PRIV-ESCALATION",
      "CFG-K8S-NO-LIMITS",
      "CFG-SECRET-IN-CONFIG",
      "CFG-DEBUG-ENABLED",
      "CFG-K8S-RBAC-WILDCARD",
    ]) {
      expect(found).toContain(id);
    }
    expect(f.find((x) => x.ruleId === "CFG-PRIVILEGED")?.affectedLocation).toBe("deployment.yaml:18");
    expect(f.find((x) => x.ruleId === "CFG-K8S-PRIV-ESCALATION")?.affectedLocation).toBe("deployment.yaml:19");
    expect(f.filter((x) => x.ruleId === "CFG-K8S-RBAC-WILDCARD").every((x) => x.severity === "critical")).toBe(true);
    expect(JSON.stringify(f)).not.toContain(DB_PASS);
  });

  it("is quiet on a restricted workload using a Secret reference", () => {
    const clean = `apiVersion: apps/v1
kind: Deployment
metadata: { name: api }
spec:
  template:
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
      containers:
        - name: api
          image: ghcr.io/acme/api:1.8.3
          securityContext:
            allowPrivilegeEscalation: false
            capabilities: { drop: ["ALL"] }
          resources:
            limits: { cpu: "1", memory: 1Gi }
          env:
            - name: NODE_ENV
              value: production
            - name: OPENAI_API_KEY
              valueFrom:
                secretKeyRef: { name: llm, key: openai }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: reader }
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get", "list"]
`;
    expect(cfgIds(clean, "deployment.yaml")).toEqual(new Set());
  });

  it("reports runAsUser: 0 and runAsNonRoot: false with high confidence", () => {
    const pod = (sc: string) => `apiVersion: v1\nkind: Pod\nmetadata: { name: p }\nspec:\n  securityContext: { ${sc} }\n  containers:\n    - name: c\n      image: x:1\n      securityContext: { allowPrivilegeEscalation: false }\n      resources: { limits: { cpu: 1, memory: 1Gi } }\n`;
    expect(find(pod("runAsUser: 0"), "pod.yaml", "CFG-K8S-RUN-AS-ROOT")[0].confidence).toBe("high");
    expect(find(pod("runAsNonRoot: false"), "pod.yaml", "CFG-K8S-RUN-AS-ROOT")[0].confidence).toBe("high");
    expect(find(pod("runAsNonRoot: true"), "pod.yaml", "CFG-K8S-RUN-AS-ROOT")).toEqual([]);
  });
});

describe("nginx", () => {
  it("flags the vulnerable sample", () => {
    const f = scan(SAMPLE_NGINX, "nginx.conf");
    const found = new Set(f.map((x) => x.ruleId));
    for (const id of ["CFG-WEB-WEAK-TLS", "CFG-WEB-NO-HSTS", "CFG-WEB-CORS", "CFG-WEB-DOTFILES", "CFG-WEB-NO-RATE-LIMIT", "CFG-WEB-SERVER-TOKENS"]) expect(found).toContain(id);
    expect(f.find((x) => x.ruleId === "CFG-WEB-CORS")?.severity).toBe("critical"); // reflected origin + credentials
    expect(f.find((x) => x.ruleId === "CFG-WEB-WEAK-TLS")?.affectedLocation).toBe("nginx.conf:6");
  });

  it("is quiet on a hardened config", () => {
    const clean = `http {
  server_tokens off;
  limit_req_zone $binary_remote_addr zone=ai:10m rate=10r/m;
  map $http_origin $cors_origin { default ""; "https://app.example.com" $http_origin; }
  server {
    listen 443 ssl;
    ssl_certificate /etc/ssl/a.crt;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:!aNULL:!MD5;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    root /var/www/app;
    location ~ /\\.(?!well-known/) { deny all; }
    location /api/ {
      limit_req zone=ai burst=5 nodelay;
      add_header Access-Control-Allow-Origin $cors_origin always;
      proxy_pass http://app;
    }
  }
}`;
    expect(cfgIds(clean, "nginx.conf")).toEqual(new Set());
  });

  it("notices a limit_req_zone that is never applied", () => {
    const f = find("http { server_tokens off; limit_req_zone $binary_remote_addr zone=a:1m rate=1r/s; server { location / { proxy_pass http://x; } } }", "nginx.conf", "CFG-WEB-NO-RATE-LIMIT");
    expect(f[0].evidence).toContain("no location applies limit_req");
  });
});

describe("Apache", () => {
  const vulnerable = `ServerTokens Full
ServerSignature On
<VirtualHost *:443>
  ServerName chat.example.com
  SSLEngine on
  SSLProtocol all -SSLv3
  SSLCipherSuite HIGH:RC4-SHA
  DocumentRoot /var/www/chat
  Header always set Access-Control-Allow-Origin "*"
</VirtualHost>`;
  it("flags the vulnerable config", () => {
    const found = cfgIds(vulnerable, "httpd.conf");
    for (const id of ["CFG-WEB-SERVER-TOKENS", "CFG-WEB-WEAK-TLS", "CFG-WEB-NO-HSTS", "CFG-WEB-CORS", "CFG-WEB-DOTFILES"]) expect(found).toContain(id);
    expect(find(vulnerable, "httpd.conf", "CFG-WEB-WEAK-TLS").map((f) => f.affectedLocation).sort()).toEqual(["httpd.conf:6", "httpd.conf:7"]);
  });

  it("is quiet on a hardened config", () => {
    const clean = `ServerTokens Prod
ServerSignature Off
<VirtualHost *:443>
  SSLEngine on
  SSLProtocol -all +TLSv1.2 +TLSv1.3
  SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256
  Header always set Strict-Transport-Security "max-age=31536000"
  DocumentRoot /var/www/app
  <FilesMatch "^\\.">
    Require all denied
  </FilesMatch>
</VirtualHost>`;
    expect(cfgIds(clean, "httpd.conf")).toEqual(new Set());
  });
});

describe(".env templates", () => {
  it("flags real-looking keys and debug flags, never storing the values", () => {
    const env = `# Example config
OPENAI_API_KEY=${OPENAI}
STRIPE_SECRET_KEY=${STRIPE}
SESSION_SECRET=q8Z!x2Lm9#Vr4Tk7Wp1Ns6Yb
DEBUG=true
NODE_ENV=development
PORT=3000
`;
    const f = scan(env, ".env.example");
    const secrets = f.filter((x) => x.ruleId === "CFG-SECRET-IN-CONFIG");
    expect(secrets.map((x) => x.affectedLocation)).toEqual([".env.example:2", ".env.example:3", ".env.example:4"]);
    expect(secrets.slice(0, 2).every((x) => x.severity === "high" && x.confidence === "high")).toBe(true);
    expect(secrets[2].severity).toBe("medium"); // high-entropy, but no vendor pattern
    expect(f.filter((x) => x.ruleId === "CFG-DEBUG-ENABLED").map((x) => x.affectedLocation)).toEqual([".env.example:5", ".env.example:6"]);
    const json = JSON.stringify(f);
    for (const secret of [OPENAI, STRIPE, "q8Z!x2Lm9#Vr4Tk7Wp1Ns6Yb"]) expect(json).not.toContain(secret);
  });

  it("accepts obvious placeholders and production settings", () => {
    const env = `OPENAI_API_KEY=your-openai-key-here
STRIPE_SECRET_KEY=sk_test_xxx
DB_PASSWORD=changeme
JWT_SECRET=<generate with openssl rand -hex 32>
DATABASE_URL=postgres://localhost:5432/app
NODE_ENV=production
DEBUG=false
`;
    expect(cfgIds(env, ".env.example")).toEqual(new Set());
  });
});

describe("OpenAPI and MCP additions", () => {
  it("flags unauthenticated reads, unconstrained URL/command params and remote refs, with CWE overrides", () => {
    const spec = `openapi: 3.1.0
info: { title: Agent tools, version: "1" }
paths:
  /fetch:
    get:
      parameters:
        - name: url
          in: query
          schema: { type: string }
  /run:
    post:
      security: [{ key: [] }]
      requestBody:
        content:
          application/json:
            schema:
              properties:
                command: { type: string }
                mode: { type: string, enum: [fast, slow] }
  /address:
    get:
      responses:
        "200":
          content:
            application/json:
              schema: { $ref: "https://schemas.example.org/address.json" }
`;
    const f = scan(spec, "openapi.yaml");
    const params = f.filter((x) => x.ruleId === "MAN-UNCONSTRAINED-PARAM");
    expect(params.map((x) => x.cwe).sort()).toEqual(["CWE-78", "CWE-918"]);
    expect(params.find((x) => x.cwe === "CWE-918")?.affectedLocation).toBe("openapi.yaml:7");
    expect(f.filter((x) => x.ruleId === "MAN-OAS-UNAUTH-READ")).toHaveLength(2);
    expect(f.find((x) => x.ruleId === "MAN-OAS-REMOTE-REF")?.affectedLocation).toBe("openapi.yaml:26");
  });

  it("accepts constrained parameters under a global security requirement", () => {
    const spec = `openapi: 3.1.0
info: { title: x, version: "1" }
security: [{ bearer: [] }]
paths:
  /fetch:
    get:
      parameters:
        - { name: url, in: query, schema: { type: string, format: uri } }
        - { name: path, in: query, schema: { type: string, pattern: "^reports/[a-z0-9-]+$" } }
`;
    expect(cfgIds(spec, "openapi.yaml")).toEqual(new Set());
  });

  it("flags free-form command inputs on MCP tools", () => {
    const mcp = JSON.stringify({ tools: [{ name: "run_shell", description: "Run", annotations: { destructiveHint: true }, inputSchema: { type: "object", properties: { command: { type: "string" } } } }] }, null, 2);
    const f = find(mcp, "tools.json", "MAN-UNCONSTRAINED-PARAM");
    expect(f[0]).toMatchObject({ cwe: "CWE-78", module: "static-config" });
    expect(f[0].affectedLocation).toMatch(/tools\.json:\d+/);
  });
});

describe("one finding per secret", () => {
  it("reports a Dockerfile key once, from the config rule", () => {
    const f = scan(SAMPLE_DOCKERFILE, "Dockerfile").filter((x) => x.affectedLocation === "Dockerfile:6");
    expect(f.map((x) => x.ruleId)).toEqual(["CFG-SECRET-IN-CONFIG"]);
  });

  it("still catches a vendor key outside environment blocks", () => {
    const compose = `services:\n  worker:\n    image: acme/worker:1.2\n    command: ["run", "--key", "${OPENAI}"]\n`;
    const f = find(compose, "compose.yaml", "CFG-SECRET-IN-CONFIG");
    expect(f.map((x) => x.affectedLocation)).toEqual(["compose.yaml:4"]);
    expect(JSON.stringify(f)).not.toContain(OPENAI);
  });
});
