import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { safeFetch } from "@/lib/security/safeFetch";
import { SsrfError, assertUrlPolicy, isBlockedIp, publicUrlSchema, resolvePublicAddresses } from "@/lib/security/ssrf";

describe("isBlockedIp", () => {
  it.each([
    "127.0.0.1",
    "127.10.20.30",
    "0.0.0.0",
    "10.1.2.3",
    "172.16.0.1",
    "172.31.255.255",
    "192.168.1.1",
    "169.254.169.254", // AWS / GCP / Azure metadata
    "100.100.100.200", // Alibaba metadata (CGNAT)
    "100.64.0.1",
    "224.0.0.1",
    "255.255.255.255",
    "198.18.0.1",
    "::1",
    "::",
    "fe80::1",
    "fd00:ec2::254", // AWS IMDS IPv6
    "fc00::1",
    "::ffff:127.0.0.1",
    "::ffff:10.0.0.1",
    "::ffff:169.254.169.254",
    "64:ff9b::a00:1", // NAT64 wrapping 10.0.0.1
    "2002:a00:1::", // 6to4 wrapping 10.0.0.1
    "not-an-ip",
  ])("blocks %s", (ip) => {
    expect(isBlockedIp(ip)).toBe(true);
  });

  it.each(["8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111", "172.32.0.1", "11.0.0.1"])("allows public %s", (ip) => {
    expect(isBlockedIp(ip)).toBe(false);
  });
});

describe("assertUrlPolicy", () => {
  const blocked: Array<[string, string]> = [
    ["http://localhost/", "blocked_host"],
    ["http://api.localhost/", "blocked_host"],
    ["http://metadata.google.internal/computeMetadata/v1/", "blocked_host"],
    ["http://intranet/", "blocked_host"],
    ["http://127.0.0.1/", "blocked_ip"],
    ["http://2130706433/", "blocked_ip"], // decimal 127.0.0.1
    ["http://0x7f000001/", "blocked_ip"], // hex
    ["http://0177.0.0.1/", "blocked_ip"], // octal
    ["http://127.1/", "blocked_ip"], // short form
    ["http://[::1]/", "blocked_ip"],
    ["http://[::ffff:7f00:1]/", "blocked_ip"],
    ["http://169.254.169.254/latest/meta-data/", "blocked_ip"],
    ["file:///etc/passwd", "blocked_scheme"],
    ["gopher://example.com/", "blocked_scheme"],
    ["ftp://example.com/", "blocked_scheme"],
    ["https://user:pass@example.com/", "blocked_credentials"],
    ["https://example.com:22/", "blocked_port"],
    ["https://example.com:6379/", "blocked_port"],
  ];
  it.each(blocked)("rejects %s (%s)", (url, code) => {
    try {
      assertUrlPolicy(url);
      throw new Error("expected rejection");
    } catch (err) {
      expect(err).toBeInstanceOf(SsrfError);
      expect((err as SsrfError).code).toBe(code);
    }
  });

  it("accepts ordinary public URLs", () => {
    expect(assertUrlPolicy("https://example.com/path?q=1").hostname).toBe("example.com");
    expect(assertUrlPolicy("http://example.com:8080/").port).toBe("8080");
  });
});

describe("publicUrlSchema", () => {
  it("adds https:// to bare hosts and normalises", () => {
    expect(publicUrlSchema.parse("example.com")).toBe("https://example.com/");
  });
  it("rejects private targets with a readable message", () => {
    const r = publicUrlSchema.safeParse("http://10.0.0.5/admin");
    expect(r.success).toBe(false);
    if (!r.success) expect(r.error.issues[0].message).toMatch(/private or reserved/);
  });
  it("rejects overlong input", () => {
    expect(publicUrlSchema.safeParse(`https://example.com/${"a".repeat(2100)}`).success).toBe(false);
  });
});

describe("resolvePublicAddresses (DNS)", () => {
  it("blocks a hostname that resolves to a private address", async () => {
    await expect(resolvePublicAddresses("evil.example", async () => ["10.0.0.7"])).rejects.toMatchObject({ code: "blocked_ip" });
  });
  it("blocks when any one of several answers is private (multi-A rebinding)", async () => {
    await expect(resolvePublicAddresses("mixed.example", async () => ["93.184.216.34", "127.0.0.1"])).rejects.toMatchObject({ code: "blocked_ip" });
  });
  it("blocks IPv6 metadata answers", async () => {
    await expect(resolvePublicAddresses("v6.example", async () => ["fd00:ec2::254"])).rejects.toMatchObject({ code: "blocked_ip" });
  });
  it("reports DNS failures distinctly", async () => {
    await expect(
      resolvePublicAddresses("nx.example", async () => {
        throw new Error("ENOTFOUND");
      }),
    ).rejects.toMatchObject({ code: "dns_failure" });
  });
  it("returns vetted public addresses", async () => {
    await expect(resolvePublicAddresses("ok.example", async () => ["93.184.216.34"])).resolves.toEqual(["93.184.216.34"]);
  });
});

describe("safeFetch", () => {
  let server: http.Server;
  let port = 0;
  const hits: string[] = [];

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      hits.push(req.url ?? "");
      if (req.url === "/redirect-metadata") {
        res.writeHead(302, { location: "http://169.254.169.254/latest/meta-data/" });
        return res.end();
      }
      if (req.url === "/redirect-decimal") {
        res.writeHead(301, { location: "http://2130706433/" });
        return res.end();
      }
      if (req.url === "/redirect-loop") {
        res.writeHead(302, { location: "/redirect-loop" });
        return res.end();
      }
      if (req.url === "/big") {
        res.writeHead(200, { "content-type": "text/plain" });
        return res.end("x".repeat(50_000));
      }
      if (req.url === "/headers") {
        res.writeHead(200, { "content-type": "application/json" });
        return res.end(JSON.stringify(req.headers));
      }
      res.writeHead(200, { "content-type": "text/html", "x-test": "1" });
      res.end("<html>ok</html>");
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
    port = (server.address() as AddressInfo).port;
  });
  afterAll(() => new Promise<void>((r) => server.close(() => r())));

  // Test harness: pretend "public.test" is a public host that lives on our
  // loopback server. Only 127.0.0.1 is allowed; every real private range
  // (including metadata) stays blocked.
  const harness = {
    skipUrlPolicy: true,
    resolver: async () => ["127.0.0.1"],
    isBlocked: (ip: string) => ip !== "127.0.0.1" && isBlockedIp(ip),
  };
  const url = (path: string) => `http://public.test:${port}${path}`;

  it("fetches through a pinned, vetted address", async () => {
    const res = await safeFetch(url("/"), harness);
    expect(res.status).toBe(200);
    expect(res.body).toContain("ok");
    expect(res.headers["x-test"]).toBe("1");
  });

  it("does not send cookies or credentials, and requests identity encoding", async () => {
    const res = await safeFetch(url("/headers"), harness);
    const sent = JSON.parse(res.body);
    expect(sent.cookie).toBeUndefined();
    expect(sent.authorization).toBeUndefined();
    expect(sent["accept-encoding"]).toBe("identity");
    expect(sent.host).toBe(`public.test:${port}`);
  });

  it("refuses an open redirect to cloud metadata", async () => {
    await expect(safeFetch(url("/redirect-metadata"), harness)).rejects.toMatchObject({ code: "blocked_ip" });
  });

  it("refuses a redirect to an encoded loopback address", async () => {
    await expect(safeFetch(url("/redirect-decimal"), harness)).rejects.toMatchObject({ code: "blocked_ip" });
  });

  it("caps redirects", async () => {
    await expect(safeFetch(url("/redirect-loop"), { ...harness, maxRedirects: 0 })).rejects.toMatchObject({ code: "too_many_redirects" });
  });

  it("truncates oversized responses at maxBytes", async () => {
    const res = await safeFetch(url("/big"), { ...harness, maxBytes: 1000 });
    expect(res.truncated).toBe(true);
    expect(res.body.length).toBe(1000);
  });

  it("blocks loopback without the harness override", async () => {
    await expect(safeFetch(`http://127.0.0.1:${port}/`)).rejects.toBeInstanceOf(SsrfError);
    await expect(safeFetch(`http://localhost:${port}/`)).rejects.toBeInstanceOf(SsrfError);
  });

  it("re-checks the pinned address at connect time", async () => {
    // Policy passes at resolution time (call 1) and fails at socket connect
    // (call 2): the lookup hook is the last line of defence and must refuse.
    let calls = 0;
    const policy = () => ++calls > 1;
    await expect(safeFetch(url("/"), { skipUrlPolicy: true, resolver: async () => ["127.0.0.1"], isBlocked: policy })).rejects.toMatchObject({ code: "blocked_ip" });
    expect(calls).toBe(2);
  });
});
