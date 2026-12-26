import { readdirSync, readFileSync, statSync } from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import * as scannerFetch from "@/lib/scanner/safe-fetch";
import { readTlsInfo, safeFetch } from "@/lib/security/safeFetch";
import { isBlockedIp } from "@/lib/security/ssrf";

/**
 * Complements ssrf.test.ts (IP ranges, URL policy, DNS, redirects, size caps)
 * with timeouts, the no-follow redirect mode the HTTP-surface checks use, TLS
 * metadata, and a structural guard that scanner code never bypasses safe-fetch.
 */
describe("safeFetch (scanner additions)", () => {
  let server: http.Server;
  let port = 0;
  const hits: string[] = [];

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      hits.push(req.url ?? "");
      if (req.url === "/slow") return; // never answers
      if (req.url === "/to-metadata") {
        res.writeHead(302, { location: "http://169.254.169.254/latest/meta-data/iam/" });
        return res.end();
      }
      if (req.url === "/to-https") {
        res.writeHead(308, { location: "https://public.test/" });
        return res.end();
      }
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("ok");
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
    port = (server.address() as AddressInfo).port;
  });
  afterAll(() => {
    server.closeAllConnections();
    return new Promise<void>((r) => server.close(() => r()));
  });

  const harness = {
    skipUrlPolicy: true,
    resolver: async () => ["127.0.0.1"],
    isBlocked: (ip: string) => ip !== "127.0.0.1" && isBlockedIp(ip),
  };
  const url = (p: string) => `http://public.test:${port}${p}`;

  it("aborts a response that never arrives with a timeout error", async () => {
    await expect(safeFetch(url("/slow"), { ...harness, timeoutMs: 150 })).rejects.toMatchObject({ code: "timeout" });
  });

  it("followRedirects: false returns the 3xx as-is and never contacts the target", async () => {
    const res = await safeFetch(url("/to-metadata"), { ...harness, followRedirects: false });
    expect(res.status).toBe(302);
    expect(res.headers.location).toContain("169.254.169.254");
    expect(res.redirects).toEqual([]);
  });

  it("still refuses a redirect into metadata when following redirects", async () => {
    await expect(safeFetch(url("/to-metadata"), harness)).rejects.toMatchObject({ code: "blocked_ip" });
  });

  it("reports the HTTPS redirect target without following it", async () => {
    const res = await safeFetch(url("/to-https"), { ...harness, followRedirects: false });
    expect(res.status).toBe(308);
    expect(res.headers.location).toBe("https://public.test/");
  });

  it("has no TLS details for plain HTTP", async () => {
    const res = await safeFetch(url("/"), harness);
    expect(res.tls).toBeUndefined();
  });

  it("refuses private targets with no harness, including through the scanner entry point", async () => {
    await expect(scannerFetch.safeFetch("http://127.0.0.1/")).rejects.toMatchObject({ code: "blocked_ip" });
    await expect(scannerFetch.safeFetch(`http://127.0.0.1:${port}/`)).rejects.toMatchObject({ code: "blocked_port" });
    await expect(scannerFetch.safeFetch("http://169.254.169.254/latest/meta-data/")).rejects.toMatchObject({ code: "blocked_ip" });
    await expect(scannerFetch.safeFetch("http://[::ffff:127.0.0.1]/")).rejects.toMatchObject({ code: "blocked_ip" });
    await expect(scannerFetch.safeFetch("http://metadata.google.internal/")).rejects.toMatchObject({ code: "blocked_host" });
    await expect(scannerFetch.safeFetch("file:///etc/passwd")).rejects.toMatchObject({ code: "blocked_scheme" });
  });
});

describe("readTlsInfo", () => {
  const now = Date.parse("2026-12-22T00:00:00Z");
  it("reads protocol, issuer and days to expiry from a TLS socket", () => {
    const socket = {
      getProtocol: () => "TLSv1.3",
      getPeerCertificate: () => ({ valid_to: "Jan  1 00:00:00 2027 GMT", issuer: { O: "Let's Encrypt", CN: "R11" } }),
    };
    expect(readTlsInfo(socket, now)).toEqual({ protocol: "TLSv1.3", validTo: "2027-01-01T00:00:00.000Z", daysRemaining: 10, issuer: "Let's Encrypt / R11" });
  });
  it("returns undefined for non-TLS sockets and never throws", () => {
    expect(readTlsInfo({}, now)).toBeUndefined();
    expect(readTlsInfo(null, now)).toBeUndefined();
    expect(
      readTlsInfo(
        {
          getPeerCertificate: () => {
            throw new Error("boom");
          },
        },
        now,
      ),
    ).toBeUndefined();
  });
});

describe("outbound HTTP goes through safe-fetch only", () => {
  const root = path.resolve(__dirname, "../../src/lib/scanner");
  const files = (dir: string): string[] =>
    readdirSync(dir).flatMap((f) => {
      const p = path.join(dir, f);
      return statSync(p).isDirectory() ? files(p) : p.endsWith(".ts") ? [p] : [];
    });

  it("no scanner module imports an HTTP client directly", () => {
    const offenders = files(root)
      .filter((f) => !f.endsWith(`${path.sep}safe-fetch.ts`))
      .filter((f) => /from\s+["'](node:)?(http|https|net|tls|undici|axios|node-fetch|got)["']/.test(readFileSync(f, "utf8")));
    expect(offenders).toEqual([]);
  });

  it("engine modules never call the global fetch (rule files only contain fetch in patch text)", () => {
    const offenders = files(root)
      .filter((f) => !f.includes(`${path.sep}rules${path.sep}`))
      .filter((f) => /(^|[^\w.])fetch\s*\(|globalThis\.fetch/.test(readFileSync(f, "utf8")));
    expect(offenders).toEqual([]);
  });
});
