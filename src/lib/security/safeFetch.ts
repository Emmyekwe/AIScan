import http from "node:http";
import https from "node:https";
import type { LookupFunction } from "node:net";
import type { TLSSocket } from "node:tls";
import {
  SsrfError,
  assertUrlPolicy,
  isBlockedIp,
  resolvePublicAddresses,
  systemResolver,
  type IpPolicy,
  type Resolver,
} from "./ssrf";

export interface SafeFetchOptions {
  method?: "GET" | "HEAD" | "POST" | "OPTIONS";
  headers?: Record<string, string>;
  body?: string;
  maxBytes?: number;
  timeoutMs?: number;
  maxRedirects?: number;
  /** false: return a 3xx response as-is (status + location) instead of following it. */
  followRedirects?: boolean;
  /** Injection points for tests. Production code uses the defaults. */
  resolver?: Resolver;
  isBlocked?: IpPolicy;
  /** Skip the static URL policy (tests that target an injected local server). */
  skipUrlPolicy?: boolean;
}

export interface SafeResponse {
  url: string;
  finalUrl: string;
  status: number;
  headers: Record<string, string>;
  body: string;
  truncated: boolean;
  redirects: string[];
  bytes: number;
  /** Negotiated TLS details of the final hop (https only). */
  tls?: TlsInfo;
}

export interface TlsInfo {
  protocol: string | null;
  validTo: string | null;
  daysRemaining: number | null;
  issuer: string | null;
}

/** Read protocol and certificate metadata from a connected TLS socket. Never throws. */
export function readTlsInfo(socket: unknown, now = Date.now()): TlsInfo | undefined {
  const s = socket as Partial<TLSSocket> | null;
  if (!s || typeof s.getPeerCertificate !== "function") return undefined;
  try {
    const cert = s.getPeerCertificate();
    const validTo = cert?.valid_to ? new Date(cert.valid_to) : null;
    const ok = validTo && !Number.isNaN(validTo.getTime());
    const issuer = cert?.issuer ? [cert.issuer.O, cert.issuer.CN].filter(Boolean).join(" / ") || null : null;
    return {
      protocol: typeof s.getProtocol === "function" ? s.getProtocol() : null,
      validTo: ok ? validTo.toISOString() : null,
      daysRemaining: ok ? Math.floor((validTo.getTime() - now) / 86_400_000) : null,
      issuer,
    };
  } catch {
    return undefined;
  }
}

const DEFAULT_MAX_BYTES = Number(process.env.FETCH_MAX_BYTES ?? 1024 * 1024);
const DEFAULT_TIMEOUT = Number(process.env.FETCH_TIMEOUT_MS ?? 8000);
const USER_AGENT = "ScanAI/0.1 (+passive security scanner)";

function flattenHeaders(raw: http.IncomingHttpHeaders): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (v === undefined) continue;
    out[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : v;
  }
  return out;
}

/**
 * One request to one vetted IP. The custom `lookup` ignores system DNS and
 * hands the socket the address we already validated, so a second DNS answer
 * (rebinding) can never redirect the connection. TLS SNI and Host still use
 * the original hostname.
 */
function requestOnce(
  url: URL,
  address: string,
  opts: Required<Pick<SafeFetchOptions, "method" | "maxBytes" | "timeoutMs">> & SafeFetchOptions,
  isBlocked: IpPolicy,
): Promise<{ status: number; headers: Record<string, string>; body: string; truncated: boolean; bytes: number; tls?: TlsInfo }> {
  return new Promise((resolve, reject) => {
    const lookup: LookupFunction = (_hostname, options, callback) => {
      if (isBlocked(address)) {
        callback(new SsrfError("Blocked address at connect time", "blocked_ip"), "", 4);
        return;
      }
      const family = address.includes(":") ? 6 : 4;
      if (options && (options as { all?: boolean }).all) {
        (callback as unknown as (e: null, a: Array<{ address: string; family: number }>) => void)(null, [
          { address, family },
        ]);
      } else {
        callback(null, address, family);
      }
    };

    const client = url.protocol === "https:" ? https : http;
    const req = client.request(
      url,
      {
        method: opts.method,
        lookup,
        agent: false,
        headers: {
          "user-agent": USER_AGENT,
          accept: "*/*",
          // Ask for identity so a compressed response cannot blow past maxBytes.
          "accept-encoding": "identity",
          ...opts.headers,
        },
      },
      (res) => {
        const tls = url.protocol === "https:" ? readTlsInfo(res.socket) : undefined;
        const chunks: Buffer[] = [];
        let bytes = 0;
        let truncated = false;
        res.on("data", (chunk: Buffer) => {
          if (truncated) return;
          bytes += chunk.length;
          if (bytes > opts.maxBytes) {
            const keep = chunk.length - (bytes - opts.maxBytes);
            if (keep > 0) chunks.push(chunk.subarray(0, keep));
            truncated = true;
            res.destroy();
            finish();
            return;
          }
          chunks.push(chunk);
        });
        let done = false;
        const finish = () => {
          if (done) return;
          done = true;
          clearTimeout(timer);
          resolve({
            status: res.statusCode ?? 0,
            headers: flattenHeaders(res.headers),
            body: Buffer.concat(chunks).toString("utf8"),
            truncated,
            bytes: Math.min(bytes, opts.maxBytes),
            tls,
          });
        };
        res.on("end", finish);
        res.on("close", finish);
        res.on("error", (err) => {
          if (!done) reject(err);
        });
      },
    );
    const timer = setTimeout(() => {
      req.destroy(new SsrfError("Request timed out", "timeout"));
    }, opts.timeoutMs);
    req.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    if (opts.body) req.write(opts.body);
    req.end();
  });
}

/**
 * SSRF-safe HTTP client: static URL policy, DNS resolution with every answer
 * vetted, connection pinned to a vetted IP, manual redirects re-validated per
 * hop, response size and time caps. Never forwards cookies.
 */
export async function safeFetch(rawUrl: string, options: SafeFetchOptions = {}): Promise<SafeResponse> {
  const opts = {
    method: options.method ?? "GET",
    maxBytes: options.maxBytes ?? DEFAULT_MAX_BYTES,
    timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT,
    ...options,
  };
  const maxRedirects = options.maxRedirects ?? 3;
  const resolver = options.resolver ?? systemResolver;
  const isBlocked = options.isBlocked ?? isBlockedIp;
  const redirects: string[] = [];

  let current = rawUrl;
  let method = opts.method;
  let body = opts.body;

  for (let hop = 0; ; hop++) {
    const url = options.skipUrlPolicy ? new URL(current) : assertUrlPolicy(current);
    const [address] = await resolvePublicAddresses(url.hostname, resolver, isBlocked);
    const res = await requestOnce(url, address, { ...opts, method, body }, isBlocked);

    const location = res.headers["location"];
    if (res.status >= 300 && res.status < 400 && location && options.followRedirects !== false) {
      if (hop >= maxRedirects) throw new SsrfError("Too many redirects", "too_many_redirects");
      const next = new URL(location, url).toString();
      // Re-validate the redirect target with the full policy (no skip): an
      // open redirect must never be able to reach a private range.
      assertUrlPolicy(next);
      redirects.push(next);
      current = next;
      if (res.status !== 307 && res.status !== 308) {
        method = method === "HEAD" ? "HEAD" : "GET";
        body = undefined;
      }
      continue;
    }

    return {
      url: rawUrl,
      finalUrl: url.toString(),
      status: res.status,
      headers: res.headers,
      body: res.body,
      truncated: res.truncated,
      redirects,
      bytes: res.bytes,
      tls: res.tls,
    };
  }
}
