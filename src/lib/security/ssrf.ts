import dns from "node:dns/promises";
import net from "node:net";
import ipaddr from "ipaddr.js";
import { z } from "zod";

export class SsrfError extends Error {
  constructor(
    message: string,
    public readonly code:
      | "invalid_url"
      | "blocked_scheme"
      | "blocked_credentials"
      | "blocked_port"
      | "blocked_host"
      | "blocked_ip"
      | "dns_failure"
      | "too_many_redirects"
      | "response_too_large"
      | "timeout",
  ) {
    super(message);
    this.name = "SsrfError";
  }
}

export const ALLOWED_PORTS = new Set(["", "80", "443", "8080", "8443"]);

const BLOCKED_HOSTNAMES = [
  /^localhost$/i,
  /\.localhost$/i,
  /\.local$/i,
  /\.internal$/i,
  /\.intranet$/i,
  /\.lan$/i,
  /\.home\.arpa$/i,
  /^metadata$/i,
  /^metadata\.google\.internal$/i,
  /^instance-data(?:\.ec2\.internal)?$/i,
  /^kubernetes(?:\.default(?:\.svc)?)?$/i,
];

/**
 * Explicit deny list on top of ipaddr.js range classification. Anything not
 * classified as global "unicast" is already blocked; this list documents the
 * ranges we care most about and guards against library classification gaps.
 */
const EXTRA_BLOCKED_CIDRS: Array<[string, number]> = [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10], // CGNAT, includes Alibaba metadata 100.100.100.200
  ["127.0.0.0", 8],
  ["169.254.0.0", 16], // link-local, includes AWS/GCP/Azure metadata 169.254.169.254
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.88.99.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4],
  ["::", 128],
  ["::1", 128],
  ["fc00::", 7], // ULA, includes AWS IMDSv6 fd00:ec2::254
  ["fe80::", 10],
  ["ff00::", 8],
  ["64:ff9b::", 96], // NAT64 can embed private v4
  ["2001:db8::", 32],
  ["2002::", 16], // 6to4 can embed private v4
];

const parsedCidrs = EXTRA_BLOCKED_CIDRS.map(([addr, bits]) => [ipaddr.parse(addr), bits] as const);

/** True when the address must never be contacted by the scanner. */
export function isBlockedIp(address: string): boolean {
  if (!ipaddr.isValid(address)) return true;
  let ip = ipaddr.parse(address);
  if (ip.kind() === "ipv6") {
    const v6 = ip as ipaddr.IPv6;
    if (v6.isIPv4MappedAddress()) ip = v6.toIPv4Address();
  }
  if (ip.range() !== "unicast") return true;
  for (const [net, bits] of parsedCidrs) {
    if (net.kind() === ip.kind() && ip.match(net, bits)) return true;
  }
  return false;
}

export function isBlockedHostname(hostname: string): boolean {
  const host = hostname.replace(/\.$/, "");
  if (!host) return true;
  return BLOCKED_HOSTNAMES.some((re) => re.test(host));
}

/** Zod schema for user-supplied scan URLs (syntax + static policy only). */
export const publicUrlSchema = z
  .string()
  .trim()
  .min(1, "URL is required")
  .max(2048, "URL is too long")
  .transform((value, ctx) => {
    const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(value) ? value : `https://${value}`;
    try {
      assertUrlPolicy(withScheme);
      return new URL(withScheme).toString();
    } catch (err) {
      ctx.addIssue({ code: "custom", message: err instanceof Error ? err.message : "Invalid URL" });
      return z.NEVER;
    }
  });

/**
 * Static checks that need no DNS: scheme, credentials, port, hostname deny
 * list, and literal IPs. WHATWG URL parsing already normalises decimal, octal
 * and hex IPv4 forms (e.g. http://2130706433 -> 127.0.0.1).
 */
export function assertUrlPolicy(raw: string): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new SsrfError("Not a valid URL", "invalid_url");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new SsrfError("Only http and https URLs can be scanned", "blocked_scheme");
  }
  if (url.username || url.password) {
    throw new SsrfError("URLs with embedded credentials are not accepted", "blocked_credentials");
  }
  if (!ALLOWED_PORTS.has(url.port)) {
    throw new SsrfError(`Port ${url.port} is not allowed (80, 443, 8080, 8443 only)`, "blocked_port");
  }
  const host = url.hostname.replace(/^\[|\]$/g, "");
  if (net.isIP(host)) {
    if (isBlockedIp(host)) throw new SsrfError("Target resolves to a private or reserved address", "blocked_ip");
  } else if (isBlockedHostname(host)) {
    throw new SsrfError("Target hostname is internal or reserved", "blocked_host");
  } else if (!host.includes(".")) {
    throw new SsrfError("Single-label hostnames are not allowed", "blocked_host");
  }
  return url;
}

export type Resolver = (hostname: string) => Promise<string[]>;

export const systemResolver: Resolver = async (hostname) => {
  const records = await dns.lookup(hostname, { all: true, verbatim: true });
  return records.map((r) => r.address);
};

export type IpPolicy = (address: string) => boolean;

/**
 * Resolve a hostname and require that *every* returned address is public.
 * Returns the vetted addresses; the caller must connect to one of these
 * (never re-resolve) to close the DNS-rebinding window.
 */
export async function resolvePublicAddresses(
  hostname: string,
  resolver: Resolver = systemResolver,
  isBlocked: IpPolicy = isBlockedIp,
): Promise<string[]> {
  const host = hostname.replace(/^\[|\]$/g, "");
  if (net.isIP(host)) {
    if (isBlocked(host)) throw new SsrfError("Target resolves to a private or reserved address", "blocked_ip");
    return [host];
  }
  let addresses: string[];
  try {
    addresses = await resolver(host);
  } catch {
    throw new SsrfError(`Could not resolve ${host}`, "dns_failure");
  }
  if (addresses.length === 0) throw new SsrfError(`Could not resolve ${host}`, "dns_failure");
  const blocked = addresses.filter((a) => isBlocked(a));
  if (blocked.length > 0) {
    throw new SsrfError("Target resolves to a private or reserved address", "blocked_ip");
  }
  return addresses;
}
