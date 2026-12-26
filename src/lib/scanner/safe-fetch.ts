import "server-only";

/**
 * The scanner's single entry point for outbound HTTP (see CLAUDE.md). The
 * implementation lives in src/lib/security so ownership verification can use
 * it too; scanner code imports from here.
 */
import type { SafeFetchOptions, SafeResponse } from "@/lib/security/safeFetch";

export { safeFetch, readTlsInfo, type SafeFetchOptions, type SafeResponse, type TlsInfo } from "@/lib/security/safeFetch";
export { SsrfError, assertUrlPolicy, isBlockedIp, publicUrlSchema, resolvePublicAddresses } from "@/lib/security/ssrf";

/** Injectable fetcher: production passes safeFetch, tests pass a fake. */
export type Fetcher = (url: string, opts?: SafeFetchOptions) => Promise<SafeResponse>;
