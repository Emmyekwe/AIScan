import { z } from "zod";

/** Search params arrive as string | string[] | undefined; take the first, ignore anything invalid. */
type Raw = Record<string, string | string[] | undefined>;
const first = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v);

const page = z.coerce.number().int().min(1).max(10_000).catch(1);
const q = z.string().trim().max(200).optional().catch(undefined).transform((v) => v || undefined);
const optEnum = <T extends readonly [string, ...string[]]>(values: T) => z.enum(values).optional().catch(undefined);

export function parseUserFilter(raw: Raw) {
  return {
    page: page.parse(first(raw.page)),
    q: q.parse(first(raw.q)),
    role: optEnum(["user", "admin"] as const).parse(first(raw.role)),
    status: optEnum(["active", "suspended"] as const).parse(first(raw.status)),
  };
}

export function parseScanFilter(raw: Raw) {
  const owner = first(raw.owner);
  return {
    page: page.parse(first(raw.page)),
    q: q.parse(first(raw.q)),
    status: optEnum(["running", "completed", "failed"] as const).parse(first(raw.status)),
    kind: optEnum(["url", "code", "manifest"] as const).parse(first(raw.kind)),
    owner: owner && /^[a-z0-9]{1,64}$/i.test(owner) ? owner : undefined,
  };
}

export function parsePage(raw: Raw) {
  return page.parse(first(raw.page));
}

/** Rebuilds a query string, dropping empty values, for links that keep the current filters. */
export function withParams(path: string, params: Record<string, string | number | undefined>): string {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "" && !(k === "page" && v === 1)) sp.set(k, String(v));
  const s = sp.toString();
  return s ? `${path}?${s}` : path;
}
