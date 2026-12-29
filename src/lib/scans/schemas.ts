import { z } from "zod";
import { CONTENT_MAX_BYTES, PROFILE_IDS } from "@/lib/config/profiles";
import { publicUrlSchema } from "@/lib/security/ssrf";

const profile = z.enum(PROFILE_IDS).default("standard");

export const CONSENT_MESSAGE = "Confirm that you own this website or have permission from its owner to test it.";

export const UrlScanRequest = z.object({
  kind: z.literal("url"),
  url: publicUrlSchema,
  mode: z.enum(["passive", "active"]).default("passive"),
  /** Every URL scan needs the requester's statement that they own the site or may test it. */
  consent: z
    .boolean({ error: CONSENT_MESSAGE })
    .default(false)
    .refine((v) => v, CONSENT_MESSAGE),
  /** Same-origin paths that must reject unauthenticated requests (active mode only). Paths only: never credentials. */
  protectedPaths: z
    .array(
      z
        .string()
        .trim()
        .max(200)
        .regex(/^\/(?!\/)[^\s#]*$/, "Protected paths must start with / and contain no spaces"),
    )
    .max(5, "At most 5 protected paths")
    .default([]),
  profile,
});

export const ContentScanRequest = z.object({
  kind: z.enum(["code", "manifest"]),
  content: z
    .string()
    .min(1, "Paste or upload something to scan")
    .refine((s) => Buffer.byteLength(s) <= CONTENT_MAX_BYTES, `Content exceeds ${CONTENT_MAX_BYTES / 1024} KB`),
  filename: z
    .string()
    .max(200)
    .regex(/^[\w .@()[\]/\\-]*$/, "Filename contains unsupported characters")
    .optional(),
  profile,
});

export const ScanRequest = z.discriminatedUnion("kind", [UrlScanRequest, ContentScanRequest]);
export type ScanRequest = z.infer<typeof ScanRequest>;

export const VerifyRequest = z.object({
  action: z.enum(["issue", "check"]),
  url: publicUrlSchema,
  method: z.enum(["dns", "meta", "header"]).optional(),
});

export const ChecklistPatch = z.object({ itemId: z.string().min(1).max(40), done: z.boolean() });
