import { z } from "zod";
import { CONTENT_MAX_BYTES, PROFILE_IDS } from "@/lib/config/profiles";
import { publicUrlSchema } from "@/lib/security/ssrf";

const profile = z.enum(PROFILE_IDS).default("standard");

export const UrlScanRequest = z.object({
  kind: z.literal("url"),
  url: publicUrlSchema,
  mode: z.enum(["passive", "active"]).default("passive"),
  consent: z.boolean().default(false),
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
