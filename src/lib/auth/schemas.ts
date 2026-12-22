import { z } from "zod";
import { PASSWORD_MAX, PASSWORD_MIN } from "./limits";

const email = z
  .string()
  .trim()
  .toLowerCase()
  .max(254, "Email is too long")
  .pipe(z.email({ error: "Enter a valid email address" }));

/** Length is the only rule: composition rules push people toward predictable passwords (NIST SP 800-63B). */
export const SignUpSchema = z.object({
  email,
  password: z
    .string()
    .min(PASSWORD_MIN, `Use at least ${PASSWORD_MIN} characters`)
    .max(PASSWORD_MAX, `Use at most ${PASSWORD_MAX} characters`),
});

export const SignInSchema = z.object({
  email,
  password: z.string().min(1, "Enter your password").max(PASSWORD_MAX, "Email or password is incorrect"),
});

/**
 * Where to send the user after signing in. Only same-site paths are allowed:
 * "//evil.com" and "/\evil.com" are protocol-relative in browsers and would
 * turn the sign-in page into an open redirect.
 */
export function safeNextPath(raw: unknown, fallback = "/scan"): string {
  if (typeof raw !== "string" || raw.length > 512) return fallback;
  if (!raw.startsWith("/") || raw.startsWith("//") || raw.startsWith("/\\")) return fallback;
  if (/[\u0000-\u001f\u007f]/.test(raw)) return fallback;
  return raw;
}
