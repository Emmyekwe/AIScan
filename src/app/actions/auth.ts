"use server";

import { headers } from "next/headers";
import { redirect } from "next/navigation";
import { Prisma } from "@prisma/client";
import { dummyHash, hashPassword, verifyPassword } from "@/lib/auth/password";
import { SignInSchema, SignUpSchema, safeNextPath } from "@/lib/auth/schemas";
import { createSession, destroySession } from "@/lib/auth/session";
import { prisma } from "@/lib/db";
import { log } from "@/lib/security/logger";
import { clientIp, hashRequester, rateLimitConfig, rateStore } from "@/lib/security/rateLimit";

export interface AuthFormState {
  /** Shown above the form. */
  error?: string;
  fieldErrors?: { email?: string; password?: string; terms?: string };
  /** Echoed back so the email field keeps its value after an error. Never the password. */
  email?: string;
}


async function limited(scope: string, key: string, perMin: number): Promise<string | null> {
  const r = await rateStore.take(`${scope}:${hashRequester(key)}`, perMin);
  return r.allowed ? null : `Too many attempts. Try again in ${r.retryAfterSec} seconds.`;
}

function firstErrors(issues: Array<{ path: PropertyKey[]; message: string }>): AuthFormState["fieldErrors"] {
  const out: NonNullable<AuthFormState["fieldErrors"]> = {};
  for (const i of issues) {
    const field = i.path[0];
    if ((field === "email" || field === "password") && !out[field]) out[field] = i.message;
  }
  return out;
}

export async function signUp(_prev: AuthFormState, form: FormData): Promise<AuthFormState> {
  const email = String(form.get("email") ?? "");
  const ip = clientIp(await headers());
  const tooMany = await limited("signup", `ip:${ip}`, rateLimitConfig().authPerMin);
  if (tooMany) return { error: tooMany, email };

  const parsed = SignUpSchema.safeParse({ email, password: form.get("password") });
  if (!parsed.success) return { fieldErrors: firstErrors(parsed.error.issues), email };
  // Accounts exist only for people who agreed to the Terms (authorised testing only) and read the Privacy Policy.
  if (form.get("acceptTerms") !== "on") return { fieldErrors: { terms: "Accept the Terms of Use and Privacy Policy to create an account." }, email };

  try {
    const user = await prisma.user.create({
      data: { email: parsed.data.email, passwordHash: await hashPassword(parsed.data.password), lastSignInAt: new Date() },
      select: { id: true },
    });
    await createSession(user.id);
    log.info("user signed up", { userId: user.id });
  } catch (err) {
    if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === "P2002") {
      return { fieldErrors: { email: "An account with this email already exists. Sign in instead." }, email };
    }
    log.error("sign-up failed", { error: err instanceof Error ? err.message : String(err) });
    return { error: "Could not create your account. Try again.", email };
  }
  // redirect() throws, so it must stay outside the try block.
  redirect(safeNextPath(form.get("next")));
}

export async function signIn(_prev: AuthFormState, form: FormData): Promise<AuthFormState> {
  const email = String(form.get("email") ?? "");
  const ip = clientIp(await headers());
  const { authPerMin } = rateLimitConfig();
  const tooMany =
    (await limited("signin-ip", `ip:${ip}`, authPerMin)) ??
    (await limited("signin-email", `email:${email.trim().toLowerCase()}`, Math.max(1, Math.floor(authPerMin / 2))));
  if (tooMany) return { error: tooMany, email };

  const parsed = SignInSchema.safeParse({ email, password: form.get("password") });
  if (!parsed.success) return { fieldErrors: firstErrors(parsed.error.issues), email };

  const user = await prisma.user.findUnique({
    where: { email: parsed.data.email },
    select: { id: true, passwordHash: true, disabledAt: true, role: true },
  });
  // Always run one scrypt verification so unknown emails take as long as wrong passwords.
  const ok = await verifyPassword(parsed.data.password, user?.passwordHash ?? (await dummyHash()));
  if (!user || !ok) return { error: "Email or password is incorrect.", email };
  // Only revealed after a correct password, so it does not help anyone guess which emails exist.
  if (user.disabledAt) return { error: "This account is suspended. Contact your ScanAI administrator.", email };

  await createSession(user.id);
  await prisma.user.update({ where: { id: user.id }, data: { lastSignInAt: new Date() } });
  // With no page to return to, admins land on the dashboard and everyone else on the scanner.
  redirect(safeNextPath(form.get("next") || undefined, user.role === "admin" ? "/admin" : "/scan"));
}

export async function signOut(): Promise<void> {
  await destroySession();
  redirect("/");
}
