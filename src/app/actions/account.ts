"use server";

import { headers } from "next/headers";
import { refresh } from "next/cache";
import { redirect } from "next/navigation";
import { z } from "zod";
import { PASSWORD_MAX, PASSWORD_MIN } from "@/lib/auth/limits";
import { hashPassword, verifyPassword } from "@/lib/auth/password";
import { destroySession, getCurrentUser, revokeOtherSessions } from "@/lib/auth/session";
import { prisma } from "@/lib/db";
import { deleteUserScan } from "@/lib/scans/repository";
import { log } from "@/lib/security/logger";
import { clientIp, hashRequester, rateLimitConfig, rateStore } from "@/lib/security/rateLimit";

export interface AccountActionState {
  ok?: string;
  error?: string;
  fieldErrors?: { current?: string; next?: string };
}

const ChangePassword = z.object({
  current: z.string().min(1, "Enter your current password").max(PASSWORD_MAX),
  next: z.string().min(PASSWORD_MIN, `Use at least ${PASSWORD_MIN} characters`).max(PASSWORD_MAX, `Use at most ${PASSWORD_MAX} characters`),
});

export async function changePassword(_prev: AccountActionState, form: FormData): Promise<AccountActionState> {
  const user = await getCurrentUser();
  if (!user) return { error: "Your session has ended. Sign in again." };

  // Guessing the current password through this form is rate limited like sign-in.
  const r = await rateStore.take(`pwchange:${hashRequester(`${user.id}:${clientIp(await headers())}`)}`, Math.max(1, Math.floor(rateLimitConfig().authPerMin / 2)));
  if (!r.allowed) return { error: `Too many attempts. Try again in ${r.retryAfterSec} seconds.` };

  const parsed = ChangePassword.safeParse({ current: form.get("current"), next: form.get("next") });
  if (!parsed.success) {
    const fieldErrors: AccountActionState["fieldErrors"] = {};
    for (const i of parsed.error.issues) {
      const k = i.path[0];
      if ((k === "current" || k === "next") && !fieldErrors[k]) fieldErrors[k] = i.message;
    }
    return { fieldErrors };
  }

  const row = await prisma.user.findUnique({ where: { id: user.id }, select: { passwordHash: true } });
  if (!row || !(await verifyPassword(parsed.data.current, row.passwordHash))) {
    return { fieldErrors: { current: "That is not your current password." } };
  }
  if (parsed.data.current === parsed.data.next) return { fieldErrors: { next: "Use a different password from your current one." } };

  await prisma.user.update({ where: { id: user.id }, data: { passwordHash: await hashPassword(parsed.data.next) } });
  await revokeOtherSessions(user.id);
  refresh();
  return { ok: "Password changed. Other devices have been signed out." };
}

export async function signOutOtherSessions(): Promise<AccountActionState> {
  const user = await getCurrentUser();
  if (!user) return { error: "Your session has ended. Sign in again." };
  await revokeOtherSessions(user.id);
  refresh();
  return { ok: "Signed out of every other device." };
}

/** Delete one of your own scan reports. Another user's scan id behaves like a missing one. */
export async function deleteMyScan(_prev: AccountActionState, form: FormData): Promise<AccountActionState> {
  const user = await getCurrentUser();
  if (!user) return { error: "Your session has ended. Sign in again." };
  const id = String(form.get("scanId") ?? "");
  if (!id || !(await deleteUserScan(id, user.id))) return { error: "That report no longer exists." };
  redirect("/scan?deleted=1");
}

/**
 * Delete your own account and everything tied to it: scans, findings, sessions
 * and ownership verifications cascade in the database. Admins cannot delete
 * themselves here, so the last admin can never disappear by accident.
 */
export async function deleteMyAccount(): Promise<AccountActionState> {
  const user = await getCurrentUser();
  if (!user) return { error: "Your session has ended. Sign in again." };
  if (user.role === "admin") return { error: "Admins cannot delete their own account. Ask another admin to remove your admin role first." };
  await prisma.$transaction([
    prisma.user.delete({ where: { id: user.id } }),
    // Targets are shared rows; drop any that no remaining scan refers to.
    prisma.target.deleteMany({ where: { scans: { none: {} } } }),
  ]);
  log.info("user deleted own account", { userId: user.id });
  await destroySession();
  redirect("/");
}
