"use server";

import { refresh } from "next/cache";
import { redirect } from "next/navigation";
import { Prisma } from "@prisma/client";
import { z } from "zod";
import { recordAudit } from "@/lib/admin/audit";
import { hashPassword } from "@/lib/auth/password";
import { PASSWORD_MAX, PASSWORD_MIN } from "@/lib/auth/limits";
import { SignUpSchema } from "@/lib/auth/schemas";
import { ForbiddenError, assertAdmin, type CurrentUser } from "@/lib/auth/session";
import { prisma } from "@/lib/db";
import { log } from "@/lib/security/logger";

/*
 * Every action re-checks the admin role on the server. The admin pages are
 * hidden from other users, but Server Actions are public endpoints and can be
 * called without the UI.
 *
 * Admins cannot change their own role, suspend or delete themselves. Besides
 * preventing accidental lock-out, this guarantees at least one admin always
 * remains: whoever acts is an admin, and stays one.
 */

export interface AdminActionState {
  ok?: string;
  error?: string;
  fieldErrors?: Record<string, string>;
  /** Echoed back after a validation error so the form keeps what was typed (never passwords). */
  values?: Record<string, string>;
}

const id = z.string().min(1).max(64);

type Handler = (admin: CurrentUser, form: FormData) => Promise<AdminActionState>;

/** Wraps an action with the admin check and turns expected failures into form errors. */
function adminAction(name: string, handler: Handler) {
  return async (_prev: AdminActionState, form: FormData): Promise<AdminActionState> => {
    let admin: CurrentUser;
    try {
      admin = await assertAdmin();
    } catch (err) {
      if (err instanceof ForbiddenError) return { error: err.message };
      throw err;
    }
    try {
      return await handler(admin, form);
    } catch (err) {
      if (err instanceof z.ZodError) return { error: "That request was not valid. Reload the page and try again." };
      if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === "P2025") {
        return { error: "That record no longer exists. Reload the page." };
      }
      // redirect() and notFound() signal through exceptions; let them through.
      if (err instanceof Error && "digest" in err) throw err;
      log.error(`admin action ${name} failed`, { error: err instanceof Error ? err.message : String(err) });
      return { error: "Something went wrong. Nothing was changed." };
    }
  };
}

async function loadTarget(userId: string) {
  return prisma.user.findUniqueOrThrow({ where: { id: userId }, select: { id: true, email: true, role: true, disabledAt: true } });
}

const SELF = "You cannot do this to your own account. Ask another admin.";

// --------------------------------------------------------------------- users

export const createUser = adminAction("createUser", async (admin, form) => {
  const parsed = SignUpSchema.extend({ role: z.enum(["user", "admin"]) }).safeParse({
    email: form.get("email"),
    password: form.get("password"),
    role: form.get("role"),
  });
  if (!parsed.success) {
    const fieldErrors: Record<string, string> = {};
    for (const i of parsed.error.issues) fieldErrors[String(i.path[0])] ??= i.message;
    return { fieldErrors, values: { email: String(form.get("email") ?? ""), role: String(form.get("role") ?? "user") } };
  }
  const { email, password, role } = parsed.data;
  try {
    await prisma.$transaction(async (tx) => {
      const user = await tx.user.create({ data: { email, role, passwordHash: await hashPassword(password) }, select: { id: true } });
      await recordAudit(tx, admin, { action: "user.create", targetType: "user", targetId: user.id, targetLabel: email, detail: `role=${role}` });
    });
  } catch (err) {
    if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === "P2002") {
      return { fieldErrors: { email: "An account with this email already exists." }, values: { email, role } };
    }
    throw err;
  }
  refresh();
  return { ok: `Created ${email}${role === "admin" ? " as an admin" : ""}. Share the password with them securely.` };
});

export const setUserRole = adminAction("setUserRole", async (admin, form) => {
  const { userId, role } = z.object({ userId: id, role: z.enum(["user", "admin"]) }).parse(Object.fromEntries(form));
  if (userId === admin.id) return { error: SELF };
  const target = await loadTarget(userId);
  if (target.role === role) return { ok: "No change." };
  await prisma.$transaction(async (tx) => {
    await tx.user.update({ where: { id: userId }, data: { role } });
    await recordAudit(tx, admin, { action: "user.role", targetType: "user", targetId: userId, targetLabel: target.email, detail: `${target.role} → ${role}` });
  });
  refresh();
  return { ok: role === "admin" ? `${target.email} is now an admin.` : `${target.email} is no longer an admin.` };
});

export const setUserSuspended = adminAction("setUserSuspended", async (admin, form) => {
  const { userId, suspend } = z.object({ userId: id, suspend: z.enum(["true", "false"]) }).parse(Object.fromEntries(form));
  if (userId === admin.id) return { error: SELF };
  const target = await loadTarget(userId);
  const on = suspend === "true";
  await prisma.$transaction(async (tx) => {
    await tx.user.update({ where: { id: userId }, data: { disabledAt: on ? new Date() : null } });
    // Suspension takes effect at once: every open session ends.
    if (on) await tx.session.deleteMany({ where: { userId } });
    await recordAudit(tx, admin, { action: on ? "user.suspend" : "user.reactivate", targetType: "user", targetId: userId, targetLabel: target.email });
  });
  refresh();
  return { ok: on ? `${target.email} is suspended and has been signed out.` : `${target.email} can sign in again.` };
});

export const revokeUserSessions = adminAction("revokeUserSessions", async (admin, form) => {
  const { userId } = z.object({ userId: id }).parse(Object.fromEntries(form));
  if (userId === admin.id) return { error: "To sign yourself out elsewhere, use Account." };
  const target = await loadTarget(userId);
  const { count } = await prisma.$transaction(async (tx) => {
    const res = await tx.session.deleteMany({ where: { userId } });
    await recordAudit(tx, admin, { action: "user.sessions.revoke", targetType: "user", targetId: userId, targetLabel: target.email, detail: `${res.count} sessions` });
    return res;
  });
  refresh();
  return { ok: count === 0 ? `${target.email} had no active sessions.` : `Signed ${target.email} out of ${count} session${count === 1 ? "" : "s"}.` };
});

export const resetUserPassword = adminAction("resetUserPassword", async (admin, form) => {
  const parsed = z
    .object({
      userId: id,
      password: z.string().min(PASSWORD_MIN, `Use at least ${PASSWORD_MIN} characters`).max(PASSWORD_MAX, `Use at most ${PASSWORD_MAX} characters`),
    })
    .safeParse(Object.fromEntries(form));
  if (!parsed.success) {
    const pw = parsed.error.issues.find((i) => i.path[0] === "password");
    if (pw) return { fieldErrors: { password: pw.message } };
    throw parsed.error;
  }
  const { userId, password } = parsed.data;
  if (userId === admin.id) return { error: "Change your own password from Account." };
  const target = await loadTarget(userId);
  const passwordHash = await hashPassword(password);
  await prisma.$transaction(async (tx) => {
    await tx.user.update({ where: { id: userId }, data: { passwordHash } });
    await tx.session.deleteMany({ where: { userId } });
    // The password itself is never logged.
    await recordAudit(tx, admin, { action: "user.password.reset", targetType: "user", targetId: userId, targetLabel: target.email });
  });
  refresh();
  return { ok: `Password changed. ${target.email} has been signed out everywhere.` };
});

export const deleteUser = adminAction("deleteUser", async (admin, form) => {
  const { userId } = z.object({ userId: id }).parse(Object.fromEntries(form));
  if (userId === admin.id) return { error: SELF };
  const target = await loadTarget(userId);
  await prisma.$transaction(async (tx) => {
    const scans = await tx.scan.count({ where: { userId } });
    // Cascades to sessions, scans (with findings and checklists) and verifications.
    await tx.user.delete({ where: { id: userId } });
    await recordAudit(tx, admin, { action: "user.delete", targetType: "user", targetId: userId, targetLabel: target.email, detail: `${scans} scans deleted` });
  });
  redirect("/admin/users?deleted=1");
});

// --------------------------------------------------------------------- scans

export const deleteScan = adminAction("deleteScan", async (admin, form) => {
  const { scanId, back } = z.object({ scanId: id, back: z.enum(["list", "stay"]).default("list") }).parse(Object.fromEntries(form));
  const scan = await prisma.scan.findUniqueOrThrow({ where: { id: scanId }, select: { target: { select: { id: true, label: true } }, user: { select: { email: true } } } });
  await prisma.$transaction(async (tx) => {
    await tx.scan.delete({ where: { id: scanId } });
    // The target row is per scan; remove it so no label of the deleted scan remains.
    await tx.target.deleteMany({ where: { id: scan.target.id, scans: { none: {} } } });
    await recordAudit(tx, admin, { action: "scan.delete", targetType: "scan", targetId: scanId, targetLabel: scan.target.label, detail: `owner=${scan.user?.email ?? "none"}` });
  });
  if (back === "list") redirect("/admin/scans?deleted=1");
  refresh();
  return { ok: "Scan deleted." };
});
