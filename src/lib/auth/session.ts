import "server-only";
import { createHash, randomBytes } from "node:crypto";
import { cookies } from "next/headers";
import { notFound, redirect } from "next/navigation";
import { cache } from "react";
import { prisma } from "@/lib/db";

export const SESSION_COOKIE = "scanai_session";
export const SESSION_TTL_DAYS = 14;

/** Exported for scripts and tests; never store raw tokens. */

export type Role = "user" | "admin";

export interface CurrentUser {
  id: string;
  email: string;
  role: Role;
}

export const hashToken = (token: string) => createHash("sha256").update(token).digest("hex");

/**
 * Start a session after a successful sign-in or sign-up. The cookie carries a
 * random 256-bit token; the database only stores its hash, so a database leak
 * does not hand out working sessions. Call only from a Server Action or Route Handler.
 */
export async function createSession(userId: string): Promise<void> {
  const token = randomBytes(32).toString("base64url");
  const expiresAt = new Date(Date.now() + SESSION_TTL_DAYS * 86_400_000);
  await prisma.session.create({ data: { userId, tokenHash: hashToken(token), expiresAt } });
  // Opportunistic cleanup of this user's expired sessions.
  await prisma.session.deleteMany({ where: { userId, expiresAt: { lt: new Date() } } });

  (await cookies()).set(SESSION_COOKIE, token, {
    httpOnly: true, // not readable by page scripts
    secure: process.env.NODE_ENV === "production", // browsers allow Secure cookies on http://localhost
    sameSite: "lax", // not sent on cross-site POSTs
    path: "/",
    expires: expiresAt,
  });
}

/** End the current session, server-side as well as in the browser. Server Action / Route Handler only. */
export async function destroySession(): Promise<void> {
  const store = await cookies();
  const token = store.get(SESSION_COOKIE)?.value;
  if (token) await prisma.session.deleteMany({ where: { tokenHash: hashToken(token) } });
  store.delete(SESSION_COOKIE);
}

/** The signed-in user for this request, or null. Cached so a page and its components share one lookup. */
export const getCurrentUser = cache(async (): Promise<CurrentUser | null> => {
  const token = (await cookies()).get(SESSION_COOKIE)?.value;
  if (!token || token.length > 100) return null;
  const session = await prisma.session.findUnique({
    where: { tokenHash: hashToken(token) },
    select: { expiresAt: true, user: { select: { id: true, email: true, role: true, disabledAt: true } } },
  });
  if (!session || session.expiresAt <= new Date()) return null;
  // Suspension also deletes sessions; this check covers any that slip through.
  if (session.user.disabledAt) return null;
  // Role is read from the database on every request, so a demotion takes effect immediately.
  const { id, email, role } = session.user;
  return { id, email, role: role === "admin" ? "admin" : "user" };
});

/** For pages: the signed-in user, or the sign-in modal (over the home page) that returns here afterwards. */
export async function requireUser(returnTo: string): Promise<CurrentUser> {
  const user = await getCurrentUser();
  if (!user) redirect(`/?auth=signin&next=${encodeURIComponent(returnTo)}`);
  return user;
}

/**
 * For admin pages. Non-admins get a plain 404, so the admin area does not
 * advertise itself. Server Actions must call assertAdmin() as well: hiding a
 * page is not a security boundary.
 */
export async function requireAdmin(returnTo: string): Promise<CurrentUser> {
  const user = await requireUser(returnTo);
  if (user.role !== "admin") notFound();
  return user;
}

export class ForbiddenError extends Error {
  constructor() {
    super("Admin access required.");
  }
}

/** For Server Actions and Route Handlers: throws instead of redirecting. */
export async function assertAdmin(): Promise<CurrentUser> {
  const user = await getCurrentUser();
  if (!user || user.role !== "admin") throw new ForbiddenError();
  return user;
}

/** Sign the user out everywhere except this browser (after a password change). */
export async function revokeOtherSessions(userId: string): Promise<void> {
  const token = (await cookies()).get(SESSION_COOKIE)?.value;
  await prisma.session.deleteMany({ where: { userId, ...(token ? { NOT: { tokenHash: hashToken(token) } } : {}) } });
}
