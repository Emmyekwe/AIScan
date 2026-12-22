import "server-only";
import { connection } from "next/server";
import type { Prisma } from "@prisma/client";
import { prisma } from "@/lib/db";

/*
 * Read models for the admin area. These queries are deliberately unscoped
 * (they see every user's data), so they live apart from the per-user scan
 * repository and must only be called after requireAdmin()/assertAdmin().
 */

export const PAGE_SIZE = 25;

export interface Paged<T> {
  rows: T[];
  total: number;
  page: number;
  pageCount: number;
}

const DAY = 86_400_000;

function paged<T>(rows: T[], total: number, page: number): Paged<T> {
  return { rows, total, page, pageCount: Math.max(1, Math.ceil(total / PAGE_SIZE)) };
}

// ------------------------------------------------------------------ overview

export async function getOverview() {
  await connection();
  const now = Date.now();
  const weekAgo = new Date(now - 7 * DAY);
  const dayAgo = new Date(now - DAY);

  const [users, newUsers, admins, suspended, scans, scansToday, failedWeek, orphanScans, bySeverity, topRules] = await Promise.all([
    prisma.user.count(),
    prisma.user.count({ where: { createdAt: { gte: weekAgo } } }),
    prisma.user.count({ where: { role: "admin" } }),
    prisma.user.count({ where: { disabledAt: { not: null } } }),
    prisma.scan.count(),
    prisma.scan.count({ where: { createdAt: { gte: dayAgo } } }),
    prisma.scan.count({ where: { status: "failed", createdAt: { gte: weekAgo } } }),
    prisma.scan.count({ where: { userId: null } }),
    prisma.finding.groupBy({ by: ["severity"], _count: { _all: true } }),
    prisma.finding.groupBy({ by: ["ruleId", "title"], _count: { _all: true }, orderBy: { _count: { ruleId: "desc" } }, take: 6 }),
  ]);

  const severity = Object.fromEntries(bySeverity.map((r) => [r.severity, r._count._all])) as Record<string, number>;
  return {
    users,
    newUsers,
    admins,
    suspended,
    scans,
    scansToday,
    failedWeek,
    orphanScans,
    severity,
    topRules: topRules.map((r) => ({ ruleId: r.ruleId, title: r.title, count: r._count._all })),
  };
}

// --------------------------------------------------------------------- users

export interface AdminUserRow {
  id: string;
  email: string;
  role: string;
  disabled: boolean;
  createdAt: string;
  lastSignInAt: string | null;
  scanCount: number;
}

export interface UserFilter {
  q?: string;
  role?: "user" | "admin";
  status?: "active" | "suspended";
  page: number;
}

export async function listUsers(f: UserFilter): Promise<Paged<AdminUserRow>> {
  await connection();
  const where: Prisma.UserWhereInput = {
    // Emails are stored lower-cased, so a lower-cased "contains" is case-insensitive on Postgres and SQLite alike.
    ...(f.q ? { email: { contains: f.q.toLowerCase() } } : {}),
    ...(f.role ? { role: f.role } : {}),
    ...(f.status === "suspended" ? { disabledAt: { not: null } } : f.status === "active" ? { disabledAt: null } : {}),
  };
  const [rows, total] = await Promise.all([
    prisma.user.findMany({
      where,
      orderBy: { createdAt: "desc" },
      skip: (f.page - 1) * PAGE_SIZE,
      take: PAGE_SIZE,
      select: { id: true, email: true, role: true, disabledAt: true, createdAt: true, lastSignInAt: true, _count: { select: { scans: true } } },
    }),
    prisma.user.count({ where }),
  ]);
  return paged(
    rows.map((u) => ({
      id: u.id,
      email: u.email,
      role: u.role,
      disabled: !!u.disabledAt,
      createdAt: u.createdAt.toISOString(),
      lastSignInAt: u.lastSignInAt?.toISOString() ?? null,
      scanCount: u._count.scans,
    })),
    total,
    f.page,
  );
}

export async function getUserDetail(id: string) {
  await connection();
  const u = await prisma.user.findUnique({
    where: { id },
    select: {
      id: true,
      email: true,
      role: true,
      disabledAt: true,
      createdAt: true,
      lastSignInAt: true,
      _count: { select: { scans: true, verifications: true } },
    },
  });
  if (!u) return null;
  const [activeSessions, verifiedHosts] = await Promise.all([
    prisma.session.count({ where: { userId: id, expiresAt: { gt: new Date() } } }),
    prisma.verificationToken.findMany({
      where: { userId: id, verifiedAt: { not: null } },
      orderBy: { verifiedAt: "desc" },
      select: { host: true, method: true, verifiedAt: true },
      take: 20,
    }),
  ]);
  return {
    id: u.id,
    email: u.email,
    role: u.role,
    disabledAt: u.disabledAt?.toISOString() ?? null,
    createdAt: u.createdAt.toISOString(),
    lastSignInAt: u.lastSignInAt?.toISOString() ?? null,
    scanCount: u._count.scans,
    activeSessions,
    verifiedHosts: verifiedHosts.map((v) => ({ host: v.host, method: v.method, verifiedAt: v.verifiedAt!.toISOString() })),
  };
}

// --------------------------------------------------------------------- scans

export interface AdminScanRow {
  id: string;
  status: string;
  mode: string;
  riskScore: number | null;
  riskGrade: string | null;
  createdAt: string;
  targetKind: string;
  targetLabel: string;
  findingCount: number;
  owner: { id: string; email: string } | null;
}

export interface ScanFilter {
  q?: string;
  status?: "running" | "completed" | "failed";
  kind?: "url" | "code" | "manifest";
  /** A user id, or "none" for scans that belong to no one. */
  owner?: string;
  page: number;
}

export async function listAllScans(f: ScanFilter): Promise<Paged<AdminScanRow>> {
  await connection();
  const where: Prisma.ScanWhereInput = {
    ...(f.status ? { status: f.status } : {}),
    ...(f.kind ? { target: { kind: f.kind } } : {}),
    ...(f.owner === "none" ? { userId: null } : f.owner ? { userId: f.owner } : {}),
    ...(f.q
      ? {
          OR: [
            { target: { label: { contains: f.q } } },
            { target: { host: { contains: f.q.toLowerCase() } } },
            { user: { email: { contains: f.q.toLowerCase() } } },
            { id: f.q },
          ],
        }
      : {}),
  };
  const [rows, total] = await Promise.all([
    prisma.scan.findMany({
      where,
      orderBy: { createdAt: "desc" },
      skip: (f.page - 1) * PAGE_SIZE,
      take: PAGE_SIZE,
      include: { target: { select: { kind: true, label: true } }, user: { select: { id: true, email: true } }, _count: { select: { findings: true } } },
    }),
    prisma.scan.count({ where }),
  ]);
  return paged(
    rows.map((s) => ({
      id: s.id,
      status: s.status,
      mode: s.mode,
      riskScore: s.riskScore,
      riskGrade: s.riskGrade,
      createdAt: s.createdAt.toISOString(),
      targetKind: s.target.kind,
      targetLabel: s.target.label,
      findingCount: s._count.findings,
      owner: s.user,
    })),
    total,
    f.page,
  );
}

// --------------------------------------------------------------------- audit

export interface AuditRow {
  id: string;
  actorEmail: string;
  action: string;
  targetType: string;
  targetId: string | null;
  targetLabel: string | null;
  detail: string | null;
  createdAt: string;
}

export async function listAudit(page: number, take = PAGE_SIZE): Promise<Paged<AuditRow>> {
  await connection();
  const [rows, total] = await Promise.all([
    prisma.auditLog.findMany({ orderBy: { createdAt: "desc" }, skip: (page - 1) * take, take }),
    prisma.auditLog.count(),
  ]);
  return paged(
    rows.map((r) => ({
      id: r.id,
      actorEmail: r.actorEmail,
      action: r.action,
      targetType: r.targetType,
      targetId: r.targetId,
      targetLabel: r.targetLabel,
      detail: r.detail,
      createdAt: r.createdAt.toISOString(),
    })),
    total,
    page,
  );
}

// ----------------------------------------------------------------- analytics

export const ANALYTICS_DAYS = 30;
/** Upper bound on rows read for the charts; the dashboard says when it is reached. */
const ANALYTICS_ROW_CAP = 20_000;

export interface DayPoint {
  /** YYYY-MM-DD (UTC) */
  day: string;
  completed: number;
  failed: number;
  signups: number;
}

export interface Analytics {
  days: DayPoint[];
  capped: boolean;
  scans30: number;
  signups30: number;
  activeUsers30: number;
  avgRisk: number | null;
  medianDurationMs: number | null;
  failureRate: number | null;
  byKind: Array<{ kind: string; count: number }>;
  byGrade: Array<{ grade: string; count: number }>;
  topUsers: Array<{ id: string; email: string; scans: number }>;
}

const GRADE_ORDER = ["Critical", "High", "Elevated", "Low", "Minimal"];

/**
 * Activity over the last 30 days. Aggregated in code rather than SQL so it
 * runs the same on Postgres and SQLite; the row cap keeps it bounded.
 */
export async function getAnalytics(): Promise<Analytics> {
  await connection();
  const now = new Date();
  const start = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - (ANALYTICS_DAYS - 1)));

  const [scans, signups] = await Promise.all([
    prisma.scan.findMany({
      where: { createdAt: { gte: start } },
      orderBy: { createdAt: "desc" },
      take: ANALYTICS_ROW_CAP + 1,
      select: { createdAt: true, status: true, riskScore: true, riskGrade: true, durationMs: true, userId: true, target: { select: { kind: true } } },
    }),
    prisma.user.findMany({ where: { createdAt: { gte: start } }, select: { createdAt: true }, take: ANALYTICS_ROW_CAP }),
  ]);
  const capped = scans.length > ANALYTICS_ROW_CAP;
  const rows = capped ? scans.slice(0, ANALYTICS_ROW_CAP) : scans;

  const key = (d: Date) => d.toISOString().slice(0, 10);
  const days = new Map<string, DayPoint>();
  for (let i = 0; i < ANALYTICS_DAYS; i++) {
    const d = new Date(start.getTime() + i * DAY);
    days.set(key(d), { day: key(d), completed: 0, failed: 0, signups: 0 });
  }
  const kinds = new Map<string, number>();
  const grades = new Map<string, number>();
  const perUser = new Map<string, number>();
  const risks: number[] = [];
  const durations: number[] = [];
  let failed = 0;

  for (const s of rows) {
    const p = days.get(key(s.createdAt));
    if (p) {
      if (s.status === "failed") p.failed++;
      else if (s.status === "completed") p.completed++;
    }
    if (s.status === "failed") failed++;
    kinds.set(s.target.kind, (kinds.get(s.target.kind) ?? 0) + 1);
    if (s.status === "completed") {
      if (s.riskGrade) grades.set(s.riskGrade, (grades.get(s.riskGrade) ?? 0) + 1);
      if (s.riskScore != null) risks.push(s.riskScore);
      if (s.durationMs != null) durations.push(s.durationMs);
    }
    if (s.userId) perUser.set(s.userId, (perUser.get(s.userId) ?? 0) + 1);
  }
  for (const u of signups) {
    const p = days.get(key(u.createdAt));
    if (p) p.signups++;
  }

  const top = [...perUser.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
  const emails = top.length
    ? await prisma.user.findMany({ where: { id: { in: top.map(([id]) => id) } }, select: { id: true, email: true } })
    : [];
  const emailOf = new Map(emails.map((u) => [u.id, u.email]));

  durations.sort((a, b) => a - b);
  const finished = rows.filter((s) => s.status === "completed" || s.status === "failed").length;

  return {
    days: [...days.values()],
    capped,
    scans30: rows.length,
    signups30: signups.length,
    activeUsers30: perUser.size,
    avgRisk: risks.length ? Math.round(risks.reduce((a, b) => a + b, 0) / risks.length) : null,
    medianDurationMs: durations.length ? durations[Math.floor(durations.length / 2)] : null,
    failureRate: finished ? failed / finished : null,
    byKind: ["url", "code", "manifest"].map((k) => ({ kind: k, count: kinds.get(k) ?? 0 })),
    byGrade: GRADE_ORDER.map((g) => ({ grade: g, count: grades.get(g) ?? 0 })),
    topUsers: top.map(([id, n]) => ({ id, email: emailOf.get(id) ?? "deleted account", scans: n })),
  };
}
