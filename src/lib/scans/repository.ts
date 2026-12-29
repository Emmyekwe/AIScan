import "server-only";
import { createHash } from "node:crypto";
import { connection } from "next/server";
import type { Prisma } from "@prisma/client";
import { prisma } from "@/lib/db";
import type { ScanInput, ScanResult } from "@/lib/scanner/engine";
import { moduleForRuleId } from "@/lib/scanner/finding";
import { SCANNER_MODULES, type Confidence, type Finding, type OwaspCode, type ScannerModule, type Severity } from "@/lib/scanner/types";
import { redactDeep, redactText, redactUrl } from "@/lib/security/redact";
import { ThreatSummarySchema, type ThreatSummary } from "@/lib/llm/provider";
import { retentionCutoff } from "./retention";

export interface ScanView {
  id: string;
  status: string;
  mode: string;
  profile: string;
  riskScore: number | null;
  riskGrade: string | null;
  summary: string | null;
  aiSummary: ThreatSummary | null;
  error: string | null;
  createdAt: string;
  completedAt: string | null;
  durationMs: number | null;
  stats: unknown;
  target: { kind: string; label: string; host: string | null; contentBytes: number | null };
  findings: Finding[];
  checklist: Array<{ id: string; ruleId: string; title: string; priority: string; count: number; done: boolean }>;
}

export interface ScanListItem {
  id: string;
  status: string;
  mode: string;
  riskScore: number | null;
  riskGrade: string | null;
  createdAt: string;
  targetKind: string;
  targetLabel: string;
  findingCount: number;
}

function parseAi(raw: string | null): ThreatSummary | null {
  if (!raw) return null;
  try {
    return ThreatSummarySchema.parse(JSON.parse(raw));
  } catch {
    return null;
  }
}

const asStrings = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : []);

// Every read and write below is scoped to the owning user. A scan id alone is
// never enough: another user's id must behave exactly like a missing one.

export async function listRecentScans(userId: string, limit = 12): Promise<ScanListItem[]> {
  await connection();
  const rows = await prisma.scan.findMany({
    where: { userId, createdAt: { gte: retentionCutoff() } },
    orderBy: { createdAt: "desc" },
    take: limit,
    include: { target: true, _count: { select: { findings: true } } },
  });
  return rows.map((s) => ({
    id: s.id,
    status: s.status,
    mode: s.mode,
    riskScore: s.riskScore,
    riskGrade: s.riskGrade,
    createdAt: s.createdAt.toISOString(),
    targetKind: s.target.kind,
    targetLabel: s.target.label,
    findingCount: s._count.findings,
  }));
}

export interface UserScanStats {
  scans: number;
  /** The most recent completed scan, with its remediation progress. */
  latest: {
    id: string;
    label: string;
    riskScore: number | null;
    riskGrade: string | null;
    fixesOpen: number;
    fixesDone: number;
    /** Open P0/P1 items: the urgent ones. */
    urgentOpen: number;
  } | null;
}

/** Headline numbers for the user's own scan workspace. Scoped to one user. */
export async function getUserScanStats(userId: string): Promise<UserScanStats> {
  await connection();
  const [scans, latest] = await Promise.all([
    prisma.scan.count({ where: { userId, createdAt: { gte: retentionCutoff() } } }),
    prisma.scan.findFirst({
      where: { userId, status: "completed", createdAt: { gte: retentionCutoff() } },
      orderBy: { createdAt: "desc" },
      select: {
        id: true,
        riskScore: true,
        riskGrade: true,
        target: { select: { label: true } },
        checklist: { select: { items: { select: { done: true, priority: true } } } },
      },
    }),
  ]);
  const items = latest?.checklist?.items ?? [];
  return {
    scans,
    latest: latest && {
      id: latest.id,
      label: latest.target.label,
      riskScore: latest.riskScore,
      riskGrade: latest.riskGrade,
      fixesOpen: items.filter((i) => !i.done).length,
      fixesDone: items.filter((i) => i.done).length,
      urgentOpen: items.filter((i) => !i.done && (i.priority === "P0" || i.priority === "P1")).length,
    },
  };
}

const SCAN_DETAIL_INCLUDE = {
  target: true,
  findings: true,
  checklist: { include: { items: { orderBy: { position: "asc" } } } },
} as const satisfies Prisma.ScanInclude;

type ScanDetailRow = Prisma.ScanGetPayload<{ include: typeof SCAN_DETAIL_INCLUDE }>;

export async function getScan(id: string, userId: string): Promise<ScanView | null> {
  await connection();
  const s = await prisma.scan.findFirst({ where: { id, userId, createdAt: { gte: retentionCutoff() } }, include: SCAN_DETAIL_INCLUDE });
  return s ? toScanView(s) : null;
}

/**
 * Unscoped read for the admin area only. Callers must have checked the admin
 * role first; nothing in here does.
 */
export async function getScanUnscopedForAdmin(id: string): Promise<(ScanView & { owner: { id: string; email: string } | null }) | null> {
  await connection();
  const s = await prisma.scan.findUnique({
    where: { id },
    include: { ...SCAN_DETAIL_INCLUDE, user: { select: { id: true, email: true } } },
  });
  return s ? { ...toScanView(s), owner: s.user } : null;
}

function toScanView(s: ScanDetailRow): ScanView {
  const order: Severity[] = ["critical", "high", "medium", "low", "info"];
  return {
    id: s.id,
    status: s.status,
    mode: s.mode,
    profile: s.profile,
    riskScore: s.riskScore,
    riskGrade: s.riskGrade,
    summary: s.summary,
    aiSummary: parseAi(s.aiSummary),
    error: s.error,
    createdAt: s.createdAt.toISOString(),
    completedAt: s.completedAt?.toISOString() ?? null,
    durationMs: s.durationMs,
    stats: s.stats,
    target: { kind: s.target.kind, label: s.target.label, host: s.target.host, contentBytes: s.target.contentBytes },
    findings: s.findings
      .map((f) => ({
        id: f.id,
        ruleId: f.ruleId,
        module: (SCANNER_MODULES as string[]).includes(f.module) ? (f.module as ScannerModule) : moduleForRuleId(f.ruleId),
        owaspCode: f.owaspCode as OwaspCode,
        cwe: f.cwe,
        title: f.title,
        severity: f.severity as Severity,
        confidence: f.confidence as Confidence,
        evidence: f.evidence,
        affectedLocation: f.affectedLocation,
        businessImpact: f.businessImpact,
        stepByStepFix: asStrings(f.stepByStepFix),
        patch: { language: f.patchLanguage, code: f.patch },
        references: asStrings(f.references),
      }))
      .sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity)),
    checklist: (s.checklist?.items ?? []).map((i) => ({ id: i.id, ruleId: i.ruleId, title: i.title, priority: i.priority, count: i.count, done: i.done })),
  };
}

/** Create the target + scan row before work starts so failures are recorded. */
export async function createScanRecord(input: ScanInput, requesterHash: string, userId: string): Promise<string> {
  let target;
  if (input.kind === "url") {
    const url = new URL(input.url);
    target = { kind: "url", label: redactUrl(input.url), host: url.hostname };
  } else {
    const contentHash = createHash("sha256").update(input.content).digest("hex");
    const name = redactText(input.filename?.trim() || (input.kind === "code" ? "Pasted code" : "Pasted manifest")).slice(0, 120);
    // Raw content is never stored: only its hash and size.
    target = { kind: input.kind, label: name, contentHash, contentBytes: Buffer.byteLength(input.content) };
  }
  const scan = await prisma.scan.create({
    data: {
      profile: input.profile,
      mode: input.kind === "url" ? input.mode : "passive",
      status: "running",
      requesterHash,
      user: { connect: { id: userId } },
      target: { create: target },
    },
  });
  return scan.id;
}

export async function completeScan(id: string, result: ScanResult, durationMs: number): Promise<void> {
  await prisma.$transaction(async (tx) => {
    await tx.finding.createMany({
      data: result.findings.map((f) => ({
        scanId: id,
        ruleId: f.ruleId,
        module: f.module,
        owaspCode: f.owaspCode,
        cwe: f.cwe,
        title: f.title,
        severity: f.severity,
        confidence: f.confidence,
        // Second redaction pass at the persistence boundary.
        evidence: redactText(f.evidence),
        affectedLocation: redactText(f.affectedLocation),
        businessImpact: f.businessImpact,
        stepByStepFix: f.stepByStepFix,
        patch: f.patch.code,
        patchLanguage: f.patch.language,
        references: f.references,
      })),
    });
    await tx.remediationChecklist.create({
      data: {
        scanId: id,
        items: { create: result.checklist.map((c) => ({ ruleId: c.ruleId, title: c.title, priority: c.priority, count: c.count, position: c.position })) },
      },
    });
    await tx.scan.update({
      where: { id },
      data: {
        status: "completed",
        riskScore: result.riskScore,
        riskGrade: result.riskGrade,
        summary: result.summary,
        stats: redactDeep(result.stats) as object,
        durationMs,
        completedAt: new Date(),
      },
    });
  });
}

export async function failScan(id: string, message: string, durationMs: number): Promise<void> {
  await prisma.scan.update({
    where: { id },
    data: { status: "failed", error: redactText(message).slice(0, 500), durationMs, completedAt: new Date() },
  });
}

export async function saveAiSummary(id: string, userId: string, summary: ThreatSummary): Promise<void> {
  await prisma.scan.updateMany({ where: { id, userId }, data: { aiSummary: JSON.stringify(redactDeep(summary)) } });
}

export async function setChecklistItem(scanId: string, userId: string, itemId: string, done: boolean): Promise<boolean> {
  const res = await prisma.checklistItem.updateMany({ where: { id: itemId, checklist: { scanId, scan: { userId } } }, data: { done } });
  return res.count === 1;
}

/**
 * Delete one of the user's own scans (findings and checklist cascade), then its
 * target row if no other scan uses it. Returns false when the scan is not theirs.
 */
export async function deleteUserScan(id: string, userId: string): Promise<boolean> {
  const scan = await prisma.scan.findFirst({ where: { id, userId }, select: { targetId: true } });
  if (!scan) return false;
  await prisma.$transaction([
    prisma.scan.delete({ where: { id } }),
    prisma.target.deleteMany({ where: { id: scan.targetId, scans: { none: {} } } }),
  ]);
  return true;
}

// -------------------------------------------------------------- verification

/** Verification is per user: another user's proof for the same host does not count. */
export async function getVerification(userId: string, host: string) {
  return prisma.verificationToken.findUnique({ where: { userId_host: { userId, host } } });
}

export async function upsertVerification(userId: string, host: string, token: string, verified: { method: string } | null) {
  return prisma.verificationToken.upsert({
    where: { userId_host: { userId, host } },
    create: { userId, host, token, method: verified?.method ?? null, verifiedAt: verified ? new Date() : null },
    update: verified ? { token, method: verified.method, verifiedAt: new Date() } : { token },
  });
}
