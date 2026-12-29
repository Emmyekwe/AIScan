import "server-only";
import { prisma } from "@/lib/db";
import { log } from "@/lib/security/logger";

/**
 * How long a scan report is kept before it is deleted automatically.
 * SCAN_RETENTION_DAYS overrides the default; values are clamped to 1–365.
 * The privacy policy quotes this number, so it is the single source of truth.
 */
export function scanRetentionDays(): number {
  const n = Math.floor(Number(process.env.SCAN_RETENTION_DAYS?.trim() || 30));
  return Number.isFinite(n) ? Math.min(365, Math.max(1, n)) : 30;
}

/** Scans created before this instant are expired: reads ignore them and purges delete them. */
export function retentionCutoff(now = new Date()): Date {
  return new Date(now.getTime() - scanRetentionDays() * 24 * 60 * 60 * 1000);
}

/**
 * Delete expired scans (findings and checklists cascade) and any target row no
 * scan refers to any more, so the scanned URL or file name does not outlive its
 * report.
 */
export async function purgeExpiredScans(now = new Date()): Promise<{ scans: number; targets: number }> {
  const scans = await prisma.scan.deleteMany({ where: { createdAt: { lt: retentionCutoff(now) } } });
  const targets = await prisma.target.deleteMany({ where: { scans: { none: {} } } });
  if (scans.count || targets.count) log.info("expired scans purged", { scans: scans.count, targets: targets.count });
  return { scans: scans.count, targets: targets.count };
}

const state = globalThis as unknown as { __scanaiLastPurge?: number };

/** Run purgeExpiredScans at most once every 10 minutes per server instance. Never throws. */
export async function purgeExpiredScansThrottled(): Promise<void> {
  const now = Date.now();
  if (state.__scanaiLastPurge && now - state.__scanaiLastPurge < 10 * 60_000) return;
  state.__scanaiLastPurge = now;
  try {
    await purgeExpiredScans();
  } catch (err) {
    log.warn("scan purge failed", { error: err instanceof Error ? err.message : String(err) });
  }
}
