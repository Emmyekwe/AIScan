import "server-only";
import type { Prisma } from "@prisma/client";
import type { CurrentUser } from "@/lib/auth/session";
import { redactText } from "@/lib/security/redact";

export type AuditAction =
  | "user.create"
  | "user.role"
  | "user.suspend"
  | "user.reactivate"
  | "user.sessions.revoke"
  | "user.password.reset"
  | "user.delete"
  | "scan.delete";

export interface AuditEntry {
  action: AuditAction;
  targetType: "user" | "scan";
  targetId?: string | null;
  targetLabel?: string | null;
  detail?: string | null;
}

/** Write inside the same transaction as the change, so the log cannot miss an action that happened. */
export function recordAudit(tx: Prisma.TransactionClient, actor: CurrentUser, e: AuditEntry) {
  return tx.auditLog.create({
    data: {
      actorId: actor.id,
      actorEmail: actor.email,
      action: e.action,
      targetType: e.targetType,
      targetId: e.targetId ?? null,
      targetLabel: e.targetLabel ? redactText(e.targetLabel).slice(0, 200) : null,
      detail: e.detail?.slice(0, 500) ?? null,
    },
  });
}
