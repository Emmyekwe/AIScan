import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { Suspense } from "react";
import { deleteScan } from "@/app/actions/admin";
import { ActionButton } from "@/components/ActionButton";
import { KIND_LABEL, TableSkeleton } from "@/components/admin/AdminUi";
import { FindingsExplorer } from "@/components/FindingsExplorer";
import { RiskOverview } from "@/components/RiskOverview";
import { formatDate } from "@/components/ui";
import { requireAdmin } from "@/lib/auth/session";
import { getScanUnscopedForAdmin } from "@/lib/scans/repository";

export const metadata: Metadata = { title: "Scan" };

export default async function AdminScanPage({ params }: PageProps<"/admin/scans/[id]">) {
  const { id } = await params;
  await requireAdmin(`/admin/scans/${encodeURIComponent(id)}`);
  return (
    <Suspense fallback={<TableSkeleton label="Loading scan" />}>
      <AdminScan id={id} />
    </Suspense>
  );
}

async function AdminScan({ id }: { id: string }) {
  const scan = await getScanUnscopedForAdmin(id);
  if (!scan) notFound();
  const done = scan.checklist.filter((c) => c.done).length;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0 space-y-1">
          <Link href="/admin/scans" className="text-xs text-muted underline-offset-2 hover:underline">
            ← All scans
          </Link>
          <h2 className="truncate font-mono text-xl font-semibold" title={scan.target.label}>
            {scan.target.label}
          </h2>
          <p className="text-sm text-muted">
            {KIND_LABEL[scan.target.kind] ?? scan.target.kind} · {scan.mode} · {scan.profile} profile · {formatDate(scan.createdAt)}
            {scan.durationMs != null && ` · ${(scan.durationMs / 1000).toFixed(1)}s`}
          </p>
          <p className="text-sm">
            Owner:{" "}
            {scan.owner ? (
              <Link href={`/admin/users/${scan.owner.id}`} className="text-accent underline underline-offset-2">
                {scan.owner.email}
              </Link>
            ) : (
              <span className="text-muted">none (made before sign-in was required)</span>
            )}
          </p>
        </div>
        <div className="w-full max-w-xs">
          <ActionButton
            action={deleteScan}
            fields={{ scanId: scan.id }}
            label="Delete scan"
            pendingLabel="Deleting…"
            tone="danger"
            confirm={{ prompt: "Delete this scan and its findings for everyone? This cannot be undone.", confirmLabel: "Delete permanently" }}
          />
        </div>
      </div>

      <p className="border-l-2 border-accent bg-panel px-3 py-2 text-sm text-ink-2">
        Admin view, read-only. The owner&apos;s checklist shows {done} of {scan.checklist.length} items done.
      </p>

      {scan.status === "failed" ? (
        <div role="alert" className="panel border-l-4 border-l-sev-critical p-5">
          <p className="font-semibold">Scan failed</p>
          <p className="mt-1 text-sm text-ink-2">{scan.error}</p>
        </div>
      ) : scan.status === "running" ? (
        <p className="panel px-4 py-6 text-sm text-muted">This scan is still running, or stopped without finishing.</p>
      ) : (
        <>
          <RiskOverview score={scan.riskScore} grade={scan.riskGrade} findings={scan.findings} />
          <p className="max-w-3xl text-[15px] leading-relaxed text-ink-2">{scan.summary}</p>
          <FindingsExplorer findings={scan.findings} />
        </>
      )}
    </div>
  );
}
