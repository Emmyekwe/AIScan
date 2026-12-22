import Link from "next/link";
import { listRecentScans } from "@/lib/scans/repository";
import { GradeText, formatDate } from "./ui";

const KIND_LABEL: Record<string, string> = { url: "URL", code: "Code", manifest: "Manifest" };

export async function RecentScans({ userId }: { userId: string }) {
  const scans = await listRecentScans(userId, 12);
  if (scans.length === 0) {
    return <p className="panel px-4 py-6 text-sm text-muted">No scans yet. Run one above, or load an example to see what findings look like.</p>;
  }
  return (
    <div className="panel overflow-x-auto">
      <table className="w-full min-w-[640px] text-sm">
        <thead>
          <tr className="border-b border-rule text-left">
            <th className="label w-[48%] px-4 py-2.5 font-medium">Target</th>
            <th className="label px-4 py-2.5 font-medium">Type</th>
            <th className="label px-4 py-2.5 text-right font-medium">Risk</th>
            <th className="label px-4 py-2.5 text-right font-medium">Findings</th>
            <th className="label px-4 py-2.5 text-right font-medium">When</th>
          </tr>
        </thead>
        <tbody>
          {scans.map((s) => (
            <tr key={s.id} className="border-b border-rule last:border-0 hover:bg-paper">
              <td className="max-w-0 px-4 py-2.5">
                <Link href={`/scans/${s.id}`} title={s.targetLabel} className="block truncate font-mono text-[13px] text-ink underline-offset-2 hover:underline">
                  {s.targetLabel}
                </Link>
              </td>
              <td className="px-4 py-2.5 text-ink-2">
                {KIND_LABEL[s.targetKind] ?? s.targetKind}
                {s.mode === "active" && <span className="ml-1.5 font-mono text-[11px] text-muted">active</span>}
              </td>
              <td className="px-4 py-2.5 text-right font-mono tabular-nums">
                {s.status === "completed" ? (
                  <>
                    {s.riskScore} <GradeText grade={s.riskGrade} />
                  </>
                ) : (
                  <span className={s.status === "failed" ? "text-sev-critical" : "text-muted"}>{s.status}</span>
                )}
              </td>
              <td className="px-4 py-2.5 text-right font-mono tabular-nums">{s.findingCount}</td>
              <td className="px-4 py-2.5 text-right whitespace-nowrap text-muted">{formatDate(s.createdAt)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function RecentScansSkeleton() {
  // aria-label on a role-less div is ignored by screen readers; use a status region with text.
  return (
    <div role="status" className="panel h-40 animate-pulse bg-sunken/50">
      <span className="sr-only">Loading recent scans</span>
    </div>
  );
}
