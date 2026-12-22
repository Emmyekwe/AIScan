import type { Metadata } from "next";
import Link from "next/link";
import { Suspense } from "react";
import { KIND_LABEL, Notice, PageIntro, Pager, TableSkeleton } from "@/components/admin/AdminUi";
import { GradeText, formatDate } from "@/components/ui";
import { parseScanFilter, withParams } from "@/lib/admin/params";
import { listAllScans } from "@/lib/admin/queries";
import { requireAdmin } from "@/lib/auth/session";

export const metadata: Metadata = { title: "Scans" };

export default async function AdminScansPage({ searchParams }: PageProps<"/admin/scans">) {
  await requireAdmin("/admin/scans");
  const raw = await searchParams;
  const f = parseScanFilter(raw);
  const filtered = !!(f.q || f.status || f.kind || f.owner);
  return (
    <div className="space-y-6">
      <PageIntro title="Scans">Every scan by every user, newest first. Pasted code is never stored, so only the label, findings and evidence (with secrets redacted) are shown.</PageIntro>
      {raw.deleted && <Notice>Scan deleted.</Notice>}

      <form method="get" role="search" aria-label="Filter scans" className="flex flex-wrap items-end gap-3">
        {f.owner && <input type="hidden" name="owner" value={f.owner} />}
        <div className="min-w-56 flex-1">
          <label htmlFor="s-q" className="mb-1.5 block text-sm font-medium">
            Target, host, owner email or scan ID
          </label>
          <input id="s-q" name="q" type="search" defaultValue={f.q} className="field" autoComplete="off" spellCheck={false} />
        </div>
        <div>
          <label htmlFor="s-kind" className="mb-1.5 block text-sm font-medium">
            Type
          </label>
          <select id="s-kind" name="kind" defaultValue={f.kind ?? ""} className="field pr-8">
            <option value="">Any</option>
            <option value="url">Website</option>
            <option value="code">Code</option>
            <option value="manifest">Manifest</option>
          </select>
        </div>
        <div>
          <label htmlFor="s-status" className="mb-1.5 block text-sm font-medium">
            Status
          </label>
          <select id="s-status" name="status" defaultValue={f.status ?? ""} className="field pr-8">
            <option value="">Any</option>
            <option value="completed">Completed</option>
            <option value="failed">Failed</option>
            <option value="running">Running</option>
          </select>
        </div>
        <button type="submit" className="btn-primary">
          Filter
        </button>
        {filtered && (
          <Link href="/admin/scans" className="btn-ghost">
            Clear
          </Link>
        )}
      </form>
      {f.owner && (
        <p className="text-sm text-ink-2">
          {f.owner === "none" ? "Showing scans that belong to no account (made before sign-in was required)." : "Showing one account's scans."}{" "}
          <Link href={withParams("/admin/scans", { ...f, owner: undefined, page: 1 })} className="text-accent underline underline-offset-2">
            Show everyone&apos;s
          </Link>
        </p>
      )}

      <Suspense key={JSON.stringify(f)} fallback={<TableSkeleton label="Loading scans" />}>
        <ScansTable f={f} />
      </Suspense>
    </div>
  );
}

async function ScansTable({ f }: { f: ReturnType<typeof parseScanFilter> }) {
  const res = await listAllScans(f);
  return (
    <div className="space-y-3">
      {res.rows.length === 0 ? (
        <p className="panel px-4 py-6 text-sm text-muted">No scans match these filters.</p>
      ) : (
        <div className="panel overflow-x-auto">
          <table className="w-full min-w-205 text-sm">
            <caption className="sr-only">Scans</caption>
            <thead>
              <tr className="border-b border-rule text-left">
                <th scope="col" className="label w-[34%] px-4 py-2.5 font-medium">Target</th>
                <th scope="col" className="label px-4 py-2.5 font-medium">Owner</th>
                <th scope="col" className="label px-4 py-2.5 font-medium">Type</th>
                <th scope="col" className="label px-4 py-2.5 text-right font-medium">Risk</th>
                <th scope="col" className="label px-4 py-2.5 text-right font-medium">Findings</th>
                <th scope="col" className="label px-4 py-2.5 text-right font-medium">When</th>
              </tr>
            </thead>
            <tbody>
              {res.rows.map((s) => (
                <tr key={s.id} className="border-b border-rule last:border-0 hover:bg-paper">
                  <td className="max-w-0 px-4 py-2.5">
                    <Link href={`/admin/scans/${s.id}`} title={s.targetLabel} className="block truncate font-mono text-[13px] underline-offset-2 hover:underline">
                      {s.targetLabel}
                    </Link>
                  </td>
                  <td className="max-w-0 px-4 py-2.5">
                    {s.owner ? (
                      <Link href={`/admin/users/${s.owner.id}`} title={s.owner.email} className="block truncate text-ink-2 underline-offset-2 hover:underline">
                        {s.owner.email}
                      </Link>
                    ) : (
                      <span className="text-muted">No owner</span>
                    )}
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
      )}
      <Pager page={res.page} pageCount={res.pageCount} total={res.total} noun={["scan", "scans"]} href={(page) => withParams("/admin/scans", { ...f, page })} />
    </div>
  );
}
