import type { Metadata } from "next";
import Link from "next/link";
import { Suspense } from "react";
import { PageIntro, Pager, TableSkeleton, actionLabel } from "@/components/admin/AdminUi";
import { formatDate } from "@/components/ui";
import { parsePage, withParams } from "@/lib/admin/params";
import { listAudit } from "@/lib/admin/queries";
import { requireAdmin } from "@/lib/auth/session";

export const metadata: Metadata = { title: "Audit log" };

export default async function AdminAuditPage({ searchParams }: PageProps<"/admin/audit">) {
  await requireAdmin("/admin/audit");
  const page = parsePage(await searchParams);
  return (
    <div className="space-y-6">
      <PageIntro title="Audit log">Every change an admin makes to accounts and scans, newest first. Entries cannot be edited or deleted from the app.</PageIntro>
      <Suspense key={page} fallback={<TableSkeleton label="Loading audit log" />}>
        <AuditTable page={page} />
      </Suspense>
    </div>
  );
}

async function AuditTable({ page }: { page: number }) {
  const res = await listAudit(page);
  return (
    <div className="space-y-3">
      {res.rows.length === 0 ? (
        <p className="panel px-4 py-6 text-sm text-muted">No admin actions yet.</p>
      ) : (
        <div className="panel overflow-x-auto">
          <table className="w-full min-w-190 text-sm">
            <caption className="sr-only">Admin actions</caption>
            <thead>
              <tr className="border-b border-rule text-left">
                <th scope="col" className="label px-4 py-2.5 font-medium">When</th>
                <th scope="col" className="label px-4 py-2.5 font-medium">Admin</th>
                <th scope="col" className="label px-4 py-2.5 font-medium">Action</th>
                <th scope="col" className="label px-4 py-2.5 font-medium">Target</th>
                <th scope="col" className="label px-4 py-2.5 font-medium">Detail</th>
              </tr>
            </thead>
            <tbody>
              {res.rows.map((a) => {
                // Deleted records have no page to link to.
                const live = a.targetId && !a.action.endsWith(".delete");
                const href = live ? (a.targetType === "user" ? `/admin/users/${a.targetId}` : `/admin/scans/${a.targetId}`) : null;
                return (
                  <tr key={a.id} className="border-b border-rule align-top last:border-0">
                    <td className="px-4 py-2.5 whitespace-nowrap text-muted">{formatDate(a.createdAt)}</td>
                    <td className="px-4 py-2.5 break-all">{a.actorEmail}</td>
                    <td className="px-4 py-2.5 font-medium whitespace-nowrap">{actionLabel(a.action)}</td>
                    <td className="max-w-64 px-4 py-2.5 break-all">
                      {href ? (
                        <Link href={href} className="underline-offset-2 hover:underline">
                          {a.targetLabel ?? a.targetId}
                        </Link>
                      ) : (
                        (a.targetLabel ?? <span className="text-muted">n/a</span>)
                      )}
                    </td>
                    <td className="px-4 py-2.5 text-ink-2">{a.detail ?? ""}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      <Pager page={res.page} pageCount={res.pageCount} total={res.total} noun={["entry", "entries"]} href={(p) => withParams("/admin/audit", { page: p })} />
    </div>
  );
}
