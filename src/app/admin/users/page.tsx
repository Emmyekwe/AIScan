import type { Metadata } from "next";
import Link from "next/link";
import { Suspense } from "react";
import { AccountStatus, Notice, PageIntro, Pager, RoleText, TableSkeleton } from "@/components/admin/AdminUi";
import { CreateUserForm } from "@/components/admin/UserForms";
import { formatDate } from "@/components/ui";
import { parseUserFilter, withParams } from "@/lib/admin/params";
import { listUsers } from "@/lib/admin/queries";
import { requireAdmin } from "@/lib/auth/session";

export const metadata: Metadata = { title: "Users" };

export default async function AdminUsersPage({ searchParams }: PageProps<"/admin/users">) {
  await requireAdmin("/admin/users");
  const raw = await searchParams;
  const f = parseUserFilter(raw);
  return (
    <div className="space-y-6">
      <PageIntro title="Users">Everyone with a ScanAI account. Open an account to change its role, suspend it, reset its password or delete it.</PageIntro>
      {raw.deleted && <Notice>Account deleted, along with its scans.</Notice>}

      <form method="get" role="search" aria-label="Filter users" className="flex flex-wrap items-end gap-3">
        <div className="min-w-56 flex-1">
          <label htmlFor="u-q" className="mb-1.5 block text-sm font-medium">
            Email contains
          </label>
          <input id="u-q" name="q" type="search" defaultValue={f.q} className="field" autoComplete="off" spellCheck={false} />
        </div>
        <div>
          <label htmlFor="u-role" className="mb-1.5 block text-sm font-medium">
            Role
          </label>
          <select id="u-role" name="role" defaultValue={f.role ?? ""} className="field pr-8">
            <option value="">Any</option>
            <option value="user">User</option>
            <option value="admin">Admin</option>
          </select>
        </div>
        <div>
          <label htmlFor="u-status" className="mb-1.5 block text-sm font-medium">
            Status
          </label>
          <select id="u-status" name="status" defaultValue={f.status ?? ""} className="field pr-8">
            <option value="">Any</option>
            <option value="active">Active</option>
            <option value="suspended">Suspended</option>
          </select>
        </div>
        <button type="submit" className="btn-primary">
          Filter
        </button>
        {(f.q || f.role || f.status) && (
          <Link href="/admin/users" className="btn-ghost">
            Clear
          </Link>
        )}
      </form>

      <Suspense key={JSON.stringify(f)} fallback={<TableSkeleton label="Loading users" />}>
        <UsersTable f={f} />
      </Suspense>

      <details className="panel">
        <summary className="cursor-pointer px-4 py-3 text-sm font-semibold">Create an account</summary>
        <div className="space-y-3 border-t border-rule px-4 py-4">
          <p className="text-sm text-ink-2">Use this for people who cannot sign up themselves. Give them the temporary password privately and ask them to change it under Account.</p>
          <CreateUserForm />
        </div>
      </details>
    </div>
  );
}

async function UsersTable({ f }: { f: ReturnType<typeof parseUserFilter> }) {
  const res = await listUsers(f);
  return (
    <div className="space-y-3">
      {res.rows.length === 0 ? (
        <p className="panel px-4 py-6 text-sm text-muted">No accounts match these filters.</p>
      ) : (
        <div className="panel overflow-x-auto">
          <table className="w-full min-w-190 text-sm">
            <caption className="sr-only">Accounts</caption>
            <thead>
              <tr className="border-b border-rule text-left">
                <th scope="col" className="label w-[38%] px-4 py-2.5 font-medium">Email</th>
                <th scope="col" className="label px-4 py-2.5 font-medium">Role</th>
                <th scope="col" className="label px-4 py-2.5 font-medium">Status</th>
                <th scope="col" className="label px-4 py-2.5 text-right font-medium">Scans</th>
                <th scope="col" className="label px-4 py-2.5 text-right font-medium">Joined</th>
                <th scope="col" className="label px-4 py-2.5 text-right font-medium">Last sign-in</th>
              </tr>
            </thead>
            <tbody>
              {res.rows.map((u) => (
                <tr key={u.id} className="border-b border-rule last:border-0 hover:bg-paper">
                  <td className="max-w-0 px-4 py-2.5">
                    <Link href={`/admin/users/${u.id}`} className="block truncate font-medium underline-offset-2 hover:underline" title={u.email}>
                      {u.email}
                    </Link>
                  </td>
                  <td className="px-4 py-2.5">
                    <RoleText role={u.role} />
                  </td>
                  <td className="px-4 py-2.5">
                    <AccountStatus disabled={u.disabled} />
                  </td>
                  <td className="px-4 py-2.5 text-right font-mono tabular-nums">
                    {u.scanCount > 0 ? (
                      <Link href={`/admin/scans?owner=${u.id}`} className="underline-offset-2 hover:underline" aria-label={`${u.scanCount} scans by ${u.email}`}>
                        {u.scanCount}
                      </Link>
                    ) : (
                      0
                    )}
                  </td>
                  <td className="px-4 py-2.5 text-right whitespace-nowrap text-muted">{formatDate(u.createdAt)}</td>
                  <td className="px-4 py-2.5 text-right whitespace-nowrap text-muted">{u.lastSignInAt ? formatDate(u.lastSignInAt) : "Never"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <Pager page={res.page} pageCount={res.pageCount} total={res.total} noun={["account", "accounts"]} href={(page) => withParams("/admin/users", { ...f, page })} />
    </div>
  );
}
