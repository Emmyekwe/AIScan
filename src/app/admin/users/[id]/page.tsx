import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { Suspense } from "react";
import { deleteUser, revokeUserSessions, setUserRole, setUserSuspended } from "@/app/actions/admin";
import { ActionButton } from "@/components/ActionButton";
import { AccountStatus, KIND_LABEL, RoleText, TableSkeleton } from "@/components/admin/AdminUi";
import { ResetPasswordForm } from "@/components/admin/UserForms";
import { GradeText, formatDate } from "@/components/ui";
import { getUserDetail, listAllScans } from "@/lib/admin/queries";
import { requireAdmin } from "@/lib/auth/session";

export const metadata: Metadata = { title: "Account" };

export default async function AdminUserPage({ params }: PageProps<"/admin/users/[id]">) {
  const { id } = await params;
  const admin = await requireAdmin(`/admin/users/${encodeURIComponent(id)}`);
  return (
    <Suspense fallback={<TableSkeleton label="Loading account" />}>
      <UserDetail id={id} adminId={admin.id} />
    </Suspense>
  );
}

function Fact({ k, children }: { k: string; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-[140px_1fr] gap-3 border-b border-rule px-4 py-2.5 last:border-0">
      <dt className="text-sm text-ink-2">{k}</dt>
      <dd className="text-sm">{children}</dd>
    </div>
  );
}

function ActionRow({ title, children, description }: { title: string; description: string; children: React.ReactNode }) {
  return (
    <div className="grid gap-3 border-b border-rule px-4 py-4 last:border-0 md:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
      <div>
        <h3 className="text-sm font-semibold">{title}</h3>
        <p className="mt-0.5 text-sm text-ink-2">{description}</p>
      </div>
      <div>{children}</div>
    </div>
  );
}

async function UserDetail({ id, adminId }: { id: string; adminId: string }) {
  const [u, scans] = await Promise.all([getUserDetail(id), listAllScans({ owner: id, page: 1 })]);
  if (!u) notFound();
  const self = u.id === adminId;
  const fields = { userId: u.id };

  return (
    <div className="space-y-8">
      <div className="space-y-1">
        <Link href="/admin/users" className="text-xs text-muted underline-offset-2 hover:underline">
          ← All users
        </Link>
        <h2 className="text-xl font-semibold tracking-tight break-all">{u.email}</h2>
      </div>

      <dl className="panel max-w-2xl">
        <Fact k="Role">
          <RoleText role={u.role} />
          {self && <span className="ml-2 text-muted">(you)</span>}
        </Fact>
        <Fact k="Status">
          <AccountStatus disabled={!!u.disabledAt} />
          {u.disabledAt && <span className="ml-2 text-muted">since {formatDate(u.disabledAt)}</span>}
        </Fact>
        <Fact k="Joined">{formatDate(u.createdAt)}</Fact>
        <Fact k="Last sign-in">{u.lastSignInAt ? formatDate(u.lastSignInAt) : "Never"}</Fact>
        <Fact k="Signed in on">
          {u.activeSessions} device{u.activeSessions === 1 ? "" : "s"}
        </Fact>
        <Fact k="Verified hosts">
          {u.verifiedHosts.length === 0 ? (
            <span className="text-muted">None</span>
          ) : (
            <ul className="space-y-0.5">
              {u.verifiedHosts.map((v) => (
                <li key={v.host}>
                  <span className="font-mono text-[13px]">{v.host}</span>
                  <span className="ml-2 text-[13px] text-muted">
                    by {v.method}, {formatDate(v.verifiedAt)}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Fact>
      </dl>

      <section aria-labelledby="actions-h" className="space-y-3">
        <h2 id="actions-h" className="text-base font-semibold">
          Manage account
        </h2>
        {self ? (
          <p className="panel max-w-2xl px-4 py-4 text-sm text-ink-2">
            This is your account. Another admin has to change your role, suspend or delete it. To change your password, go to{" "}
            <Link href="/account" className="text-accent underline underline-offset-2">
              Account
            </Link>
            .
          </p>
        ) : (
          <div className="panel">
            <ActionRow title="Role" description={u.role === "admin" ? "Admins can see every account and scan, and change them." : "Users can only see their own scans."}>
              {u.role === "admin" ? (
                <ActionButton
                  action={setUserRole}
                  fields={{ ...fields, role: "user" }}
                  label="Remove admin access"
                  confirm={{ prompt: `${u.email} will lose access to the admin area.`, confirmLabel: "Remove admin access" }}
                />
              ) : (
                <ActionButton
                  action={setUserRole}
                  fields={{ ...fields, role: "admin" }}
                  label="Make admin"
                  confirm={{ prompt: `${u.email} will be able to see and change every account and scan.`, confirmLabel: "Make admin" }}
                />
              )}
            </ActionRow>
            <ActionRow title="Sessions" description="End every session this person has open. They can sign in again straight away.">
              <ActionButton action={revokeUserSessions} fields={fields} label="Sign out everywhere" pendingLabel="Signing out…" />
            </ActionRow>
            <ActionRow
              title={u.disabledAt ? "Reactivate" : "Suspend"}
              description={u.disabledAt ? "Allow this person to sign in again." : "Block sign-in and end every session. Their scans are kept."}
            >
              {u.disabledAt ? (
                <ActionButton action={setUserSuspended} fields={{ ...fields, suspend: "false" }} label="Reactivate account" />
              ) : (
                <ActionButton
                  action={setUserSuspended}
                  fields={{ ...fields, suspend: "true" }}
                  label="Suspend account"
                  tone="danger"
                  confirm={{ prompt: `${u.email} will be signed out and unable to sign in until reactivated.`, confirmLabel: "Suspend account" }}
                />
              )}
            </ActionRow>
            <ActionRow title="Password" description="Set a new password when someone is locked out. Share it with them privately.">
              <ResetPasswordForm userId={u.id} email={u.email} />
            </ActionRow>
            <ActionRow title="Delete account" description="Permanently removes the account, its scans and its host verifications. This cannot be undone.">
              <ActionButton
                action={deleteUser}
                fields={fields}
                label="Delete account"
                pendingLabel="Deleting…"
                tone="danger"
                confirm={{
                  prompt: `Delete ${u.email} and ${u.scanCount} scan${u.scanCount === 1 ? "" : "s"}? This cannot be undone.`,
                  confirmLabel: "Delete permanently",
                }}
              />
            </ActionRow>
          </div>
        )}
      </section>

      <section aria-labelledby="scans-h" className="space-y-3">
        <div className="flex items-baseline justify-between">
          <h2 id="scans-h" className="text-base font-semibold">
            Scans ({u.scanCount})
          </h2>
          {u.scanCount > scans.rows.length && (
            <Link href={`/admin/scans?owner=${u.id}`} className="text-sm text-accent underline-offset-2 hover:underline">
              All {u.scanCount} scans
            </Link>
          )}
        </div>
        {scans.rows.length === 0 ? (
          <p className="panel px-4 py-6 text-sm text-muted">No scans yet.</p>
        ) : (
          <ul className="panel divide-y divide-rule text-sm">
            {scans.rows.map((s) => (
              <li key={s.id} className="flex items-center justify-between gap-4 px-4 py-2.5">
                <div className="min-w-0">
                  <Link href={`/admin/scans/${s.id}`} className="block truncate font-mono text-[13px] underline-offset-2 hover:underline" title={s.targetLabel}>
                    {s.targetLabel}
                  </Link>
                  <p className="text-[13px] text-muted">
                    {KIND_LABEL[s.targetKind] ?? s.targetKind} · {formatDate(s.createdAt)}
                  </p>
                </div>
                <span className="shrink-0 font-mono text-[13px] tabular-nums">
                  {s.status === "completed" ? (
                    <>
                      {s.riskScore} <GradeText grade={s.riskGrade} />
                    </>
                  ) : (
                    <span className={s.status === "failed" ? "text-sev-critical" : "text-muted"}>{s.status}</span>
                  )}
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
