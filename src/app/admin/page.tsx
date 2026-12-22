import type { Metadata } from "next";
import Link from "next/link";
import { Suspense } from "react";
import { KIND_LABEL, TableSkeleton, actionLabel } from "@/components/admin/AdminUi";
import { BarList, ColumnChart, SERIES } from "@/components/admin/Charts";
import { GradeText, SEVERITY_STYLE, formatDate } from "@/components/ui";
import { ANALYTICS_DAYS, getAnalytics, getOverview, listAllScans, listAudit } from "@/lib/admin/queries";
import { requireAdmin } from "@/lib/auth/session";
import type { Severity } from "@/lib/scanner/types";

export const metadata: Metadata = { title: "Overview" };

export default async function AdminOverviewPage() {
  await requireAdmin("/admin");
  return (
    <Suspense fallback={<TableSkeleton label="Loading dashboard" />}>
      <Overview />
    </Suspense>
  );
}

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
const SEV_HEX: Record<Severity, string> = { critical: "#a3161b", high: "#b8400b", medium: "#8a5a00", low: "#1f4fa8", info: "#50575d" };
const GRADE_HEX: Record<string, string> = { Critical: "#a3161b", High: "#b8400b", Elevated: "#8a5a00", Low: "#1f4fa8", Minimal: "#1d6b3a" };

const n = (v: number) => v.toLocaleString("en-GB");
const plural = (v: number, one: string, many = `${one}s`) => `${n(v)} ${v === 1 ? one : many}`;

function Figure({ label, value, note, href, tone }: { label: string; value: React.ReactNode; note?: React.ReactNode; href?: string; tone?: string }) {
  const body = (
    <>
      <dt className="text-sm text-ink-2">{label}</dt>
      <dd className={`mt-1.5 font-mono text-[30px] leading-none font-semibold tabular-nums ${tone ?? ""}`}>{value}</dd>
      {note && <dd className="mt-2 text-[13px] text-muted">{note}</dd>}
    </>
  );
  return (
    <div className="border-rule px-5 py-5 not-first:border-t sm:nth-[2n]:border-l sm:nth-[n+3]:border-t lg:not-first:border-t-0 lg:not-first:border-l">
      {href ? (
        <Link href={href} className="block rounded-md hover:[&_dd:first-of-type]:underline">
          {body}
        </Link>
      ) : (
        body
      )}
    </div>
  );
}

function Panel({ children, className = "" }: { children: React.ReactNode; className?: string }) {
  return <div className={`panel min-w-0 p-5 sm:p-6 ${className}`}>{children}</div>;
}

const dayFmt = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });
const fullFmt = new Intl.DateTimeFormat("en-GB", { weekday: "short", day: "numeric", month: "short", timeZone: "UTC" });

async function Overview() {
  const [o, a, recent, audit] = await Promise.all([getOverview(), getAnalytics(), listAllScans({ page: 1 }), listAudit(1, 8)]);
  const columns = (pick: (d: (typeof a.days)[number]) => number[]) =>
    a.days.map((d) => {
      const date = new Date(`${d.day}T00:00:00Z`);
      return { label: dayFmt.format(date), full: fullFmt.format(date), values: pick(d) };
    });
  const totalFindings = SEVERITIES.reduce((sum, s) => sum + (o.severity[s] ?? 0), 0);

  return (
    <div className="space-y-8">
      <dl className="panel grid sm:grid-cols-2 lg:grid-cols-4" aria-label="Key figures">
        <Figure label="Accounts" value={n(o.users)} href="/admin/users" note={`${o.newUsers} new this week · ${plural(o.admins, "admin")}`} />
        <Figure label="Scans" value={n(o.scans)} href="/admin/scans" note={`${o.scansToday} in the last 24 hours`} />
        <Figure
          label={`Active accounts, ${ANALYTICS_DAYS} days`}
          value={n(a.activeUsers30)}
          note={o.users ? `${Math.round((a.activeUsers30 / o.users) * 100)}% of all accounts ran a scan` : undefined}
        />
        <Figure
          label="Failed scans, 7 days"
          value={n(o.failedWeek)}
          href="/admin/scans?status=failed"
          tone={o.failedWeek > 0 ? "text-sev-critical" : undefined}
          note={a.failureRate == null ? "No finished scans yet" : `${(a.failureRate * 100).toFixed(1)}% of scans failed in ${ANALYTICS_DAYS} days`}
        />
      </dl>

      <section aria-labelledby="activity-h" className="space-y-4">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 id="activity-h" className="text-xl font-semibold tracking-tight">
            Last {ANALYTICS_DAYS} days
          </h2>
          <p className="text-sm text-muted">
            {plural(a.scans30, "scan")} · average risk {a.avgRisk ?? "–"}/100 · median run{" "}
            {a.medianDurationMs == null ? "–" : `${(a.medianDurationMs / 1000).toFixed(1)}s`}
            {a.capped && " · limited to the latest 20,000 scans"}
          </p>
        </div>
        <div className="grid gap-4 lg:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)]">
          <Panel>
            <ColumnChart
              title="Scans per day"
              description="Completed and failed scans, by the day they started (UTC)."
              columns={columns((d) => [d.completed, d.failed])}
              series={[SERIES.completed, SERIES.failed]}
            />
          </Panel>
          <Panel>
            <ColumnChart
              title="New accounts per day"
              description={`${plural(a.signups30, "account")} created.`}
              columns={columns((d) => [d.signups])}
              series={[SERIES.signups]}
            />
          </Panel>
        </div>
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          <Panel>
            <BarList
              title="What people scan"
              description="Scans by target type."
              rows={a.byKind.map((k) => ({ key: k.kind, label: KIND_LABEL[k.kind] ?? k.kind, value: k.count }))}
              empty="No scans in this period."
            />
          </Panel>
          <Panel>
            <BarList
              title="Risk grades"
              description="Completed scans by overall grade."
              rows={a.byGrade.map((g) => ({ key: g.grade, label: g.grade, value: g.count, color: GRADE_HEX[g.grade] }))}
              empty="No completed scans in this period."
            />
          </Panel>
          <Panel className="md:col-span-2 xl:col-span-1">
            <BarList
              title="Most active accounts"
              description="By scans run."
              rows={a.topUsers.map((u) => ({
                key: u.id,
                label: (
                  <Link href={`/admin/users/${u.id}`} className="underline-offset-2 hover:underline" title={u.email}>
                    {u.email}
                  </Link>
                ),
                value: u.scans,
              }))}
              empty="No one has run a scan in this period."
            />
          </Panel>
        </div>
      </section>

      <section aria-labelledby="findings-h" className="space-y-4">
        <h2 id="findings-h" className="text-xl font-semibold tracking-tight">
          Findings, all time
        </h2>
        <div className="grid gap-4 lg:grid-cols-2">
          <Panel>
            <BarList
              title="By severity"
              description={`${plural(totalFindings, "finding")} across every scan.`}
              rows={SEVERITIES.map((s) => ({ key: s, label: <span className={SEVERITY_STYLE[s].fg}>{SEVERITY_STYLE[s].label}</span>, value: o.severity[s] ?? 0, color: SEV_HEX[s] }))}
              empty="No findings recorded yet."
            />
          </Panel>
          <Panel>
            <BarList
              title="Most frequent rules"
              description="The issues people hit most often: good candidates for docs or defaults."
              stacked
              rows={o.topRules.map((r) => ({ key: r.ruleId, label: r.title, value: r.count, note: r.ruleId, color: "#33383d" }))}
              empty="No findings recorded yet."
            />
          </Panel>
        </div>
      </section>

      <div className="grid items-start gap-4 lg:grid-cols-2">
        <section aria-labelledby="recent-h" className="panel min-w-0">
          <div className="flex items-baseline justify-between border-b border-rule px-5 py-4">
            <h2 id="recent-h" className="text-[15px] font-semibold tracking-tight">
              Latest scans
            </h2>
            <Link href="/admin/scans" className="text-sm text-accent underline-offset-2 hover:underline">
              All scans
            </Link>
          </div>
          {recent.rows.length === 0 ? (
            <p className="px-5 py-6 text-sm text-muted">No one has run a scan yet.</p>
          ) : (
            <ul className="divide-y divide-rule text-sm">
              {recent.rows.slice(0, 8).map((s) => (
                <li key={s.id} className="flex items-center justify-between gap-4 px-5 py-2.5">
                  <div className="min-w-0">
                    <Link href={`/admin/scans/${s.id}`} className="block truncate font-mono text-[13px] underline-offset-2 hover:underline" title={s.targetLabel}>
                      {s.targetLabel}
                    </Link>
                    <p className="truncate text-[13px] text-muted">
                      {KIND_LABEL[s.targetKind] ?? s.targetKind} · {s.owner?.email ?? "no owner"} · {formatDate(s.createdAt)}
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

        <section aria-labelledby="audit-h" className="panel min-w-0">
          <div className="flex items-baseline justify-between border-b border-rule px-5 py-4">
            <h2 id="audit-h" className="text-[15px] font-semibold tracking-tight">
              Recent admin activity
            </h2>
            <Link href="/admin/audit" className="text-sm text-accent underline-offset-2 hover:underline">
              Full audit log
            </Link>
          </div>
          {audit.rows.length === 0 ? (
            <p className="px-5 py-6 text-sm text-muted">No admin actions yet. Changes to accounts and scans are recorded here.</p>
          ) : (
            <ul className="divide-y divide-rule text-sm">
              {audit.rows.map((e) => (
                <li key={e.id} className="px-5 py-2.5">
                  <p>
                    <span className="font-medium">{actionLabel(e.action)}</span>
                    {e.targetLabel && <span className="text-ink-2">: {e.targetLabel}</span>}
                  </p>
                  <p className="text-[13px] text-muted">
                    {e.actorEmail} · {formatDate(e.createdAt)}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      <section aria-labelledby="tools-h" className="space-y-4">
        <h2 id="tools-h" className="text-xl font-semibold tracking-tight">
          Admin tools
        </h2>
        <ul className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {[
            { href: "/admin/users", title: "Accounts", body: "Create accounts, change roles, suspend, reset passwords, sign people out." },
            { href: "/admin/scans", title: "Scans", body: "Search every scan by target, owner or status, read results, delete scans." },
            { href: "/admin/audit", title: "Audit log", body: "Every admin action, who did it and when." },
            { href: "/admin/settings", title: "Settings", body: "A read-only view of rate limits, keys and integrations, scan profiles and fetch limits." },
          ].map((t) => (
            <li key={t.href}>
              <Link href={t.href} className="panel group block h-full p-5 transition-[border-color,box-shadow] hover:border-rule-strong hover:shadow-[0_24px_40px_-28px_rgb(16_18_20/0.35)]">
                <span className="flex items-center justify-between text-[15px] font-semibold tracking-tight">
                  {t.title}
                  <span aria-hidden="true" className="text-muted transition-transform group-hover:translate-x-0.5">
                    →
                  </span>
                </span>
                <span className="mt-1.5 block text-sm leading-relaxed text-ink-2">{t.body}</span>
              </Link>
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}
