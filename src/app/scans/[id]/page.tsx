import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { Suspense } from "react";
import { deleteMyScan } from "@/app/actions/account";
import { ActionButton } from "@/components/ActionButton";
import { AiSummaryPanel } from "@/components/AiSummaryPanel";
import { Checklist } from "@/components/Checklist";
import { FindingsExplorer } from "@/components/FindingsExplorer";
import { FixFirst } from "@/components/FixFirst";
import { HeroStat, PageHero } from "@/components/PageHero";
import { RiskOverview } from "@/components/RiskOverview";
import { formatDate } from "@/components/ui";
import { SEVERITIES } from "@/lib/scanner/types";
import { requireUser } from "@/lib/auth/session";
import { getProvider } from "@/lib/llm";
import { getScan } from "@/lib/scans/repository";
import { scanRetentionDays } from "@/lib/scans/retention";

export const metadata: Metadata = { title: "Scan results" };

export default async function ScanPage({ params }: PageProps<"/scans/[id]">) {
  // Auth before the Suspense boundary, so signed-out visitors get a real redirect, not a streamed one.
  const { id } = await params;
  await requireUser(`/scans/${encodeURIComponent(id)}`);
  return (
    <Suspense fallback={<ScanSkeleton />}>
      <ScanDetail params={params} />
    </Suspense>
  );
}

const KIND: Record<string, string> = { url: "Website", code: "Code snippet", manifest: "Config / manifest" };

async function ScanDetail({ params }: { params: PageProps<"/scans/[id]">["params"] }) {
  const { id } = await params;
  const user = await requireUser(`/scans/${encodeURIComponent(id)}`);
  // Another user's scan is indistinguishable from a missing one.
  const scan = await getScan(id, user.id);
  if (!scan) notFound();
  const provider = getProvider();
  const stats = (scan.stats ?? {}) as { collect?: { fetched?: string[]; skipped?: string[]; errors?: string[]; truncated?: string[] }; language?: string; manifestFormat?: string; rulesRun?: number };

  const count = Object.fromEntries(SEVERITIES.map((sev) => [sev, scan.findings.filter((f) => f.severity === sev).length]));
  const failed = scan.status === "failed";

  return (
    <div className="space-y-10">
      <PageHero
        back={
          <Link href="/scan" className="underline-offset-2 hover:text-white hover:underline">
            ← Your scans
          </Link>
        }
        title={<span className="block truncate font-mono" title={scan.target.label}>{scan.target.label}</span>}
        titleClassName="text-[clamp(1.5rem,3vw,2.25rem)]! tracking-[-0.02em]!"
        lead={
          <p className="text-[15px]">
            {KIND[scan.target.kind] ?? scan.target.kind} · {scan.mode} · {scan.profile} profile · {formatDate(scan.createdAt)}
            {scan.durationMs != null && ` · ${(scan.durationMs / 1000).toFixed(1)}s`}
            {stats.language && ` · ${stats.language}`}
            {stats.manifestFormat && ` · ${stats.manifestFormat}`}
          </p>
        }
        actions={
          <>
            <a className="btn-on-dark-outline" href={`/api/scans/${scan.id}/export?format=md`} download>
              Export Markdown
            </a>
            <a className="btn-on-dark-outline" href={`/api/scans/${scan.id}/export?format=json`} download>
              Export JSON
            </a>
            <Link className="btn-on-dark" href="/scan">
              New scan
            </Link>
          </>
        }
      >
        {!failed && (
          <dl className="grid grid-cols-2 gap-x-6 gap-y-5 sm:grid-cols-4" aria-label="Scan summary">
            <HeroStat
              label="Risk score"
              value={
                <>
                  {scan.riskScore ?? "–"}
                  <span className="text-base text-white/50">/100</span>
                </>
              }
              note={scan.riskGrade ?? "Ungraded"}
            />
            <HeroStat label="Findings" value={scan.findings.length} />
            <HeroStat label="Critical" value={count.critical} tone={count.critical ? "text-[#ff8a83]" : undefined} />
            <HeroStat label="High" value={count.high} tone={count.high ? "text-[#ffab7a]" : undefined} />
          </dl>
        )}
      </PageHero>

      {scan.status === "failed" ? (
        <div role="alert" className="panel border-l-4 border-l-sev-critical p-5">
          <p className="font-semibold">Scan failed</p>
          <p className="mt-1 text-sm text-ink-2">{scan.error}</p>
        </div>
      ) : (
        <>
          {scan.summary && <p className="max-w-[75ch] text-[17px] leading-relaxed text-ink-2">{scan.summary}</p>}
          <FixFirst findings={scan.findings} />
          <RiskOverview score={scan.riskScore} grade={scan.riskGrade} findings={scan.findings} />

          <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_360px]">
            <FindingsExplorer findings={scan.findings} />
            <div className="space-y-6">
              <Checklist scanId={scan.id} items={scan.checklist} />
              <AiSummaryPanel scanId={scan.id} initial={scan.aiSummary} enabled={provider.enabled} />
              {stats.collect && (
                <details className="panel text-sm">
                  <summary className="cursor-pointer px-4 py-3 font-semibold">Collection log</summary>
                  <div className="space-y-2 border-t border-rule px-4 py-3 font-mono text-[12px] text-ink-2">
                    <p>rules run: {stats.rulesRun}</p>
                    {(["fetched", "truncated", "skipped", "errors"] as const).map((k) =>
                      stats.collect?.[k]?.length ? (
                        <div key={k}>
                          <p className="label">{k}</p>
                          <ul>
                            {stats.collect[k]!.map((u) => (
                              <li key={u} className="break-all">
                                {u}
                              </li>
                            ))}
                          </ul>
                        </div>
                      ) : null,
                    )}
                  </div>
                </details>
              )}
            </div>
          </div>
        </>
      )}

      <section aria-labelledby="del-h" className="panel max-w-2xl space-y-3 p-5">
        <div>
          <h2 id="del-h" className="text-base font-semibold">
            Delete this report
          </h2>
          <p className="mt-1 text-sm text-ink-2">
            This report is deleted automatically on {formatDate(new Date(new Date(scan.createdAt).getTime() + scanRetentionDays() * 86_400_000).toISOString())}. Delete it now
            if you no longer need it. Exported files you downloaded are not affected.
          </p>
        </div>
        <ActionButton
          action={deleteMyScan}
          fields={{ scanId: scan.id }}
          label="Delete report"
          pendingLabel="Deleting…"
          tone="danger"
          confirm={{ prompt: "This permanently deletes the report, its findings and its checklist.", confirmLabel: "Delete permanently" }}
        />
      </section>
    </div>
  );
}

function ScanSkeleton() {
  return (
    <div role="status" className="space-y-6" aria-busy="true">
      <span className="sr-only">Loading scan</span>
      <div className="h-12 w-1/2 animate-pulse bg-sunken" />
      <div className="panel h-40 animate-pulse bg-sunken/50" />
      <div className="panel h-72 animate-pulse bg-sunken/50" />
    </div>
  );
}
