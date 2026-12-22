import type { Metadata } from "next";
import Link from "next/link";
import { Suspense } from "react";
import { HeroStat, PageHero } from "@/components/PageHero";
import { RecentScans, RecentScansSkeleton } from "@/components/RecentScans";
import { ScanLauncher } from "@/components/ScanLauncher";
import { requireUser } from "@/lib/auth/session";
import { getUserScanStats } from "@/lib/scans/repository";

export const metadata: Metadata = { title: "New scan" };

const GRADE_ON_DARK: Record<string, string> = {
  Critical: "text-[#ff8a83]",
  High: "text-[#ffab7a]",
  Elevated: "text-[#f3c969]",
  Low: "text-beam",
  Minimal: "text-[#7fd6a0]",
};

export default async function ScanPage() {
  // Signed-out visitors (e.g. from "Try a scan") get the sign-in modal and come back here.
  const user = await requireUser("/scan");
  const stats = await getUserScanStats(user.id);
  const latest = stats.latest;

  return (
    <div className="space-y-14">
      <PageHero
        overlap
        title="Scan an AI application"
        lead="Check a website, a piece of code or an agent config against the OWASP Top 10 for LLM Applications. Every finding comes with the evidence, why it matters and a fix you can copy."
      >
        {stats.scans > 0 && (
          <dl className="grid max-w-3xl grid-cols-2 gap-x-6 gap-y-5 sm:grid-cols-3">
            <HeroStat label="Scans you have run" value={stats.scans} />
            {latest && (
              <HeroStat
                label="Latest risk score"
                value={
                  <>
                    {latest.riskScore ?? "–"}
                    <span className="text-base text-white/50">/100</span>
                  </>
                }
                note={
                  <Link href={`/scans/${latest.id}`} className="underline-offset-2 hover:text-white hover:underline">
                    <span className={GRADE_ON_DARK[latest.riskGrade ?? ""] ?? ""}>{latest.riskGrade ?? "Ungraded"}</span>, see the results
                  </Link>
                }
              />
            )}
            {latest && (
              <HeroStat
                label="Fixes left on that scan"
                value={latest.fixesOpen}
                tone={latest.urgentOpen > 0 ? "text-[#ff8a83]" : undefined}
                note={
                  latest.fixesOpen === 0
                    ? "All done. Scan again to confirm."
                    : latest.urgentOpen > 0
                      ? `${latest.urgentOpen} urgent (P0 or P1)`
                      : `${latest.fixesDone} done so far`
                }
              />
            )}
          </dl>
        )}
      </PageHero>

      <section className="relative -mt-28 grid gap-6 lg:grid-cols-[minmax(0,1fr)_300px]" aria-label="New scan">
        <div className="min-w-0 self-start shadow-[0_40px_80px_-50px_rgb(16_18_20/0.6)]">
          <ScanLauncher />
        </div>
        <aside className="space-y-4 text-sm">
          <div className="panel p-5">
            <h2 className="text-[15px] font-semibold tracking-tight">What runs</h2>
            <ul className="mt-2.5 space-y-2 leading-relaxed text-ink-2">
              <li>Fixed rules check headers, code structure, patterns and configs. The same input always gives the same result.</li>
              <li>No AI model decides what counts as a finding.</li>
              <li>An optional AI threat summary is available on the results page.</li>
            </ul>
          </div>
          <div className="panel p-5">
            <h2 className="text-[15px] font-semibold tracking-tight">Safety</h2>
            <ul className="mt-2.5 space-y-2 leading-relaxed text-ink-2">
              <li>Website scans only reach public addresses, with size and time limits.</li>
              <li>Secrets are hidden before anything is stored or logged.</li>
              <li>Active checks need proof that you own the site, and your consent.</li>
            </ul>
          </div>
        </aside>
      </section>

      <section aria-labelledby="recent-heading" className="space-y-4">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 id="recent-heading" className="text-[clamp(1.4rem,2.2vw,1.75rem)] leading-tight font-semibold tracking-[-0.02em]">
            Your recent scans
          </h2>
          <p className="text-sm text-muted">Only you can see these.</p>
        </div>
        <Suspense fallback={<RecentScansSkeleton />}>
          <RecentScans userId={user.id} />
        </Suspense>
      </section>
    </div>
  );
}
