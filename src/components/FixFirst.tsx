import type { Finding, Severity } from "@/lib/scanner/types";
import { CopyButton } from "./CopyButton";
import { OwaspTag, SeverityBadge } from "./ui";

const RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

/**
 * The few issues to fix first, with the fix spelled out on the page rather
 * than behind a click: the most severe, one per rule (the same mistake found
 * twice needs one fix), informational findings left out.
 */
export function pickFixFirst(findings: Finding[], limit = 3) {
  const counts = new Map<string, number>();
  for (const f of findings) counts.set(f.ruleId, (counts.get(f.ruleId) ?? 0) + 1);
  const firstPerRule = new Map<string, Finding>();
  for (const f of [...findings].sort((a, b) => RANK[a.severity] - RANK[b.severity])) {
    if (f.severity !== "info" && !firstPerRule.has(f.ruleId)) firstPerRule.set(f.ruleId, f);
  }
  return [...firstPerRule.values()].slice(0, limit).map((f) => ({ finding: f, times: counts.get(f.ruleId) ?? 1 }));
}

export function FixFirst({ findings }: { findings: Finding[] }) {
  const picks = pickFixFirst(findings);
  if (picks.length === 0) {
    return (
      <section aria-labelledby="fixfirst-h" className="panel border-l-4 border-l-ok p-5 sm:p-6">
        <h2 id="fixfirst-h" className="text-[clamp(1.3rem,2vw,1.6rem)] leading-tight font-semibold tracking-[-0.02em]">
          Nothing to fix
        </h2>
        <p className="mt-2 text-[15px] text-ink-2">The enabled rules found no issues above informational. Scan again after your next change.</p>
      </section>
    );
  }

  return (
    <section aria-labelledby="fixfirst-h" className="space-y-4">
      <div>
        <h2 id="fixfirst-h" className="text-[clamp(1.4rem,2.2vw,1.75rem)] leading-tight font-semibold tracking-[-0.02em]">
          Fix these first
        </h2>
        <p className="mt-1.5 max-w-[68ch] text-[15px] leading-relaxed text-ink-2">
          The most serious {picks.length === 1 ? "issue" : `${picks.length} issues`} in this scan, with the steps to fix {picks.length === 1 ? "it" : "them"}.
          Every finding is listed further down, and the checklist tracks your progress.
        </p>
      </div>
      <ol className="grid gap-4 lg:grid-cols-3">
        {picks.map(({ finding: f, times }, i) => (
          <li key={f.id} className="panel flex min-w-0 flex-col">
            <div className="border-b border-rule p-5">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-[13px] text-muted" aria-hidden="true">
                  {i + 1}
                </span>
                <SeverityBadge severity={f.severity} />
                <OwaspTag code={f.owaspCode} />
                {times > 1 && <span className="text-xs text-muted">found {times} times</span>}
              </div>
              <h3 className="mt-3 text-[17px] leading-snug font-semibold tracking-tight">{f.title}</h3>
              <p className="mt-1 truncate font-mono text-[12px] text-muted" title={f.affectedLocation}>
                {f.affectedLocation}
              </p>
              <p className="mt-3 text-sm leading-relaxed text-ink-2">{f.businessImpact}</p>
            </div>
            <div className="flex flex-1 flex-col p-5">
              <p className="text-sm font-medium">How to fix it</p>
              <ol className="mt-2 list-decimal space-y-1.5 pl-5 text-sm leading-relaxed text-ink-2 marker:font-mono marker:text-muted">
                {f.stepByStepFix.map((s) => (
                  <li key={s}>{s}</li>
                ))}
              </ol>
              {f.patch.code && (
                <details className="group mt-4 border-t border-rule pt-3">
                  <summary className="flex cursor-pointer list-none items-center justify-between gap-2 text-sm font-medium [&::-webkit-details-marker]:hidden">
                    <span>
                      Example patch <span className="font-mono text-[12px] font-normal text-muted">{f.patch.language}</span>
                    </span>
                    <span aria-hidden="true" className="text-muted transition-transform group-open:rotate-90">
                      ›
                    </span>
                  </summary>
                  <div className="mt-2 flex justify-end">
                    <CopyButton text={f.patch.code} label="Copy patch" />
                  </div>
                  <pre className="mt-2 max-h-72 overflow-auto rounded-md bg-ink p-3 font-mono text-[12px] leading-relaxed text-[#e8e8e3]">
                    <code>{f.patch.code}</code>
                  </pre>
                </details>
              )}
            </div>
          </li>
        ))}
      </ol>
    </section>
  );
}
