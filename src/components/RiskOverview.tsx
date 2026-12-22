import type { Finding } from "@/lib/scanner/types";
import { SEVERITIES } from "@/lib/scanner/types";
import { OWASP_CATEGORIES } from "@/lib/scanner/owasp";
import { GradeText, SEVERITY_STYLE } from "./ui";

export function RiskOverview({ score, grade, findings }: { score: number | null; grade: string | null; findings: Finding[] }) {
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, findings.filter((f) => f.severity === s).length])) as Record<(typeof SEVERITIES)[number], number>;
  const total = findings.length || 1;
  const byCat = OWASP_CATEGORIES.map((c) => ({ ...c, n: findings.filter((f) => f.owaspCode === c.code && f.severity !== "info").length })).filter((c) => c.n > 0);
  const maxCat = Math.max(1, ...byCat.map((c) => c.n));

  return (
    <section aria-label="Risk overview" className="panel grid divide-rule md:grid-cols-[220px_1fr_1fr] md:divide-x">
      <div className="p-5">
        <p className="label">Risk score</p>
        <p className="mt-2 flex items-baseline gap-1.5 font-mono">
          <span className="text-[44px] leading-none font-semibold tabular-nums">{score ?? "–"}</span>
          <span className="text-sm text-muted">/100</span>
        </p>
        <p className="mt-2 text-sm font-semibold">
          <GradeText grade={grade} />
        </p>
        <div className="mt-3 h-1.5 w-full bg-sunken" role="meter" aria-valuemin={0} aria-valuemax={100} aria-valuenow={score ?? 0} aria-valuetext={score == null ? "Not scored" : `${score} out of 100, ${grade ?? "ungraded"}`} aria-label="Risk score">
          <div className="h-full bg-ink" style={{ width: `${score ?? 0}%` }} />
        </div>
      </div>

      <div className="border-t border-rule p-5 md:border-t-0">
        <p className="label">Severity breakdown</p>
        <div className="mt-3 flex h-2.5 w-full overflow-hidden bg-sunken" aria-hidden="true">
          {SEVERITIES.map((s) => (counts[s] ? <div key={s} className={SEVERITY_STYLE[s].bar} style={{ width: `${(counts[s] / total) * 100}%` }} /> : null))}
        </div>
        <dl className="mt-3 grid grid-cols-5 gap-2">
          {SEVERITIES.map((s) => (
            <div key={s}>
              <dt className={`font-mono text-[11px] font-semibold uppercase ${SEVERITY_STYLE[s].fg}`}>{SEVERITY_STYLE[s].label}</dt>
              <dd className="font-mono text-xl font-semibold tabular-nums">{counts[s]}</dd>
            </div>
          ))}
        </dl>
      </div>

      <div className="border-t border-rule p-5 md:border-t-0">
        <p className="label">OWASP LLM exposure</p>
        {byCat.length === 0 ? (
          <p className="mt-3 text-sm text-muted">No non-informational findings.</p>
        ) : (
          <ul className="mt-3 space-y-2">
            {byCat.map((c) => (
              <li key={c.code} className="grid grid-cols-[48px_1fr_20px] items-center gap-x-2 text-xs">
                <span className="font-mono font-semibold">{c.code}</span>
                <span className="min-w-0">
                  <span className="block truncate text-ink-2">{c.name}</span>
                  <span className="mt-1 block h-1 bg-sunken" aria-hidden="true">
                    <span className="block h-full bg-ink-2" style={{ width: `${(c.n / maxCat) * 100}%` }} />
                  </span>
                </span>
                <span className="text-right font-mono tabular-nums">{c.n}</span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </section>
  );
}
