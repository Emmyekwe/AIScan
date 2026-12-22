import type { Metadata } from "next";
import { PageHero } from "@/components/PageHero";
import { RuleTable } from "@/components/RuleTable";
import { OWASP_CATEGORIES } from "@/lib/scanner/owasp";
import { RULE_CATALOG } from "@/lib/scanner/rules";

export const metadata: Metadata = { title: "Rule catalog" };

const AUTOMATION_LABEL = { automated: "Automated", partial: "Partial", manual: "Manual review" } as const;

export default function RulesPage() {
  // Patches are large and only needed on the results page.
  const rules = RULE_CATALOG.map((r) => ({ ...r, patch: { language: r.patch.language, code: "" } }));
  return (
    <div className="space-y-10">
      <PageHero
        title="Rule catalog"
        lead={`${RULE_CATALOG.length} fixed rules, mapped to the OWASP Top 10 for LLM Applications (2025), plus web controls that make model-output bugs exploitable.`}
      />

      <section aria-labelledby="owasp-heading" className="space-y-3">
        <h2 id="owasp-heading" className="text-[clamp(1.4rem,2.2vw,1.75rem)] leading-tight font-semibold tracking-[-0.02em]">
          OWASP coverage
        </h2>
        <div className="panel overflow-x-auto">
          <table className="w-full min-w-[720px] text-sm">
            <thead>
              <tr className="border-b border-rule text-left">
                <th className="label w-20 px-4 py-2.5 font-medium">Code</th>
                <th className="label px-4 py-2.5 font-medium">Category</th>
                <th className="label w-20 px-4 py-2.5 text-right font-medium">Rules</th>
                <th className="label w-36 px-4 py-2.5 font-medium">Detection</th>
              </tr>
            </thead>
            <tbody>
              {OWASP_CATEGORIES.map((c) => {
                const n = RULE_CATALOG.filter((r) => r.owaspCode === c.code).length;
                return (
                  <tr key={c.code} className="border-b border-rule align-top last:border-0">
                    <td className="px-4 py-3 font-mono font-semibold">{c.code}</td>
                    <td className="px-4 py-3">
                      <a href={c.url} target="_blank" rel="noreferrer noopener" className="font-medium underline-offset-2 hover:underline">
                        {c.name}
                      </a>
                      <p className="mt-1 max-w-2xl text-[13px] leading-relaxed text-ink-2">{c.summary}</p>
                    </td>
                    <td className="px-4 py-3 text-right font-mono tabular-nums">{n}</td>
                    <td className={`px-4 py-3 text-[13px] ${c.automation === "manual" ? "text-sev-medium" : "text-ink-2"}`}>{AUTOMATION_LABEL[c.automation]}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      <section aria-labelledby="rules-heading" className="space-y-3">
        <h2 id="rules-heading" className="text-[clamp(1.4rem,2.2vw,1.75rem)] leading-tight font-semibold tracking-[-0.02em]">
          Rules
        </h2>
        <RuleTable rules={rules} codes={OWASP_CATEGORIES.map(({ code, name }) => ({ code, name }))} />
      </section>
    </div>
  );
}
