"use client";

import { useMemo, useState } from "react";
import type { RuleMeta } from "@/lib/scanner/types";
import { OwaspTag, SeverityBadge } from "./ui";

const KIND_LABEL = { url: "URL", code: "Code", manifest: "Config / manifest" } as const;

export function RuleTable({ rules, codes }: { rules: RuleMeta[]; codes: Array<{ code: string; name: string }> }) {
  const [code, setCode] = useState("all");
  const [q, setQ] = useState("");
  const visible = useMemo(() => {
    const query = q.trim().toLowerCase();
    return rules.filter((r) => (code === "all" || r.owaspCode === code) && (!query || `${r.id} ${r.title} ${r.description}`.toLowerCase().includes(query)));
  }, [rules, code, q]);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <label htmlFor="rule-cat" className="sr-only">
          OWASP category
        </label>
        <select id="rule-cat" value={code} onChange={(e) => setCode(e.target.value)} className="field h-8 w-auto py-0 text-xs">
          <option value="all">All categories</option>
          {codes.map((c) => (
            <option key={c.code} value={c.code}>
              {c.code} {c.name}
            </option>
          ))}
        </select>
        <label htmlFor="rule-q" className="sr-only">
          Search rules
        </label>
        <input id="rule-q" type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search rules…" className="field h-8 w-56 text-xs" />
        <span className="font-mono text-xs text-muted">
          {visible.length} of {rules.length}
        </span>
      </div>
      <div className="panel overflow-x-auto">
        <table className="w-full min-w-[860px] text-sm">
          <thead>
            <tr className="border-b border-rule text-left">
              <th className="label px-4 py-2.5 font-medium">Rule</th>
              <th className="label px-4 py-2.5 font-medium">OWASP</th>
              <th className="label px-4 py-2.5 font-medium">Default severity</th>
              <th className="label px-4 py-2.5 font-medium">Applies to</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((r) => (
              <tr key={r.id} className="border-b border-rule align-top last:border-0">
                <td className="px-4 py-3">
                  <p className="font-medium">{r.title}</p>
                  <p className="mt-0.5 font-mono text-[11px] text-muted">{r.id}</p>
                  <p className="mt-1.5 max-w-2xl text-[13px] leading-relaxed text-ink-2">{r.description}</p>
                </td>
                <td className="px-4 py-3">
                  <OwaspTag code={r.owaspCode} />
                </td>
                <td className="px-4 py-3">
                  <SeverityBadge severity={r.severity} />
                </td>
                <td className="px-4 py-3 text-[13px] whitespace-nowrap text-ink-2">
                  {r.appliesTo.map((k) => KIND_LABEL[k]).join(", ")}
                  {r.activeOnly && <span className="mt-0.5 block font-mono text-[11px] text-muted">active only</span>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
