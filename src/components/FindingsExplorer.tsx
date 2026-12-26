"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import type { Finding, Severity } from "@/lib/scanner/types";
import { SEVERITIES } from "@/lib/scanner/types";
import { OWASP_BY_CODE } from "@/lib/scanner/owasp";

const MODULE_LABEL: Record<string, string> = {
  "http-surface": "HTTP surface scan",
  "static-config": "Config and manifest scan",
  "ai-behavior": "Authorised behaviour checks",
  code: "Code scan",
};
import { CopyButton } from "./CopyButton";
import { OwaspTag, SEVERITY_STYLE, SeverityBadge } from "./ui";

export function FindingsExplorer({ findings }: { findings: Finding[] }) {
  const [severities, setSeverities] = useState<Set<Severity>>(new Set(SEVERITIES));
  const [owasp, setOwasp] = useState("all");
  const [query, setQuery] = useState("");
  const [openId, setOpenId] = useState<string | null>(null);

  const codes = useMemo(() => [...new Set(findings.map((f) => f.owaspCode))].sort(), [findings]);
  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    return findings.filter(
      (f) =>
        severities.has(f.severity) &&
        (owasp === "all" || f.owaspCode === owasp) &&
        (!q || `${f.title} ${f.ruleId} ${f.affectedLocation} ${f.evidence}`.toLowerCase().includes(q)),
    );
  }, [findings, severities, owasp, query]);
  const open = findings.find((f) => f.id === openId) ?? null;

  const toggle = (s: Severity) =>
    setSeverities((prev) => {
      const next = new Set(prev);
      if (next.has(s)) next.delete(s);
      else next.add(s);
      return next.size ? next : new Set(SEVERITIES);
    });

  return (
    <section aria-labelledby="findings-heading" className="space-y-3">
      {/* Filter changes are silent to screen readers unless the result count is announced. */}
      <p role="status" className="sr-only">
        {visible.length === findings.length ? "" : `Showing ${visible.length} of ${findings.length} findings`}
      </p>
      <div className="flex flex-wrap items-end justify-between gap-3">
        <h2 id="findings-heading" className="text-base font-semibold">
          Findings <span className="font-mono text-sm font-normal text-muted">{visible.length === findings.length ? findings.length : `${visible.length} of ${findings.length}`}</span>
        </h2>
        <div className="flex flex-wrap items-center gap-2">
          <div role="group" aria-label="Filter by severity" className="flex">
            {SEVERITIES.map((s) => {
              const on = severities.has(s);
              return (
                <button
                  key={s}
                  type="button"
                  aria-pressed={on}
                  onClick={() => toggle(s)}
                  className={`-ml-px h-8 cursor-pointer border px-2.5 font-mono text-[11px] font-semibold uppercase first:ml-0 first:rounded-l-md last:rounded-r-md ${on ? `border-rule-strong bg-panel ${SEVERITY_STYLE[s].fg}` : "border-rule bg-paper text-muted line-through"}`}
                >
                  {SEVERITY_STYLE[s].label}
                </button>
              );
            })}
          </div>
          <label className="sr-only" htmlFor="owasp-filter">
            OWASP category
          </label>
          <select id="owasp-filter" value={owasp} onChange={(e) => setOwasp(e.target.value)} className="field h-8 w-auto py-0 text-xs">
            <option value="all">All categories</option>
            {codes.map((c) => (
              <option key={c} value={c}>
                {c} {OWASP_BY_CODE[c]?.name}
              </option>
            ))}
          </select>
          <label className="sr-only" htmlFor="finding-search">
            Search findings
          </label>
          <input id="finding-search" type="search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search…" className="field h-8 w-44 text-xs" />
        </div>
      </div>

      {findings.length === 0 ? (
        <p className="panel px-4 py-6 text-sm text-muted">No findings from the enabled rules.</p>
      ) : (
        <div className="panel overflow-x-auto">
          <table className="w-full min-w-[720px] text-sm">
            <thead>
              <tr className="border-b border-rule text-left">
                <th className="label w-28 px-4 py-2.5 font-medium">Severity</th>
                <th className="label px-4 py-2.5 font-medium">Finding</th>
                <th className="label w-20 px-4 py-2.5 font-medium">OWASP</th>
                <th className="label px-4 py-2.5 font-medium">Location</th>
                <th className="label w-24 px-4 py-2.5 font-medium">Confidence</th>
              </tr>
            </thead>
            <tbody>
              {visible.map((f) => (
                <tr key={f.id} className="border-b border-rule last:border-0 hover:bg-paper">
                  <td className="px-4 py-2.5 align-top">
                    <SeverityBadge severity={f.severity} />
                  </td>
                  <td className="px-4 py-2.5 align-top">
                    <button type="button" onClick={() => setOpenId(f.id)} className="text-left font-medium text-ink underline-offset-2 hover:underline" aria-haspopup="dialog">
                      {f.title}
                    </button>
                    <p className="mt-0.5 max-w-[60ch] truncate font-mono text-[12px] text-muted" title={f.evidence}>
                      {f.evidence}
                    </p>
                  </td>
                  <td className="px-4 py-2.5 align-top">
                    <OwaspTag code={f.owaspCode} />
                  </td>
                  <td className="max-w-[260px] px-4 py-2.5 align-top">
                    <span className="block truncate font-mono text-[12px] text-ink-2" title={f.affectedLocation}>
                      {f.affectedLocation}
                    </span>
                  </td>
                  <td className="px-4 py-2.5 align-top font-mono text-[12px] text-ink-2">{f.confidence}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {visible.length === 0 && <p className="px-4 py-6 text-sm text-muted">No findings match the filters.</p>}
        </div>
      )}

      {open && <FindingDrawer finding={open} onClose={() => setOpenId(null)} />}
    </section>
  );
}

function FindingDrawer({ finding: f, onClose }: { finding: Finding; onClose: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    const opener = document.activeElement as HTMLElement | null;
    d.showModal();
    return () => {
      d.close();
      opener?.focus();
    };
  }, [f.id]);

  const cat = OWASP_BY_CODE[f.owaspCode];
  return (
    <dialog
      ref={ref}
      aria-labelledby="drawer-title"
      onClose={onClose}
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-y-0 right-0 left-auto m-0 h-dvh max-h-none w-full max-w-[680px] border-l border-ink bg-panel p-0 text-ink backdrop:bg-ink/40"
    >
      <div className="flex h-full flex-col">
        <header className="flex items-start justify-between gap-4 border-b border-rule px-6 py-4">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={f.severity} />
              <OwaspTag code={f.owaspCode} />
              <span className="font-mono text-[11px] text-muted">{f.ruleId}</span>
            </div>
            <h3 id="drawer-title" className="text-lg leading-snug font-semibold">
              {f.title}
            </h3>
          </div>
          <button type="button" onClick={onClose} className="btn-ghost h-8 px-2" aria-label="Close finding details">
            ✕
          </button>
        </header>

        <div className="flex-1 space-y-6 overflow-y-auto px-6 py-5 text-sm">
          <dl className="grid grid-cols-[110px_1fr] gap-x-4 gap-y-2">
            <dt className="label pt-0.5">Location</dt>
            <dd className="font-mono text-[12px] break-all">{f.affectedLocation}</dd>
            <dt className="label pt-0.5">Confidence</dt>
            <dd>{f.confidence}</dd>
            <dt className="label pt-0.5">Category</dt>
            <dd>
              {cat ? (
                <a href={cat.url} target="_blank" rel="noreferrer noopener" className="text-accent underline underline-offset-2">
                  {cat.code} {cat.name}
                </a>
              ) : (
                f.owaspCode
              )}
            </dd>
            {f.cwe && (
              <>
                <dt className="label pt-0.5">Weakness</dt>
                <dd>
                  <a href={`https://cwe.mitre.org/data/definitions/${f.cwe.replace("CWE-", "")}.html`} target="_blank" rel="noreferrer noopener" className="text-accent underline underline-offset-2">
                    {f.cwe}
                  </a>
                </dd>
              </>
            )}
            <dt className="label pt-0.5">Found by</dt>
            <dd>{MODULE_LABEL[f.module] ?? f.module}</dd>
          </dl>

          <div>
            <p className="label mb-1.5">Evidence (redacted)</p>
            <pre className="overflow-x-auto border border-rule bg-paper p-3 font-mono text-[12px] leading-relaxed whitespace-pre-wrap">{f.evidence}</pre>
          </div>

          <div>
            <p className="label mb-1.5">Business impact</p>
            <p className="leading-relaxed text-ink-2">{f.businessImpact}</p>
          </div>

          <div>
            <p className="label mb-1.5">How to fix</p>
            <ol className="list-decimal space-y-1.5 pl-5 leading-relaxed text-ink-2 marker:font-mono marker:text-muted">
              {f.stepByStepFix.map((s) => (
                <li key={s}>{s}</li>
              ))}
            </ol>
          </div>

          <div>
            <div className="mb-1.5 flex items-center justify-between">
              <p className="label">Patch · {f.patch.language}</p>
              <CopyButton text={f.patch.code} label="Copy patch" />
            </div>
            <pre className="overflow-x-auto bg-ink p-4 font-mono text-[12px] leading-relaxed text-[#e8e8e3]">
              <code>{f.patch.code}</code>
            </pre>
          </div>

          {f.references.length > 0 && (
            <div>
              <p className="label mb-1.5">References</p>
              <ul className="space-y-1">
                {f.references.map((r) => (
                  <li key={r}>
                    <a href={r} target="_blank" rel="noreferrer noopener" className="font-mono text-[12px] break-all text-accent underline underline-offset-2">
                      {r}
                    </a>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </div>
    </dialog>
  );
}
