"use client";

import { useState } from "react";
import type { ThreatSummary } from "@/lib/llm/provider";

export function AiSummaryPanel({ scanId, initial, enabled }: { scanId: string; initial: ThreatSummary | null; enabled: boolean }) {
  const [summary, setSummary] = useState(initial);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [announced, setAnnounced] = useState(false);

  async function generate() {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch(`/api/scans/${scanId}/summary`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
      const data = await res.json();
      if (!res.ok) setError(data?.error?.message ?? "Failed");
      else {
        setSummary(data.summary);
        setAnnounced(true);
      }
    } catch {
      setError("Network error");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby="ai-heading" aria-busy={busy} className="panel">
      {/* Announce completion briefly instead of reading the whole summary aloud. */}
      <p role="status" className="sr-only">
        {busy ? "Generating threat summary" : announced ? "Threat summary ready" : ""}
      </p>
      <header className="flex items-center justify-between gap-3 border-b border-rule px-4 py-3">
        <h2 id="ai-heading" className="text-sm font-semibold">
          Threat summary <span className="font-normal text-muted">(AI-assisted)</span>
        </h2>
        {enabled && (
          <button type="button" className="btn-secondary h-7 px-2 text-xs" onClick={generate} disabled={busy}>
            {busy ? "Generating…" : summary ? "Regenerate" : "Generate"}
          </button>
        )}
      </header>
      <div className="space-y-3 px-4 py-3 text-sm leading-relaxed">
        {summary ? (
          <>
            <p>{summary.executiveSummary}</p>
            <div>
              <p className="label mb-1">Likely attack path</p>
              <p className="text-ink-2">{summary.attackNarrative}</p>
            </div>
            <div>
              <p className="label mb-1">Priorities</p>
              <ol className="list-decimal space-y-1 pl-5 text-ink-2 marker:font-mono marker:text-muted">
                {summary.prioritizedActions.map((a) => (
                  <li key={a}>{a}</li>
                ))}
              </ol>
            </div>
            <p className="text-xs text-muted">Generated from redacted findings only. Verify before acting.</p>
          </>
        ) : enabled ? (
          <p className="text-muted">Generate a narrative of how these findings combine, from redacted evidence only.</p>
        ) : (
          <p className="text-muted">
            Not configured. Set <code className="font-mono text-ink">LLM_PROVIDER=anthropic</code> to enable. Findings and fixes do not depend on it.
          </p>
        )}
        {error && (
          <p role="alert" className="text-sev-critical">
            {error}
          </p>
        )}
      </div>
    </section>
  );
}
