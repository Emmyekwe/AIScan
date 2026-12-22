"use client";

import { useRouter } from "next/navigation";
import { useId, useRef, useState, useTransition } from "react";
import { VerifyPanel } from "./VerifyPanel";

type Tab = "url" | "code" | "manifest";
const MAX_BYTES = 256 * 1024;

const TABS: Array<{ id: Tab; label: string; hint: string }> = [
  { id: "url", label: "Website / endpoint", hint: "Headers, client bundles, exposed keys, AI surface" },
  { id: "code", label: "Code snippet", hint: "Prompt injection, output handling, agency, secrets" },
  { id: "manifest", label: "Config / manifest", hint: "MCP configs, tool lists, OpenAPI specs" },
];

const PROFILES = [
  { id: "quick", label: "Quick" },
  { id: "standard", label: "Standard" },
  { id: "deep", label: "Deep" },
];

export function ScanLauncher() {
  const router = useRouter();
  const [tab, setTab] = useState<Tab>("url");
  const [url, setUrl] = useState("");
  const [mode, setMode] = useState<"passive" | "active">("passive");
  const [consent, setConsent] = useState(false);
  const [profile, setProfile] = useState("standard");
  const [content, setContent] = useState<Record<"code" | "manifest", string>>({ code: "", manifest: "" });
  const [filename, setFilename] = useState<Record<"code" | "manifest", string>>({ code: "", manifest: "" });
  const [error, setError] = useState<string | null>(null);
  const [pending, startTransition] = useTransition();
  const [submitting, setSubmitting] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);
  const ids = {
    url: useId(),
    urlHint: useId(),
    profile: useId(),
    content: useId(),
    contentHint: useId(),
    size: useId(),
    examples: useId(),
    consentHint: useId(),
    file: useId(),
    filename: useId(),
    err: useId(),
  };

  const busy = submitting || pending;
  const needsConsent = tab === "url" && mode === "active" && !consent;
  const bytes = tab === "url" ? 0 : new TextEncoder().encode(content[tab]).length;

  async function onFile(file: File | undefined) {
    if (!file || tab === "url") return;
    if (file.size > MAX_BYTES) {
      setError(`File is ${(file.size / 1024).toFixed(0)} KB; the limit is ${MAX_BYTES / 1024} KB.`);
      return;
    }
    const text = await file.text();
    setContent((c) => ({ ...c, [tab]: text }));
    setFilename((f) => ({ ...f, [tab]: file.name }));
    setError(null);
  }

  function selectTab(next: Tab) {
    setTab(next);
    setError(null);
  }

  function onTabKeyDown(e: React.KeyboardEvent<HTMLDivElement>) {
    const i = TABS.findIndex((t) => t.id === tab);
    const target =
      e.key === "ArrowRight" || e.key === "ArrowDown"
        ? TABS[(i + 1) % TABS.length]
        : e.key === "ArrowLeft" || e.key === "ArrowUp"
          ? TABS[(i - 1 + TABS.length) % TABS.length]
          : e.key === "Home"
            ? TABS[0]
            : e.key === "End"
              ? TABS[TABS.length - 1]
              : null;
    if (!target) return;
    e.preventDefault();
    selectTab(target.id);
    document.getElementById(`tab-${target.id}`)?.focus();
  }

  // Samples are only needed after a click, so keep them out of the initial client bundle.
  async function loadSample(kind: "ts" | "py" | "mcp" | "openapi") {
    const { SAMPLE_CODE_PY, SAMPLE_CODE_TS, SAMPLE_MCP, SAMPLE_OPENAPI } = await import("@/lib/samples");
    if (kind === "ts") {
      setContent((c) => ({ ...c, code: SAMPLE_CODE_TS }));
      setFilename((f) => ({ ...f, code: "app/api/chat/route.ts" }));
    } else if (kind === "py") {
      setContent((c) => ({ ...c, code: SAMPLE_CODE_PY }));
      setFilename((f) => ({ ...f, code: "app.py" }));
    } else if (kind === "mcp") {
      setContent((c) => ({ ...c, manifest: SAMPLE_MCP }));
      setFilename((f) => ({ ...f, manifest: "mcp.json" }));
    } else {
      setContent((c) => ({ ...c, manifest: SAMPLE_OPENAPI }));
      setFilename((f) => ({ ...f, manifest: "openapi.yaml" }));
    }
    setError(null);
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    const body =
      tab === "url"
        ? { kind: "url", url, mode, consent, profile }
        : { kind: tab, content: content[tab], filename: filename[tab] || undefined, profile };
    if (tab !== "url" && bytes > MAX_BYTES) {
      setError(`Content is ${(bytes / 1024).toFixed(0)} KB; the limit is ${MAX_BYTES / 1024} KB.`);
      return;
    }
    setSubmitting(true);
    try {
      const res = await fetch("/api/scans", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data?.error?.message ?? `Request failed (${res.status})`);
        return;
      }
      startTransition(() => router.push(`/scans/${data.id}`));
    } catch {
      setError("Network error. Is the server running?");
    } finally {
      setSubmitting(false);
    }
  }

  const host = (() => {
    try {
      return new URL(/^https?:\/\//i.test(url) ? url : `https://${url}`).hostname;
    } catch {
      return "";
    }
  })();

  return (
    <form onSubmit={submit} className="panel" aria-describedby={error ? ids.err : undefined}>
      <div role="tablist" aria-label="Scan target type" className="grid grid-cols-1 border-b border-rule sm:grid-cols-3" onKeyDown={onTabKeyDown}>
        {TABS.map((t) => {
          const selected = tab === t.id;
          return (
            <button
              key={t.id}
              type="button"
              role="tab"
              id={`tab-${t.id}`}
              aria-selected={selected}
              // Only the rendered panel exists, so only the selected tab references it.
              aria-controls={selected ? `panel-${t.id}` : undefined}
              // Roving tabindex (WAI-ARIA tabs pattern): Tab enters the tablist once; arrows move between tabs.
              tabIndex={selected ? 0 : -1}
              onClick={() => selectTab(t.id)}
              className={`relative border-rule px-4 py-3 text-left not-last:border-b sm:not-last:border-r sm:not-last:border-b-0 ${selected ? "bg-panel" : "bg-paper hover:bg-sunken"}`}
            >
              {selected && <span aria-hidden="true" className="absolute inset-x-0 top-0 h-0.5 bg-ink" />}
              <span className={`block text-sm font-semibold ${selected ? "text-ink" : "text-ink-2"}`}>{t.label}</span>
              <span className="mt-0.5 block text-xs text-muted">{t.hint}</span>
            </button>
          );
        })}
      </div>

      <div role="tabpanel" id={`panel-${tab}`} aria-labelledby={`tab-${tab}`} className="space-y-5 p-5">
        {tab === "url" ? (
          <>
            <div>
              <label htmlFor={ids.url} className="label mb-1.5 block">
                Target URL
              </label>
              <input
                id={ids.url}
                name="url"
                className="field font-mono"
                placeholder="https://app.example.com"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                autoComplete="off"
                spellCheck={false}
                required
                inputMode="url"
                aria-describedby={ids.urlHint}
              />
              <p id={ids.urlHint} className="mt-1.5 text-xs text-muted">Private, loopback and cloud-metadata addresses are refused after DNS resolution.</p>
            </div>

            <fieldset>
              <legend className="label mb-2">Mode</legend>
              <div className="grid gap-2 sm:grid-cols-2">
                {(
                  [
                    { id: "passive", title: "Passive", body: "GET the page, its same-site scripts and well-known AI documents. No requests to AI endpoints." },
                    { id: "active", title: "Active (verified owners)", body: "Adds a CORS preflight, a malformed request, one canary prompt and a short burst to discovered AI endpoints." },
                  ] as const
                ).map((m) => (
                  <label key={m.id} className={`flex cursor-pointer gap-3 border p-3 ${mode === m.id ? "border-ink bg-panel" : "border-rule bg-paper hover:border-rule-strong"}`}>
                    <input type="radio" name="mode" value={m.id} checked={mode === m.id} onChange={() => setMode(m.id)} className="mt-0.5 accent-ink" />
                    <span>
                      <span className="block text-sm font-semibold">{m.title}</span>
                      <span className="mt-0.5 block text-xs leading-relaxed text-muted">{m.body}</span>
                    </span>
                  </label>
                ))}
              </div>
            </fieldset>

            {mode === "active" && (
              <div className="space-y-4 border-l-2 border-ink pl-4">
                <VerifyPanel host={host} url={url} />
                <label className="flex items-start gap-2.5 text-sm">
                  <input type="checkbox" checked={consent} onChange={(e) => setConsent(e.target.checked)} className="mt-0.5 accent-ink" />
                  <span>I own this system or have written authorisation to test it, and I accept that active checks send real requests to its AI endpoints.</span>
                </label>
              </div>
            )}
          </>
        ) : (
          <>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span id={ids.examples} className="label">
                Load example
              </span>
              <div role="group" aria-labelledby={ids.examples} className="flex flex-wrap gap-1.5">
                {tab === "code" ? (
                  <>
                    <button type="button" className="btn-ghost h-7 border-rule px-2 text-xs" onClick={() => loadSample("ts")}>
                      Next.js route (TS)
                    </button>
                    <button type="button" className="btn-ghost h-7 border-rule px-2 text-xs" onClick={() => loadSample("py")}>
                      Flask handler (Python)
                    </button>
                  </>
                ) : (
                  <>
                    <button type="button" className="btn-ghost h-7 border-rule px-2 text-xs" onClick={() => loadSample("mcp")}>
                      MCP config
                    </button>
                    <button type="button" className="btn-ghost h-7 border-rule px-2 text-xs" onClick={() => loadSample("openapi")}>
                      OpenAPI spec
                    </button>
                  </>
                )}
              </div>
            </div>
            <div>
              <div className="mb-1.5 flex items-end justify-between">
                <label htmlFor={ids.content} className="label">
                  {tab === "code" ? "Source code" : "Config or manifest (JSON / YAML)"}
                </label>
                <span id={ids.size} className={`font-mono text-[11px] ${bytes > MAX_BYTES ? "text-sev-critical" : "text-muted"}`}>
                  {(bytes / 1024).toFixed(1)} / {MAX_BYTES / 1024} KB
                  {bytes > MAX_BYTES && <span className="sr-only"> (over the limit)</span>}
                </span>
              </div>
              <textarea
                id={ids.content}
                name="content"
                className="textarea h-72 resize-y"
                spellCheck={false}
                value={content[tab]}
                onChange={(e) => setContent((c) => ({ ...c, [tab]: e.target.value }))}
                placeholder={tab === "code" ? "Paste a route handler, agent, prompt template…" : '{ "mcpServers": { … } }  or  openapi: 3.1.0 …'}
                required
                aria-invalid={bytes > MAX_BYTES || undefined}
                aria-describedby={`${ids.size} ${ids.contentHint}`}
              />
              <p id={ids.contentHint} className="mt-1.5 text-xs text-muted">Content is analysed in memory. Only a SHA-256 hash and the redacted findings are stored.</p>
            </div>
            <div className="grid gap-3 sm:grid-cols-[1fr_auto] sm:items-end">
              <div>
                <label htmlFor={ids.filename} className="label mb-1.5 block">
                  File name <span className="normal-case tracking-normal">(optional, improves language detection)</span>
                </label>
                <input id={ids.filename} className="field font-mono" value={filename[tab]} onChange={(e) => setFilename((f) => ({ ...f, [tab]: e.target.value }))} placeholder={tab === "code" ? "route.ts" : "mcp.json"} />
              </div>
              <div>
                {/* Visually hidden and out of the tab order: the button below is the single control users reach. */}
                <input ref={fileRef} id={ids.file} type="file" tabIndex={-1} className="sr-only" accept={tab === "code" ? ".ts,.tsx,.js,.jsx,.mjs,.py,.txt" : ".json,.yaml,.yml,.txt"} onChange={(e) => onFile(e.target.files?.[0])} />
                <button type="button" className="btn-secondary w-full" onClick={() => fileRef.current?.click()}>
                  Upload file…
                </button>
              </div>
            </div>
          </>
        )}

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-rule pt-4">
          <div className="flex items-center gap-2">
            <label htmlFor={ids.profile} className="label">
              Profile
            </label>
            <select id={ids.profile} value={profile} onChange={(e) => setProfile(e.target.value)} className="field h-8 w-auto py-0 pr-8 text-sm">
              {PROFILES.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.label}
                </option>
              ))}
            </select>
          </div>
          <div className="flex items-center gap-3">
            {needsConsent && (
              <span id={ids.consentHint} className="text-xs text-muted">
                Confirm authorisation to run active checks.
              </span>
            )}
            <button type="submit" className="btn-primary min-w-36" disabled={busy || needsConsent} aria-describedby={needsConsent ? ids.consentHint : undefined}>
              {busy ? "Scanning…" : "Run scan"}
            </button>
          </div>
        </div>

        {error && (
          <p id={ids.err} role="alert" className="border-l-2 border-sev-critical bg-sev-critical-bg px-3 py-2 text-sm text-sev-critical">
            {error}
          </p>
        )}
      </div>
    </form>
  );
}
