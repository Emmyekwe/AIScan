"use client";

import { useState } from "react";
import { CopyButton } from "./CopyButton";

interface Instructions {
  token: string;
  dns: { name: string; type: string; value: string };
  meta: string;
  header: string;
}

type Method = "dns" | "meta" | "header";

export function VerifyPanel({ host, url }: { host: string; url: string }) {
  const [info, setInfo] = useState<{ host: string; verified: boolean; instructions: Instructions } | null>(null);
  const [status, setStatus] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  async function call(action: "issue" | "check", method?: Method) {
    setBusy(method ?? action);
    setStatus(null);
    try {
      const res = await fetch("/api/verify", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ action, url, method }) });
      const data = await res.json();
      if (!res.ok) {
        setStatus({ ok: false, text: data?.error?.message ?? "Request failed" });
        return;
      }
      if (action === "issue") setInfo(data);
      else {
        setStatus({ ok: data.verified, text: data.verified ? `Verified via ${method}. Active checks are enabled for ${data.host} for 30 days.` : data.detail });
        if (data.verified && info) setInfo({ ...info, verified: true });
      }
    } catch {
      setStatus({ ok: false, text: "Network error" });
    } finally {
      setBusy(null);
    }
  }

  if (!host) return <p className="text-sm text-muted">Enter a URL to set up ownership verification.</p>;

  const stale = info && info.host !== host;

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <p className="text-sm font-semibold">Ownership verification</p>
          <p className="text-xs text-muted">
            Active checks run only against hosts you have proven control of. Host: <span className="font-mono text-ink">{host}</span>
          </p>
        </div>
        <button type="button" className="btn-secondary h-8 text-xs" onClick={() => call("issue")} disabled={!!busy}>
          {busy === "issue" ? "Requesting…" : info && !stale ? "Refresh token" : "Get verification token"}
        </button>
      </div>

      {info && !stale && (
        <>
          {info.verified && <p className="text-sm text-ok">✓ {info.host} is verified.</p>}
          <ol className="divide-y divide-rule border border-rule bg-paper text-sm">
            {(
              [
                { method: "dns", title: "DNS TXT record", detail: `${info.instructions.dns.name}  TXT  "${info.instructions.dns.value}"`, copy: info.instructions.dns.value },
                { method: "meta", title: "HTML meta tag on the homepage", detail: info.instructions.meta, copy: info.instructions.meta },
                { method: "header", title: "HTTP response header on the homepage", detail: info.instructions.header, copy: info.instructions.header },
              ] as const
            ).map((m) => (
              <li key={m.method} className="flex flex-wrap items-center justify-between gap-2 p-3">
                <div className="min-w-0 flex-1">
                  <p className="text-xs font-semibold">{m.title}</p>
                  <code className="mt-1 block truncate font-mono text-[12px] text-ink-2" title={m.detail}>
                    {m.detail}
                  </code>
                </div>
                <div className="flex gap-1.5">
                  <CopyButton text={m.copy} label="Copy" />
                  <button type="button" className="btn-secondary h-7 px-2 text-xs" onClick={() => call("check", m.method)} disabled={!!busy}>
                    {busy === m.method ? "Checking…" : "Check"}
                  </button>
                </div>
              </li>
            ))}
          </ol>
        </>
      )}
      {status && (
        <p role="status" className={`text-sm ${status.ok ? "text-ok" : "text-sev-critical"}`}>
          {status.text}
        </p>
      )}
    </div>
  );
}
