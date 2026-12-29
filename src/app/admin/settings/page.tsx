import type { Metadata } from "next";
import { connection } from "next/server";
import { Suspense } from "react";
import { CONTENT_MAX_BYTES, SCAN_PROFILES, SCAN_TIME_BUDGET_MS } from "@/lib/config/profiles";
import { requireAdmin } from "@/lib/auth/session";
import { legalConfig } from "@/lib/config/legal";
import { getProvider } from "@/lib/llm";
import { scanRetentionDays } from "@/lib/scans/retention";
import { configuredApiKeys, rateLimitConfig, rateStoreKind } from "@/lib/security/rateLimit";
import { ALLOWED_PORTS } from "@/lib/security/ssrf";
import { VERIFY_TTL_DAYS } from "@/lib/verification/ownership";

export const metadata: Metadata = { title: "Settings" };

export default async function SettingsPage() {
  // Operational details are for admins only. Checked before any streaming starts.
  await requireAdmin("/admin/settings");
  return (
    <div className="space-y-8">
      <div>
        <h2 className="text-xl font-semibold tracking-tight">Settings</h2>
        <p className="mt-1 max-w-2xl text-sm text-ink-2">Read-only view of the running configuration. Change values through environment variables and restart.</p>
      </div>
      <Suspense
        fallback={
          <div role="status" className="panel h-64 animate-pulse bg-sunken/50">
            <span className="sr-only">Loading settings</span>
          </div>
        }
      >
        <SettingsContent />
      </Suspense>
    </div>
  );
}

function Row({ k, v, env }: { k: string; v: React.ReactNode; env?: string }) {
  return (
    <div className="grid grid-cols-1 gap-1 border-b border-rule px-4 py-3 last:border-0 sm:grid-cols-[260px_1fr]">
      <dt>
        <span className="text-sm font-medium">{k}</span>
        {env && <span className="mt-0.5 block font-mono text-[11px] text-muted">{env}</span>}
      </dt>
      <dd className="font-mono text-sm">{v}</dd>
    </div>
  );
}

function StatusDot({ ok }: { ok: boolean }) {
  return <span aria-hidden="true" className={`mr-2 inline-block size-2 ${ok ? "bg-ok" : "bg-rule-strong"}`} />;
}

async function SettingsContent() {
  await connection(); // env is read per request, not baked in at build time
  const rl = rateLimitConfig();
  const provider = getProvider();
  const apiKeys = configuredApiKeys().length;
  const verifySecretOk = (process.env.VERIFY_TOKEN_SECRET ?? "").length >= 16;
  const legal = legalConfig();
  const cronOk = (process.env.CRON_SECRET ?? "").length >= 16;
  const dbKind = (process.env.DATABASE_URL ?? "").startsWith("file:") ? "SQLite" : "PostgreSQL";

  return (
    <div className="space-y-8">
      <section aria-labelledby="rl-h" className="space-y-3">
        <h3 id="rl-h" className="text-base font-semibold">
          Rate limits
        </h3>
        <dl className="panel">
          <Row k="Scans per minute (signed-in user)" env="RATE_LIMIT_SCANS_PER_MIN" v={rl.scansPerMin} />
          <Row k="Scans per minute (API key)" env="RATE_LIMIT_SCANS_PER_MIN_API_KEY" v={rl.scansPerMinApiKey} />
          <Row k="Verification checks per minute" env="RATE_LIMIT_VERIFY_PER_MIN" v={rl.verifyPerMin} />
          <Row k="AI summaries per minute" v={rl.summaryPerMin} />
          <Row k="Sign-in and sign-up attempts per minute" env="RATE_LIMIT_AUTH_PER_MIN" v={rl.authPerMin} />
          <Row
            k="Client identity"
            env="TRUST_PROXY"
            v={rl.trustProxy ? "X-Forwarded-For (trusted proxy)" : "Shared bucket: no trusted proxy configured, so client IP headers are ignored"}
          />
          <Row
            k="Limit store"
            env="UPSTASH_REDIS_REST_URL"
            v={
              <>
                <StatusDot ok={rateStoreKind() === "redis"} />
                {rateStoreKind() === "redis" ? "Redis (shared by all instances)" : "Memory (per instance; set up Redis before running more than one)"}
              </>
            }
          />
        </dl>
      </section>

      <section aria-labelledby="keys-h" className="space-y-3">
        <h3 id="keys-h" className="text-base font-semibold">
          Keys and integrations
        </h3>
        <dl className="panel">
          <Row
            k="LLM provider"
            env="LLM_PROVIDER"
            v={
              <>
                <StatusDot ok={provider.enabled} />
                {provider.status()}
              </>
            }
          />
          <Row
            k="Scanner API keys"
            env="SCANAI_API_KEYS"
            v={
              <>
                <StatusDot ok={apiKeys > 0} />
                {apiKeys > 0 ? `${apiKeys} configured (send as x-scanai-api-key)` : "None configured"}
              </>
            }
          />
          <Row
            k="Verification secret"
            env="VERIFY_TOKEN_SECRET"
            v={
              <>
                <StatusDot ok={verifySecretOk} />
                {verifySecretOk ? "Set" : "Not set: using a development fallback (refused in production)"}
              </>
            }
          />
          <Row k="Database" env="DATABASE_URL" v={dbKind} />
          <Row
            k="Legal contact email"
            env="LEGAL_CONTACT_EMAIL"
            v={
              <>
                <StatusDot ok={!!legal.contactEmail} />
                {legal.contactEmail ? "Set (shown on Privacy Policy and Terms)" : "Not set: required before going public; the legal pages show a placeholder"}
              </>
            }
          />
          <Row k="Operator named on legal pages" env="LEGAL_OPERATOR_NAME" v={legal.operator} />
          <Row k="Scan report retention" env="SCAN_RETENTION_DAYS" v={`${scanRetentionDays()} days`} />
          <Row
            k="Daily purge job"
            env="CRON_SECRET"
            v={
              <>
                <StatusDot ok={cronOk} />
                {cronOk ? "Set" : "Not set: the daily purge is refused; expired reports are still hidden and removed after new scans"}
              </>
            }
          />
        </dl>
        <p className="text-xs text-muted">Values are never displayed, only whether they are set.</p>
      </section>

      <section aria-labelledby="profiles-h" className="space-y-3">
        <h3 id="profiles-h" className="text-base font-semibold">
          Scan profiles
        </h3>
        <div className="panel overflow-x-auto">
          <table className="w-full min-w-[720px] text-sm">
            <thead>
              <tr className="border-b border-rule text-left">
                <th className="label px-4 py-2.5 font-medium">Profile</th>
                <th className="label px-4 py-2.5 text-right font-medium">Scripts</th>
                <th className="label px-4 py-2.5 text-right font-medium">Per script</th>
                <th className="label px-4 py-2.5 font-medium">Min confidence</th>
                <th className="label px-4 py-2.5 font-medium">Discovery</th>
                <th className="label px-4 py-2.5 text-right font-medium">Probed endpoints</th>
              </tr>
            </thead>
            <tbody>
              {SCAN_PROFILES.map((p) => (
                <tr key={p.id} className="border-b border-rule align-top last:border-0">
                  <td className="px-4 py-3">
                    <p className="font-medium">{p.name}</p>
                    <p className="mt-0.5 max-w-sm text-[13px] text-ink-2">{p.description}</p>
                  </td>
                  <td className="px-4 py-3 text-right font-mono">{p.maxScripts}</td>
                  <td className="px-4 py-3 text-right font-mono">{p.maxScriptBytes / 1024} KB</td>
                  <td className="px-4 py-3 font-mono">{p.minConfidence}</td>
                  <td className="px-4 py-3 font-mono">{p.discovery ? "yes" : "no"}</td>
                  <td className="px-4 py-3 text-right font-mono">
                    {p.maxProbeEndpoints} × {3 + p.burstSize} req
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section aria-labelledby="fetch-h" className="space-y-3">
        <h3 id="fetch-h" className="text-base font-semibold">
          Fetch safety limits
        </h3>
        <dl className="panel">
          <Row k="Max response size" env="FETCH_MAX_BYTES" v={`${Number(process.env.FETCH_MAX_BYTES ?? 1048576) / 1024} KB`} />
          <Row k="Per-request timeout" env="FETCH_TIMEOUT_MS" v={`${Number(process.env.FETCH_TIMEOUT_MS ?? 8000)} ms`} />
          <Row k="Scan time budget" v={`${SCAN_TIME_BUDGET_MS / 1000} s`} />
          <Row k="Allowed ports" v={[...ALLOWED_PORTS].map((p) => p || "default").join(", ")} />
          <Row k="Max redirects" v="3, each re-validated" />
          <Row k="Pasted content limit" v={`${CONTENT_MAX_BYTES / 1024} KB`} />
          <Row k="Ownership verification lifetime" v={`${VERIFY_TTL_DAYS} days`} />
        </dl>
      </section>
    </div>
  );
}
