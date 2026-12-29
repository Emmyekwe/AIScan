import type { Metadata } from "next";
import Link from "next/link";
import type { ReactNode } from "react";
import { CoverageLedger } from "@/components/home/CoverageLedger";
import { HeroStage } from "@/components/home/HeroStage";
import { HomeMotion } from "@/components/motion/HomeMotion";
import { OwaspTag, SEVERITY_STYLE, SeverityBadge } from "@/components/ui";
import { SAMPLE_CODE_TS } from "@/lib/samples";
import { buildCodeContext } from "@/lib/scanner/collect";
import { runRules } from "@/lib/scanner/engine";
import { OWASP_BY_CODE, OWASP_CATEGORIES } from "@/lib/scanner/owasp";
import { RULE_CATALOG } from "@/lib/scanner/rules";
import type { Severity, TargetKind } from "@/lib/scanner/types";
import { redactText } from "@/lib/security/redact";
import { HEADER_NAME, META_NAME, TXT_PREFIX } from "@/lib/verification/ownership";

export const metadata: Metadata = {
  title: { absolute: "ScanAI: find security risks in AI features" },
  description:
    "ScanAI checks websites, code and agent configs for the OWASP Top 10 risks for LLM applications, and shows how to fix each one.",
};

const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];
const bySeverity = (a: { severity: Severity }, b: { severity: Severity }) =>
  SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity);

/**
 * The hero shows a real result, not a mock-up: the scanner runs on the bundled
 * example route once per server process. If a rule changes, this changes with it.
 */
const demo = (() => {
  const filename = "app/api/chat/route.ts";
  const { findings } = runRules(buildCodeContext(SAMPLE_CODE_TS, filename));
  const featured = findings.find((f) => f.ruleId === "CODE-OUTPUT-EXEC") ?? findings[0];
  if (!featured) throw new Error("The example route produced no findings; the home page demo needs one.");
  const flaggedLine = Number(featured.affectedLocation.split(":").pop());

  // Show only the request handler; redact anyway so no key-shaped string is ever rendered.
  const lines = SAMPLE_CODE_TS.split("\n");
  const start = lines.findIndex((l) => l.startsWith("export async function POST"));
  const end = lines.findIndex((l, i) => i > start && l === "}");
  const shown = lines.slice(start, end + 1).map((text, i) => ({ n: start + i + 1, text: redactText(text) }));

  // The scan line crosses the code at a steady speed (--animate-scan-beam: 0.5s delay, 2.4s run),
  // so the flagged line lights up as the line reaches it, and the finding follows.
  const flagIndex = Math.max(0, shown.findIndex((l) => l.n === flaggedLine));
  const flagAt = 0.5 + 2.4 * ((flagIndex + 0.5) / shown.length);

  return { filename, featured, flaggedLine, shown, total: findings.length, flagAt };
})();

/** Rules per OWASP category, most severe first, from the live catalog. */
const coverage = OWASP_CATEGORIES.map((c) => ({
  ...c,
  rules: RULE_CATALOG.filter((r) => r.owaspCode === c.code).sort(bySeverity),
}));

const TARGETS: Array<{ kind: TargetKind; name: string; body: string; icon: ReactNode }> = [
  {
    kind: "url",
    name: "A website or AI endpoint",
    body: "Reads the page, its scripts, its security headers and TLS, and any AI documents or exposed routes it serves, the way a visitor's browser would.",
    icon: (
      <>
        <circle cx="12" cy="12" r="9" />
        <path d="M3 12h18M12 3c2.8 3 2.8 15 0 18M12 3c-2.8 3-2.8 15 0 18" />
      </>
    ),
  },
  {
    kind: "code",
    name: "Code you paste or upload",
    body: "Reads TypeScript, JavaScript and Python that calls a model, without running it.",
    icon: <path d="M8 5 3 12l5 7M16 5l5 7-5 7M13.5 4l-3 16" />,
  },
  {
    kind: "manifest",
    name: "A config file or manifest",
    body: "Reads Dockerfiles, compose, Kubernetes, nginx, Apache and .env files, and the MCP or OpenAPI tools you hand an agent. Nothing is run.",
    icon: <path d="M9 3v5M15 3v5M6 8h12v4a6 6 0 0 1-12 0V8ZM12 18v3" />,
  },
];

/** Real rule titles for each target type, most severe first, so the examples never drift from the catalog. */
function exampleChecks(kind: TargetKind, count = 4) {
  // appliesTo[0] is the rule's home target: shared rules (e.g. hard-coded secrets) appear under code, not again under configs.
  return RULE_CATALOG.filter((r) => r.appliesTo[0] === kind && r.severity !== "info")
    .sort(bySeverity)
    .slice(0, count);
}

const STEPS = [
  {
    title: "Sign in and choose what to scan",
    body: "Create a free account, then pick a website, code or a config. Paste it, upload a file, or load an example to see real findings first.",
  },
  {
    title: "Run the scan",
    body: "Quick, Standard or Deep sets how much is read. Website scans only read public pages unless you turn on active checks.",
  },
  {
    title: "Work through the findings",
    body: "Findings are sorted by severity. Each one shows the evidence, why it matters, the steps to fix it and a patch to copy.",
  },
  {
    title: "Track and share the fixes",
    body: "Tick items off the remediation checklist as you go, and export the report as Markdown or JSON for your team.",
  },
];

const PROOFS = [
  { name: "DNS record", value: `${TXT_PREFIX}.example.com  TXT  "your-token"` },
  { name: "Meta tag", value: `<meta name="${META_NAME}" content="your-token">` },
  { name: "Response header", value: `${HEADER_NAME}: your-token` },
];

/** Paints a section's background edge to edge while its content stays in the page column. */
const BLEED = "shadow-[0_0_0_100vmax_var(--bleed)] [clip-path:inset(0_-100vmax)]";
const H2 = "text-[clamp(1.75rem,3vw,2.4rem)] leading-[1.08] font-semibold tracking-[-0.025em] text-balance";
const ON_DARK_PRIMARY =
  "inline-flex h-12 items-center rounded-md bg-white px-6 text-[15px] font-semibold text-ink transition-colors hover:bg-beam focus-visible:outline-white";

const pluralRules = (n: number) => `${n} ${n === 1 ? "rule" : "rules"}`;

export default function HomePage() {
  const cat = OWASP_BY_CODE[demo.featured.owaspCode];

  return (
    <HomeMotion>
    <div className="-mt-8 -mb-20">
      {/* The inspection bay continues the ink header. A 3D scan field sweeps the floor behind it, in step with the code demo. */}
      <HeroStage
        labelledBy="hero-heading"
        className={`relative isolate bg-ink pt-14 pb-20 text-white [--bleed:var(--color-ink)] sm:pt-20 lg:pb-32 ${BLEED}`}
      >
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-y-0 inset-x-[calc(50%-50vw)] -z-10 bg-[radial-gradient(ellipse_at_78%_18%,rgb(10_88_168/0.34),transparent_55%),linear-gradient(90deg,var(--color-ink)_8%,rgb(16_18_20/0.55)_45%,transparent_75%)]"
        />

        <div className="grid grid-cols-1 items-start gap-12 lg:grid-cols-[minmax(0,1fr)_minmax(0,540px)] lg:gap-16">
          <div className="lg:pt-4" data-hero-copy>
            <h1
              id="hero-heading"
              data-intro
              data-split
              className="text-[clamp(2.6rem,6.2vw,4.9rem)] leading-[0.98] font-semibold tracking-[-0.035em] text-balance"
            >
              Find the security holes in your AI features before someone else does.
            </h1>
            <p data-intro data-intro-item className="mt-7 max-w-[54ch] text-[17px] leading-relaxed text-white/70">
              ScanAI checks a website, a piece of code or an agent config against the OWASP Top 10 for LLM Applications: prompt injection, leaked
              keys, unsafe use of model output, over-powered tools and runaway costs. Every finding comes with the evidence and a fix you can copy.
            </p>
            <div data-intro data-intro-item className="mt-9 flex flex-wrap items-center gap-3">
              <Link href="/scan" className={ON_DARK_PRIMARY}>
                Try a scan
              </Link>
              <Link
                href="/rules"
                className="inline-flex h-12 items-center rounded-md border border-white/25 px-6 text-[15px] font-medium text-white transition-colors hover:border-white focus-visible:outline-white"
              >
                Browse the {RULE_CATALOG.length} rules
              </Link>
            </div>
            <p data-intro data-intro-item className="mt-5 max-w-[54ch] text-sm leading-relaxed text-white/55">
              Free account required. No other user can see your scans, pasted code is checked in memory and never stored, and reports are deleted automatically.
            </p>
          </div>

          {/* Three layers so CSS entrance, scroll depth and pointer tilt never fight over one transform. */}
          <div data-hero-depth>
          <div className="animate-panel-in">
          <figure
            data-hero-tilt
            className="border border-white/12 bg-[#15191d]/85 shadow-[0_50px_100px_-40px_rgb(0_0_0/0.9)] backdrop-blur-sm will-change-transform"
          >
            <figcaption className="flex items-center justify-between gap-3 border-b border-white/10 px-4 py-3">
              <span className="flex min-w-0 items-center gap-2.5">
                <span aria-hidden="true" className="size-2 shrink-0 rounded-full bg-beam shadow-[0_0_10px_var(--color-beam)]" />
                <span className="truncate font-mono text-[13px] text-white/85">{demo.filename}</span>
              </span>
              <span className="shrink-0 text-[13px] text-white/55">{demo.total} findings in this example</span>
            </figcaption>

            <div className="relative overflow-hidden">
              <span
                aria-hidden="true"
                className="pointer-events-none absolute inset-x-0 z-10 h-14 -translate-y-full animate-scan-beam border-b border-beam bg-linear-to-b from-transparent to-beam/20 opacity-0"
              />
              <pre className="overflow-x-auto py-4 font-mono text-[12.5px] leading-[1.75] text-[#d9d9d4]">
                <code>
                  {demo.shown.map((l) => {
                    const flagged = l.n === demo.flaggedLine;
                    return (
                      <span
                        key={l.n}
                        className={`block px-4 ${flagged ? "animate-flag-line bg-sev-critical/60 text-white shadow-[inset_3px_0_0_#ff6b63]" : ""}`}
                        style={flagged ? { animationDelay: `${demo.flagAt.toFixed(2)}s` } : undefined}
                      >
                        <span aria-hidden="true" className="mr-4 inline-block w-5 text-right text-white/30 select-none">
                          {l.n}
                        </span>
                        {l.text || " "}
                        {flagged && <span className="sr-only"> (flagged by ScanAI)</span>}
                      </span>
                    );
                  })}
                </code>
              </pre>
            </div>

            <div className="animate-rise-in bg-panel p-5 text-ink sm:p-6" style={{ animationDelay: `${(demo.flagAt + 0.25).toFixed(2)}s` }}>
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={demo.featured.severity} />
                <OwaspTag code={demo.featured.owaspCode} />
                <span className="text-xs text-muted">
                  Line {demo.flaggedLine}
                  {cat ? `, ${cat.name}` : ""}
                </span>
              </div>
              <p className="mt-3 text-[17px] font-semibold tracking-tight">{demo.featured.title}</p>
              <p className="mt-1.5 text-sm leading-relaxed text-ink-2">{demo.featured.businessImpact}</p>
              <p className="mt-3 border-l-2 border-ok pl-3 text-sm leading-relaxed">
                <span className="font-medium">First fix: </span>
                {demo.featured.stepByStepFix[0]}
              </p>
            </div>
          </figure>
          </div>
          </div>
        </div>
      </HeroStage>

      {/* Coverage ledger: one row per OWASP risk, one block per rule, coloured by severity, with the same data as a 3D model. */}
      <section aria-labelledby="coverage-heading" className="pt-24 sm:pt-32">
        <CoverageLedger
          rows={coverage.map((c) => ({ code: c.code, name: c.name, rules: c.rules.map((r) => ({ id: r.id, severity: r.severity })) }))}
          intro={
            <div data-reveal>
              <h2 id="coverage-heading" className={H2}>
                Every risk on the OWASP list, checked by a fixed rule
              </h2>
              <p className="mt-4 text-[15px] leading-relaxed text-pretty text-ink-2">
                No AI model decides whether something is a finding, so the same input always gives the same result. Where a risk can only be judged by
                a person, ScanAI says so instead of guessing.
              </p>
              <ul className="mt-6 flex flex-wrap gap-x-4 gap-y-2 text-xs text-ink-2" aria-label="Severity key">
                {SEVERITY_ORDER.map((s) => (
                  <li key={s} className="flex items-center gap-1.5">
                    <span aria-hidden="true" className={`h-3 w-2 ${SEVERITY_STYLE[s].bar}`} />
                    {SEVERITY_STYLE[s].label}
                  </li>
                ))}
              </ul>
            </div>
          }
        />
      </section>

      {/* What you can scan: examples pulled from the live rule catalog. */}
      <section aria-labelledby="checks-heading" className="pt-24 sm:pt-28">
        <h2 id="checks-heading" data-reveal className={H2}>
          Three things you can scan
        </h2>
        <div data-cards className="mt-10 grid grid-cols-1 gap-4 md:grid-cols-3">
          {TARGETS.map((t) => (
            <div
              key={t.kind}
              data-card
              className="border border-rule bg-panel p-6 shadow-[0_1px_0_rgb(16_18_20/0.04)] transition-[border-color,box-shadow] duration-300 will-change-transform hover:border-rule-strong hover:shadow-[0_30px_50px_-30px_rgb(16_18_20/0.35)] sm:p-7"
            >
              <div className="flex items-start justify-between gap-4">
                <svg
                  aria-hidden="true"
                  viewBox="0 0 24 24"
                  className="size-7 text-accent"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="1.5"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                >
                  {t.icon}
                </svg>
                <span className="text-sm text-muted tabular-nums">{pluralRules(RULE_CATALOG.filter((r) => r.appliesTo.includes(t.kind)).length)}</span>
              </div>
              <h3 className="mt-6 text-lg font-semibold tracking-tight">{t.name}</h3>
              <p className="mt-2 text-sm leading-relaxed text-ink-2">{t.body}</p>
              <p className="mt-6 text-sm font-medium">Looks for, among others:</p>
              <ul className="mt-2.5 space-y-2 text-sm text-ink-2">
                {exampleChecks(t.kind).map((r) => (
                  <li key={r.id} className="flex gap-2.5">
                    <span aria-hidden="true" className={`mt-1 h-3 w-1.5 shrink-0 ${SEVERITY_STYLE[r.severity].bar}`} />
                    {r.title}
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      </section>

      {/* How to use it: a real sequence, so it is numbered and drawn as a track. */}
      <section aria-labelledby="howto-heading" className="pt-24 sm:pt-28">
        <h2 id="howto-heading" data-reveal className={H2}>
          How to use it
        </h2>
        <ol data-track className="relative mt-10 grid grid-cols-1 gap-8 sm:grid-cols-2 lg:grid-cols-4 lg:gap-0">
          {/* The ink line draws over the pale track as you scroll (wide screens). */}
          <span aria-hidden="true" data-track-line className="absolute inset-x-0 top-0 hidden h-px origin-left bg-ink lg:block" />
          {STEPS.map((s, i) => (
            <li key={s.title} data-track-step className="relative border-l border-ink pl-5 lg:border-t lg:border-l-0 lg:border-rule-strong lg:pt-6 lg:pr-8 lg:pl-0">
              <span aria-hidden="true" data-track-dot className="absolute top-0 -left-[5px] size-[9px] bg-ink lg:-top-[5px] lg:left-0" />
              <span className="font-mono text-sm text-muted">Step {i + 1}</span>
              <h3 className="mt-1.5 text-[17px] font-semibold tracking-tight">{s.title}</h3>
              <p className="mt-2 text-[15px] leading-relaxed text-ink-2">{s.body}</p>
            </li>
          ))}
        </ol>
      </section>

      {/* Active checks: show what proof of control actually looks like. */}
      <section aria-labelledby="active-heading" className="pt-24 sm:pt-28">
        <div data-reveal className="grid grid-cols-1 border border-rule bg-panel lg:grid-cols-[minmax(0,1fr)_minmax(0,1.1fr)]">
          <div className="p-7 sm:p-10">
            <h2 id="active-heading" className="text-[clamp(1.5rem,2.4vw,1.9rem)] leading-[1.12] font-semibold tracking-[-0.02em] text-balance">
              Testing live AI endpoints, only on sites you control
            </h2>
            <p className="mt-4 text-[15px] leading-relaxed text-ink-2">
              Active checks send a few harmless requests to the AI endpoints a site uses, to test rate limits, error handling and whether the
              assistant reveals its instructions.
            </p>
            <p className="mt-3 text-[15px] leading-relaxed text-ink-2">
              Before they run, you prove the site is yours with one of these, and confirm you are authorised to test it.
            </p>
          </div>
          <dl className="flex min-w-0 flex-col justify-center gap-5 border-t border-rule bg-sunken p-7 sm:p-10 lg:border-t-0 lg:border-l">
            {PROOFS.map((p) => (
              <div key={p.name} data-reveal className="min-w-0">
                <dt className="text-sm font-medium">{p.name}</dt>
                <dd className="mt-1.5 overflow-x-auto border border-rule-strong bg-panel px-3 py-2.5 font-mono text-[12.5px] whitespace-nowrap text-ink-2">
                  {p.value}
                </dd>
              </div>
            ))}
          </dl>
        </div>
      </section>

      <section aria-labelledby="start-heading" className={`mt-24 bg-ink py-16 text-white [--bleed:var(--color-ink)] sm:mt-28 sm:py-20 ${BLEED}`}>
        <div className="flex flex-wrap items-end justify-between gap-8">
          <div className="max-w-2xl">
            <h2 id="start-heading" data-split className="text-[clamp(1.9rem,3.6vw,3rem)] leading-[1.04] font-semibold tracking-[-0.03em] text-balance">
              See what ScanAI finds in your app.
            </h2>
            <p data-reveal className="mt-4 text-[17px] text-white/65">A code or config scan takes a few seconds.</p>
          </div>
          <Link data-reveal href="/scan" className={ON_DARK_PRIMARY}>
            Try a scan
          </Link>
        </div>
      </section>
    </div>
    </HomeMotion>
  );
}
