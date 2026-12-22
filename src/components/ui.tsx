import type { Severity } from "@/lib/scanner/types";

export const SEVERITY_STYLE: Record<Severity, { fg: string; bg: string; bar: string; label: string }> = {
  critical: { fg: "text-sev-critical", bg: "bg-sev-critical-bg", bar: "bg-sev-critical", label: "Critical" },
  high: { fg: "text-sev-high", bg: "bg-sev-high-bg", bar: "bg-sev-high", label: "High" },
  medium: { fg: "text-sev-medium", bg: "bg-sev-medium-bg", bar: "bg-sev-medium", label: "Medium" },
  low: { fg: "text-sev-low", bg: "bg-sev-low-bg", bar: "bg-sev-low", label: "Low" },
  info: { fg: "text-sev-info", bg: "bg-sev-info-bg", bar: "bg-sev-info", label: "Info" },
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  const s = SEVERITY_STYLE[severity];
  return (
    <span className={`inline-flex h-5 items-center gap-1.5 px-1.5 font-mono text-[11px] font-semibold tracking-wide uppercase ${s.fg} ${s.bg}`}>
      <span aria-hidden="true" className={`size-1.5 ${s.bar}`} />
      {s.label}
    </span>
  );
}

export function OwaspTag({ code }: { code: string }) {
  return <span className="inline-flex h-5 items-center border border-rule-strong px-1.5 font-mono text-[11px] font-medium text-ink-2">{code}</span>;
}

export function GradeText({ grade }: { grade: string | null }) {
  const map: Record<string, string> = {
    Critical: "text-sev-critical",
    High: "text-sev-high",
    Elevated: "text-sev-medium",
    Low: "text-sev-low",
    Minimal: "text-ok",
  };
  return <span className={grade ? map[grade] ?? "text-ink" : "text-muted"}>{grade ?? "n/a"}</span>;
}

export function formatDate(iso: string): string {
  return new Date(iso).toLocaleString("en-GB", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", timeZone: "UTC" }) + " UTC";
}
