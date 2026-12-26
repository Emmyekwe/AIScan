import { toScanFinding } from "@/lib/scanner/finding";
import { OWASP_BY_CODE } from "@/lib/scanner/owasp";
import { severityCounts } from "@/lib/scanner/scoring";
import type { ScanView } from "@/lib/scans/repository";

export function toJsonReport(scan: ScanView) {
  return {
    schema: "scanai/report@2",
    generatedAt: new Date().toISOString(),
    scan: {
      id: scan.id,
      target: scan.target,
      mode: scan.mode,
      profile: scan.profile,
      status: scan.status,
      riskScore: scan.riskScore,
      riskGrade: scan.riskGrade,
      createdAt: scan.createdAt,
      completedAt: scan.completedAt,
      summary: scan.summary,
      aiSummary: scan.aiSummary,
      severityCounts: severityCounts(scan.findings),
    },
    // Normalised ScanFinding shape (re-redacted). References stay in the Markdown report.
    findings: scan.findings.map(toScanFinding),
    checklist: scan.checklist,
  };
}

const fence = (lang: string, code: string) => {
  const ticks = code.includes("```") ? "````" : "```";
  return `${ticks}${lang}\n${code}\n${ticks}`;
};

const cell = (s: string) => s.replace(/\|/g, "\\|").replace(/\n/g, " ");

export function toMarkdownReport(scan: ScanView): string {
  const c = severityCounts(scan.findings);
  const lines: string[] = [
    `# ScanAI report`,
    "",
    `| | |`,
    `|---|---|`,
    `| Target | ${cell(scan.target.label)} (${scan.target.kind}) |`,
    `| Mode / profile | ${scan.mode} / ${scan.profile} |`,
    `| Risk | **${scan.riskScore ?? "–"}/100 (${scan.riskGrade ?? "n/a"})** |`,
    `| Findings | ${c.critical} critical · ${c.high} high · ${c.medium} medium · ${c.low} low · ${c.info} info |`,
    `| Scanned | ${scan.createdAt} |`,
    "",
    `## Summary`,
    "",
    scan.summary ?? "",
    "",
  ];
  if (scan.aiSummary) {
    lines.push(`## Threat summary (AI-assisted)`, "", scan.aiSummary.executiveSummary, "", `**Likely attack path.** ${scan.aiSummary.attackNarrative}`, "");
    scan.aiSummary.prioritizedActions.forEach((a, i) => lines.push(`${i + 1}. ${a}`));
    lines.push("");
  }
  if (scan.checklist.length) {
    lines.push(`## Remediation checklist`, "");
    for (const item of scan.checklist) lines.push(`- [${item.done ? "x" : " "}] **${item.priority}** ${item.title}${item.count > 1 ? ` (${item.count} occurrences)` : ""}`);
    lines.push("");
  }
  lines.push(`## Findings`, "");
  scan.findings.forEach((f, i) => {
    lines.push(
      `### ${i + 1}. ${f.title}`,
      "",
      `- **Rule:** \`${f.ruleId}\` · **OWASP:** ${f.owaspCode} ${OWASP_BY_CODE[f.owaspCode]?.name ?? ""}${f.cwe ? ` · **CWE:** ${f.cwe}` : ""}`,
      `- **Severity:** ${f.severity} · **Confidence:** ${f.confidence}`,
      `- **Location:** \`${f.affectedLocation}\``,
      `- **Evidence:** ${f.evidence}`,
      "",
      `**Business impact.** ${f.businessImpact}`,
      "",
      `**How to fix**`,
      "",
      ...f.stepByStepFix.map((s, n) => `${n + 1}. ${s}`),
      "",
      fence(f.patch.language, f.patch.code),
      "",
      ...(f.references.length ? [`References: ${f.references.join(", ")}`, ""] : []),
    );
  });
  return lines.join("\n");
}
