/**
 * Seeds demo scans by running the real engine on the bundled samples, so the
 * dashboard has data on first launch. Safe to re-run: it only adds rows.
 *
 * Scans are private to their owner, so the seed needs an account to attach
 * them to: sign up in the app first, then run
 *   SEED_USER_EMAIL=you@example.com npm run db:seed
 */
import { createHash } from "node:crypto";
import { PrismaClient } from "@prisma/client";
import { runScan, type ScanInput } from "../src/lib/scanner/engine";
import { SAMPLE_CODE_PY, SAMPLE_CODE_TS, SAMPLE_MCP, SAMPLE_OPENAPI } from "../src/lib/samples";

const prisma = new PrismaClient();

const inputs: Array<ScanInput & { label: string }> = [
  { kind: "code", content: SAMPLE_CODE_TS, filename: "app/api/chat/route.ts", profile: "standard", label: "app/api/chat/route.ts" },
  { kind: "code", content: SAMPLE_CODE_PY, filename: "app.py", profile: "standard", label: "app.py" },
  { kind: "manifest", content: SAMPLE_MCP, filename: "mcp.json", profile: "standard", label: "mcp.json" },
  { kind: "manifest", content: SAMPLE_OPENAPI, filename: "openapi.yaml", profile: "standard", label: "openapi.yaml" },
];

async function main() {
  const email = process.env.SEED_USER_EMAIL?.trim().toLowerCase();
  if (!email) throw new Error("Set SEED_USER_EMAIL to the email of an existing ScanAI account.");
  const user = await prisma.user.findUnique({ where: { email }, select: { id: true } });
  if (!user) throw new Error(`No account for ${email}. Sign up in the app first.`);

  for (const input of inputs) {
    if (input.kind === "url") continue;
    const started = Date.now();
    const result = await runScan(input);
    await prisma.scan.create({
      data: {
        profile: input.profile,
        mode: "passive",
        status: "completed",
        requesterHash: "seed",
        user: { connect: { id: user.id } },
        riskScore: result.riskScore,
        riskGrade: result.riskGrade,
        summary: result.summary,
        stats: result.stats as object,
        durationMs: Date.now() - started,
        completedAt: new Date(),
        target: {
          create: {
            kind: input.kind,
            label: input.label,
            contentHash: createHash("sha256").update(input.content).digest("hex"),
            contentBytes: Buffer.byteLength(input.content),
          },
        },
        findings: {
          create: result.findings.map((f) => ({
            ruleId: f.ruleId,
            owaspCode: f.owaspCode,
            title: f.title,
            severity: f.severity,
            confidence: f.confidence,
            evidence: f.evidence,
            affectedLocation: f.affectedLocation,
            businessImpact: f.businessImpact,
            stepByStepFix: f.stepByStepFix,
            patch: f.patch.code,
            patchLanguage: f.patch.language,
            references: f.references,
          })),
        },
        checklist: {
          create: { items: { create: result.checklist.map((c) => ({ ruleId: c.ruleId, title: c.title, priority: c.priority, count: c.count, position: c.position })) } },
        },
      },
    });
    console.log(`seeded ${input.label}: ${result.findings.length} findings, risk ${result.riskScore}`);
  }
}

main()
  .catch((err) => {
    console.error(err);
    process.exitCode = 1;
  })
  .finally(() => prisma.$disconnect());
