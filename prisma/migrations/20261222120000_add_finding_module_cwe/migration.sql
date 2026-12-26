-- Which scanner module produced a finding, and its CWE.
ALTER TABLE "Finding" ADD COLUMN "module" TEXT NOT NULL DEFAULT 'code';
ALTER TABLE "Finding" ADD COLUMN "cwe" TEXT;

-- Backfill existing rows from the rule id prefix (matches moduleForRuleId).
UPDATE "Finding" SET "module" = 'http-surface' WHERE "ruleId" LIKE 'HDR-%' OR "ruleId" LIKE 'WEB-%';
UPDATE "Finding" SET "module" = 'ai-behavior' WHERE "ruleId" LIKE 'ACT-%';
UPDATE "Finding" SET "module" = 'static-config' WHERE "ruleId" LIKE 'MAN-%';
