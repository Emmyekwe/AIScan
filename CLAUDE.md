# ScanAI — Project Rules

- Stack: Next.js App Router, TypeScript (strict), Tailwind CSS, Zod, Prisma, Vitest.
- Commands: `npm run lint`, `npx tsc --noEmit`, `npm test`, `npm run build`.
- Server/Client boundaries: Never import DB clients, scanner fetchers, or provider SDK keys into Client Components.
- SSRF & Secrets: All outbound HTTP scans must go through `src/lib/scanner/safe-fetch.ts`. Scrub API keys/bearer tokens before persisting scan artifacts.
- Determinism: Separate rule detection from LLM enrichment; never let an LLM hallucinate a confirmed vulnerability as "verified."
- Verification: After each feature slice, run typecheck + relevant Vitest tests and summarize `git diff` risks.
