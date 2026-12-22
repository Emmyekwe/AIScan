# ScanAI

ScanAI checks websites, AI endpoints, code snippets and MCP/OpenAPI manifests for AI security risks, mapped to the OWASP Top 10 for LLM Applications. Each finding includes evidence (redacted), business impact, step-by-step fixes and a copyable patch.

See [ARCHITECTURE.md](./ARCHITECTURE.md) for the design.

## Quick start

Requires Node ≥ 20.11 and Docker (for Postgres).

```bash
npm install
cp .env.example .env               # then set VERIFY_TOKEN_SECRET and IP_HASH_SALT
npm run db:up                      # Postgres 16 on 127.0.0.1:5433
npm run db:migrate                 # apply migrations
npm run dev                        # http://localhost:3000
```

Scanning needs an account: open the app, choose **Try a scan**, and create one with an email and password. Each user sees only their own scans. Anyone signed in can change their password under **Account**.

### Admin

Create the first admin from the command line:

```bash
npm run admin:create -- admin@example.com        # prints a generated password once
ADMIN_PASSWORD='…' npm run admin:create -- you@example.com   # or choose it; also promotes an existing account
```

Admins get an **Admin** link in the header, which leads to:

- **Overview:** account and scan totals, failed scans, findings by severity, the most frequent findings, and recent activity.
- **Users:** search and filter; open an account to make or remove an admin, suspend or reactivate it, sign it out everywhere, set a new password, or delete it with its scans. Admins can also create accounts here.
- **Scans:** every user's scans, filterable by owner, type and status, with a read-only results view and delete.
- **Audit log:** every admin action, with who did it and when.
- **Settings:** the running configuration (moved here from `/settings`).

Admins cannot change their own role, suspend or delete themselves, so at least one admin always remains. To load demo scans into your account, sign up first, then run `SEED_USER_EMAIL=you@example.com npm run db:seed`.

**No Docker?** Run `npm run db:sqlite`, then set `DATABASE_URL="file:./dev.db"` in `.env`. Run `npm run db:generate` to switch back to Postgres.

**Optional AI threat summaries.** Set `LLM_PROVIDER=anthropic`, then authenticate with `ant auth login` (or set `ANTHROPIC_API_KEY`). Findings never depend on the model.

## Scripts

| Script | What it does |
|---|---|
| `npm run verify` | lint, typecheck, unit tests and production build |
| `npm test` | Vitest unit tests |
| `npm run build && npm run test:e2e` | Playwright smoke tests against `next start` (first time: `npx playwright install chromium`) |
| `npm run db:migrate:dev` | create a migration after editing `prisma/schema.prisma` |

## Scanning responsibly

- **Passive mode** only GETs public resources: the page, its same-site scripts, and well-known AI documents.
- **Active mode** sends a small, benign probe set to the AI endpoints it discovers. It requires two things:
  1. proof that you control the host (a DNS TXT record, a meta tag or a response header)
  2. explicit consent
- Only scan systems you are authorised to test.
