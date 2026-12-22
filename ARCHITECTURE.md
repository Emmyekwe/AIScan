# ScanAI: Architecture

ScanAI checks three kinds of target for AI-specific security risks and reports each finding with evidence, business impact, fix steps and a copyable patch:

- a website URL
- pasted or uploaded code
- an MCP or OpenAPI manifest

Findings are **deterministic**: no model is involved in deciding what is wrong. An optional LLM writes a narrative on top of findings that already exist.

```
Browser ──► Next.js App Router (src/app)
              │  pages: / (home), /signin, /signup, /scan*, /scans/[id]*, /account*, /rules, /admin/**†   (* signed in, † admin)   (server components + small client islands)
              │  api:   /api/scans, /api/scans/[id]{,/export,/summary,/checklist}, /api/verify
              ▼
           lib/api/http.ts      JSON-only bodies, size caps, rate limits, error mapping
              ▼
           lib/scanner/engine.ts ──► collect.ts ──► security/safeFetch.ts ──► target
              │                         (URL targets only; SSRF-guarded)
              ├─► rules/{web,active,code,manifest}.ts   pure functions: context → RawFinding[]
              ├─► scoring.ts                            0-100 risk, grade, checklist priority
              ▼
           lib/scans/repository.ts ──► Prisma ──► PostgreSQL (SQLite fallback)
              ▲
           lib/llm/{provider,anthropic}.ts   optional threat summary from redacted findings
```

## Accounts and sessions (`lib/auth`)

- **Sign-up and sign-in** are Server Actions (`app/actions/auth.ts`) behind `/signin` and `/signup`. Next checks the Origin of every Server Action, which covers CSRF.
- **Passwords** are hashed with Node's scrypt (N=2^15, r=8, p=1, 16-byte salt). Parameters are stored with the hash so they can be raised later. The only rule is length, 10 to 128 characters. Sign-in always runs one scrypt check, against a dummy hash if the email is unknown, and returns the same message either way, so responses don't reveal which emails have accounts.
- **Sessions** are a random 32-byte token in the `scanai_session` cookie (HttpOnly, SameSite=Lax, Secure in production, 14 days). Only its SHA-256 is stored in `Session`, so a database leak does not yield usable cookies. Sign-out deletes the row.
- **Rate limits.** Sign-in and sign-up attempts are limited per IP (`RATE_LIMIT_AUTH_PER_MIN`) and per email (half that).
- **Protected routes.**
  - `/scan`, `/scans/[id]` and `/settings` call `requireUser()`, which redirects to `/signin?next=…`. `safeNextPath` accepts only same-site paths, so `next` cannot be used as an open redirect.
  - Every `/api/scans*` and `/api/verify` route calls `requireCaller()`, which returns 401 without a session.
- **Per-user scoping.**
  - Every scan query filters by `userId`. Another user's scan id returns 404, never 403, so ids reveal nothing.
  - Host verifications belong to the user who completed them, and tokens include the user id. Proving ownership of a host therefore unlocks active scans only for you.

## Admin area (`/admin`, `lib/admin`, `app/actions/admin.ts`)

- **Roles.** `User.role` is `user` or `admin`. It is read from the database on every request, so a promotion or demotion takes effect on the next page load. Create the first admin with `npm run admin:create`. The password comes from `ADMIN_PASSWORD` or is generated, and is never passed as an argument.
- **Access checks.**
  - Every admin page calls `requireAdmin()`. Signed-out visitors are redirected to sign-in, and signed-in non-admins get a plain 404, so the area does not advertise itself.
  - Every admin Server Action calls `assertAdmin()` itself. A hidden page is not a security boundary, because actions can be invoked directly.
- **Unscoped reads** (`lib/admin/queries.ts`, `getScanUnscopedForAdmin`) are kept apart from the per-user repository, so user-facing code cannot reach them by accident.
- **Actions:**
  - create an account
  - make or remove an admin
  - suspend or reactivate: suspension sets `disabledAt` and deletes the user's sessions, and `getCurrentUser` ignores sessions of suspended users
  - sign out everywhere
  - set a new password, which also ends all of that user's sessions
  - delete an account, which cascades to its scans, sessions and verifications
  - delete a scan
- **Self-protection.** An admin cannot change their own role, suspend or delete themselves. Since whoever acts is an admin and stays one, the last admin cannot be removed.
- **Audit log.** Each action writes an `AuditLog` row in the same transaction as the change. The row records the actor (whose email is kept even after that account is deleted), the action, the target and a short detail. Passwords are never logged. The app has no way to edit or delete entries.
- **Destructive actions** use a two-step confirm. The first press explains the consequence and moves focus to the confirm button.

## Request flow (`POST /api/scans`)

0. **Authenticate.** No session means 401.
1. **Rate limit.** A token bucket keyed by a hashed requester identity: the API key if one is valid, otherwise the signed-in user. The check runs before parsing.
2. **Validation.**
   - The body must be `application/json`. This forces a CORS preflight for cross-site callers, which the API never approves, so other sites cannot drive scans (CSRF).
   - The body is capped at 320 KB and parsed with Zod.
   - URLs go through `publicUrlSchema`, then `resolvePublicAddresses`, so private targets are rejected before any database write.
3. **Active-mode gate.** Active checks require an explicit `consent` flag and a host verification less than 30 days old.
4. **Create the record.** A `Scan` row is written with status `running`. For pasted content, only its SHA-256 hash and byte size are stored, never the content.
5. **Run the engine** within a 25 s budget.
   - URL targets are collected first: the page, up to N same-site scripts, and well-known AI documents.
   - Active mode adds a bounded set of probes.
   - Then every applicable rule runs. Discovered OpenAPI/MCP documents also get the manifest rules.
6. **Persist** findings, the checklist and summary in one transaction. Evidence is redacted twice: once in the engine, once at the persistence boundary.

## Detection engine

| Analyser | Input | Technique |
|---|---|---|
| `rules/web.ts` | Response headers, HTML, same-site JS | Header parsing (CSP directives, CORS, HSTS, framing, Referrer-Policy), secret patterns, vendor API hosts, embedded system prompts |
| `rules/active.ts` | Probe exchanges (verified hosts only) | Origin reflection, 429/RateLimit presence, verbose errors, unauthenticated 2xx, canary system-prompt echo |
| `rules/code.ts` | Code snippet | **TypeScript compiler AST** for JS/TS (system-prompt taint, exec sinks); regex heuristics for Python and other languages |
| `rules/manifest.ts` | MCP configs / tool lists, OpenAPI JSON/YAML | Structural checks: version pinning, inline secrets, transport, filesystem scope, tool annotations, tool-poisoning phrases, auth/429 coverage |

Each rule is `{ meta: RuleMeta, check(ctx): RawFinding[] }`.

- **`meta`** holds the static parts: OWASP code, default severity and confidence, business impact, fix steps, patch and references.
- **`check`** is pure and synchronous, so rules are unit-tested directly through `runRules()` with fixture contexts. No network or database is involved.
- **Finding IDs** are a hash of rule, location and evidence, which makes results stable and de-duplicated.

The OWASP categories live in `scanner/owasp.ts` and use the **2025** list, the newest we could confirm. A revised list is a data change, not a refactor. LLM04 and LLM09 are marked *manual*: no static rule claims to detect them.

**Scoring.**
- Each finding is weighted by severity (40/20/8/3/0) and multiplied by a confidence factor (1/0.7/0.4).
- Repeat hits of the same rule decay as 1/n, so one noisy rule can't dominate.
- The total goes through `100·(1−e^(−x/60))`, so the score saturates below 100.
- Any critical finding grades the scan *Critical*.

## SSRF and outbound safety (`lib/security`)

- **Static policy** (`assertUrlPolicy`): http/https only, no embedded credentials, ports 80/443/8080/8443, a deny-list of internal hostnames. Literal IPs (including decimal, octal and hex forms, which WHATWG URL normalises) are checked against the IP policy.
- **IP policy** (`isBlockedIp`): the address must classify as global `unicast` in ipaddr.js, *and* fall outside an explicit deny-list. The list covers RFC 1918, loopback, link-local and metadata (169.254.169.254), CGNAT (100.100.100.200), ULA (fd00:ec2::254), multicast, documentation ranges, and NAT64/6to4 wrappers. IPv4-mapped IPv6 is unwrapped first.
- **DNS:** every answer must pass. A single private answer rejects the target, which stops multi-A rebinding.
- **Pinned connect:** `safeFetch` uses `node:http(s)` with a custom `lookup` that returns the already-vetted IP and re-checks the policy at socket time. A second, rebinding DNS answer can never be used. SNI and Host still carry the hostname.
- **Redirects** are followed by hand, at most 3, and every hop is re-validated with the full policy.
- **Responses** request `accept-encoding: identity` (no decompression bombs), stream with a byte cap (default 1 MB, 64–768 KB for probes and scripts) and stop at a hard timeout. No cookies or auth are ever forwarded.
- **Active probes** cover at most 1–3 endpoints, with 3 + burst (3–5) requests each. The CORS origin is reserved `.invalid`. The canary prompt asks the model to echo its instructions and has no side effects.

## Secrets and privacy

- `redact.ts` masks every match from `secretPatterns.ts`, keeping at most a 4-character prefix plus `[REDACTED:<type>]`. It covers:
  - vendor keys: Anthropic, OpenAI, AWS, Google, GitHub, Stripe, Slack, Hugging Face
  - JWTs, PEM blocks and Authorization headers
  - entropy-checked generic credential assignments
- Redaction is applied to evidence, locations, URLs (userinfo and sensitive query keys), collector notes, AI summaries and every log line (`logger.ts`).
- Sensitive headers (`authorization`, `cookie`, `x-api-key`, …) are replaced wholesale.
- Requester IPs and API keys are stored only as salted SHA-256 hashes.
- The settings page reports whether keys are configured, never their values.

## Persistence

Prisma models:

- `User`: email (unique, lower-cased), password hash, `role`, `disabledAt`, `lastSignInAt`; `AuditLog`: admin actions; `Session`: hashed token and expiry. Deleting a user cascades to their sessions, scans and verifications.
- `Target`: kind, redacted label, host, content hash and size
- `Scan`: owner (`userId`), status, mode, profile, score, grade, summaries, stats
- `Finding`: every field in the spec, plus `ruleId`
- `RemediationChecklist` and its `ChecklistItem` rows
- `VerificationToken`: per user and host, HMAC-derived token, method, `verifiedAt`

The schema avoids native enums and `@db.*` types, so `scripts/use-sqlite.mjs` can derive an SQLite schema for Docker-less development. Postgres is canonical: migrations live in `prisma/migrations`. Scan profiles are code configuration (`config/profiles.ts`), not database rows, so they are versioned with the rules they tune.

## Ownership verification

Each user and host pair gets a token: `HMAC-SHA256(VERIFY_TOKEN_SECRET, "scanai-verify:<userId>:<host>")`. Tokens are stateless and unguessable, and re-issuing returns the same token. Proof can come from any of three places:

- a TXT record at `_scanai-verify.<host>`
- `<meta name="scanai-verify">` on the homepage
- an `x-scanai-verify` header on the homepage

Tokens are compared in constant time. A verification is valid for 30 days.

## LLM assistance

`LLMProvider` exposes `status()` and `summarize()`. `NoopProvider` is the default. `AnthropicProvider` (enabled with `LLM_PROVIDER=anthropic`) works as follows:

- It calls `claude-opus-5-5` with a JSON-schema output format.
- Server-side refusal fallback is enabled (`fallbacks: "default"`).
- It sends only redacted, size-capped findings and validates the reply with Zod.
- The system prompt treats evidence as untrusted data, because evidence comes from the scanned target and could carry injection attempts.

Summaries are generated on demand from the results page, so they never slow a scan down.

## Frontend

- Server components fetch through the repository. Each data read calls `connection()` and renders inside `<Suspense>`.
- Client islands are limited to:
  - the scan launcher
  - the verification panel
  - the findings filter and drawer (a native `<dialog>`, so focus is trapped and restored)
  - the checklist
  - the AI summary panel
- The visual design is a restrained, light, high-contrast system: IBM Plex Sans and Mono, hairline rules, and one functional severity colour scale.

**Deliberate trade-off: Cache Components and Partial Prerendering are off.** Every page is per-request (database-backed), and PPR's static shell cannot carry the per-request nonce that `src/proxy.ts` puts in a strict CSP (`script-src 'self' 'nonce-…' 'strict-dynamic'`, no `unsafe-inline`). A security scanner should pass its own `HDR-CSP-*` rules. Other headers (HSTS, `X-Frame-Options`, Referrer-Policy, Permissions-Policy, COOP) are set in `next.config.ts`.

## Testing

- **`tests/unit`** (Vitest):
  - SSRF: IP classes, encoded hosts, DNS answers, metadata redirects, connect-time re-check, size cap. It runs a real loopback server through an injected resolver and policy.
  - Redaction.
  - Positive and negative fixtures for every rule family, plus the collector's passive/active request envelope.
  - Scoring, catalog integrity and ownership matchers.
- **`tests/e2e`** (Playwright) runs against `next start`:
  - the full code-scan flow: results, filters, drawer, copy patch, checklist persistence, JSON/Markdown export, and a check that no raw secrets are rendered
  - a manifest scan
  - API refusals of SSRF targets and non-JSON bodies
  - the rules and settings pages
  - CSP header shape
  - It makes no outbound network calls.

## Known limits / next steps

- Scans run synchronously in the request, which is fine within the 25 s budget. For multi-instance or long scans, move `runScan` to a queue; the `status` field already supports that.
- Rate limiting is in-memory per instance. Swap `MemoryTokenBucket` for Redis behind the same `RateLimitStore` interface.
- Python and other non-JS languages use regex heuristics, so confidence is lower than AST-backed findings. A tree-sitter backend would close the gap.
- There is no user authentication. Scans are visible to anyone who can reach the app, so deploy it behind SSO for team use.
