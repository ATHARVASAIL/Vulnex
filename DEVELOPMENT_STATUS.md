# VULNEX — Development Status

_Last updated: 2026-12-06 · **All 12 phases complete and reviewed** · Version **1.0.1**_

| Phase | Status |
|---|---|
| 1 — Architecture, folder structure, frontend setup, dashboard | ✅ Complete · ✅ Reviewed |
| 2 — Authentication, database, assessment management | ✅ Complete · ✅ Reviewed |
| 3 — Asset intelligence and vulnerability management | ✅ Complete · ✅ Reviewed |
| 4 — Scanner imports and normalisation | ✅ Complete · ✅ Reviewed (see below) |
| 5 — Correlation and deduplication | ✅ Complete · ✅ Reviewed (see below) |
| 6 — AttackGraph AI and graph visualisation | ✅ Complete · ✅ Reviewed (see below) |
| 7 — Claude AI Security Analyst | ✅ Complete · ✅ Reviewed (see below) |
| 8 — Risk intelligence engine | ✅ Complete · ✅ Reviewed (see below) |
| 9 — Evidence management | ✅ Complete · ✅ Reviewed (see below) |
| 10 — ReportForge | ✅ Complete · ✅ Reviewed (see below) |
| 11 — Collaboration, integrations, audit | ✅ Complete · ✅ Reviewed (see below) |
| 12 — Testing, hardening, deployment | ✅ Complete · ✅ Reviewed (see below) |

## Acceptance test: the 43-step plan (2026-12-06)

The full manual test plan (sign-in and two-step, demo workspace, assessments and every scanner import, duplicates, findings and risk, assets and the attack graph, evidence, AI, reports, team and roles, audit, integrations, lockout and the two-step policy) was run in a real browser against the **production configuration**:
- nginx with TLS on HTTPS;
- `ENVIRONMENT=production`;
- PostgreSQL 16;
- two API workers;
- the production frontend build.

**43/43 steps passed**, with 0 browser console errors and 0 server errors (5xx) in the API log. The only 4xx answers were the plan's own negative checks: wrong password and code, a demo edit, an HTML upload.

Highlights:
- Two-step sign-in was set up from Settings with an authenticator code; sign-in then asked for the code, and a wrong code was refused.
- Imports:
  - `burp.xml` showed one skipped record, and the same file again was "already imported";
  - Nuclei, Nmap, OpenAPI and CSV imported, and the Nmap import was undone;
  - with Nmap turned off in Integrations, its import was refused.
- Merge and unmerge.
- Confirm, then accept risk: a justification under 10 characters keeps *Accept* disabled; with an expiry date it saves.
- A CVSS vector computed 9.8 Critical. Risk context raised the contextual score from 52.2 to 66.2 while the official CVSS stayed 9.8.
- Attack graph: 8 nodes and 3 potential paths after rating the portal asset. *Evidence-confirmed* was refused until evidence was linked. PNG and SVG exported.
- Evidence:
  - a pasted request was shown with `[redacted]` and revealed with the audit notice;
  - a PNG previewed and an HTML file was refused;
  - editing kept version 1 in the history.
- A Technical VAPT report was created with 8 findings preselected, edited, sent for review, approved and locked. PDF (11 pages with contents), Word and Excel downloaded, and a file was issued with its SHA-256.
- Team and roles:
  - a new user got a one-time temporary password, was assigned as tester, was forced to choose a password (the policy refused one containing the user's name) and saw only the assigned assessment;
  - their comment with *Notify* reached the admin's bell;
  - an admin reset signed them out;
  - five wrong passwords locked the account;
  - requiring two-step sign-in sent them to the setup screen.
- The audit CSV contained sign-ins, imports, reveals and report events.

No application defects were found in this run. Every first-run failure was the test script's own selectors (for example, it expected a page change where the app shows an "Added …" notice, or tried to click a button that is correctly disabled).

## Release 1.0.1: large files (2026-12-06)

A 168.7 MB Burp Suite XML export was refused ("The file is larger than 25 MB"). Real exports with requests and responses are often that size, so the limit blocked normal use. Simply raising it wasn't safe: the parsers held the whole file in memory and built a full XML tree, which needs several times the file size.

**What changed**
- **Uploads stream to disk.** The multipart parser spools the file to a temporary file (`TMPDIR`; in production a disk volume, not the RAM-backed `/tmp`). The import reads it from there through `ImportSource`. The SHA-256 is computed in 1 MB chunks.
- **Streaming parsers.**
  - Burp Suite XML and Nmap XML are read element by element (`XmlStream`, defusedxml `iterparse`). Each issue or host is handed over and then dropped, with the same refusals as before: entity declarations, external references, nesting deeper than 200, malformed XML, the wrong root element.
  - Nuclei JSON Lines and CSV are decoded line by line with the same UTF-8/UTF-16 and binary checks.
  - Formats that are one document (Burp REST JSON, Nuclei JSON array, OpenAPI) are still read whole, up to `IMPORT_MAX_DOCUMENT_BYTES` (300 MB), with a message pointing to the streamed formats.
- **No limit by default.** `IMPORT_MAX_BYTES` and `IMPORT_MAX_FINDINGS` default to `0`, meaning no limit (a value between 1 and 9,999 is refused). The request-size middleware lets imports through when no limit is set, and `GET /importers` reports `max_bytes: null`, which the import page reads as "Any size". The page also says that large files take a minute or more.
- **Duplicate check first.** The same file imported again is answered before it is parsed: 0.6 s instead of a full parse.
- **nginx.** The import route has no body limit and streams the body to the API (`proxy_request_buffering off`), with a 300 s body timeout and an hour to process. Evidence uploads are allowed up to 101 MB. `proxy_request_buffering` moved out of the shared snippet, because nginx refuses a directive set twice.
- **Other limits that blocked real work**, raised:
  - evidence files 10 → 100 MB (PDF reports, large logs);
  - text evidence 2 → 10 million characters;
  - screenshot side 16,384 → 65,535 px (full-page captures are commonly 1,920 × 20,000+; still at most 100 megapixels);
  - no per-assessment evidence quota by default.
- **Left as they are, deliberately** (they protect usability rather than block work):
  - 1,000 findings per report;
  - 2,000 nodes in an attack graph and 1,000 findings per graph build;
  - 60 findings per AI analysis;
  - 50,000 rows per audit export.
- **Also fixed:**
  - a password piped to `create-user --password-stdin` from PowerShell kept a trailing carriage return;
  - the local Docker host ports can be set in `.env` (`API_PORT`, `WEB_PORT`, `DB_PORT`).

**Measured**

| Check | Result |
|---|---|
| 165 MB Burp XML, 3,000 issues with requests and responses (PostgreSQL, two workers) | **201 in 54 s** direct to the API; **20 s through nginx** in production mode; peak worker memory **269 MB**; no server errors; the findings list then answers in 0.05 s |
| The same file again | `already_imported` in 0.6 s |
| Parser memory, 48 MB Burp XML | whole-tree parser (old): 50 MB peak plus the file held in memory; streaming (new): **14 MB** |
| Backend pytest | SQLite **834 passed**, 24 skipped; PostgreSQL 16 **858 passed**; +9 tests (`test_large_imports.py`: no default limit, a 37 MB upload over the old cap, parser memory below half the file size, streamed XML still refusing entities, deep nesting and truncation, JSON Lines and CSV validation, operator caps, the document cap; plus a tall-screenshot test and a CRLF password test) |
| Frontend | **261 passed** (+1: a 168.7 MB file uploads when the server sets no limit); `tsc`, ESLint, build, `npm audit` clean |
| Playwright | development 9 passed, 1 skipped; production mode over HTTPS **10/10** |
| `ruff`, `pip-audit`, `shellcheck`, `actionlint`, both compose files | clean |

**Limits that remain:**
- Imports still run inside the request: a very large file holds the browser request and the assessment's import lock while it is processed (about a minute per 150 MB).
- The server needs free disk space for the uploaded file while it imports.
- The whole-document formats are capped at 300 MB by default.

## Phase 12 — what is implemented

**Rate limits shared by all workers**
- **Sign-in throttle in the database** (`services/throttle.py`, table `rate_counters`). It replaces the per-process limiter of Phase 2. It is a sliding-window estimate from two fixed windows, one row per key and window, and an upsert per failure (only failures are written; 2 % of writes prune old rows).
  - Sign-in and the second step: 10 failures per address in 5 minutes. The 11th attempt, even with the right password, gets 429 with `Retry-After`.
  - Password-checked account actions (two-step setup, turning it off, new recovery codes): 10 failures per person in 5 minutes.
  - Every worker and every server sharing the database sees the same counts. The account lockout (5 wrong passwords or codes) still applies on top.
- **API rate limit** (`core/apilimit.py`, middleware). 600 requests a minute per session and 120 per address without one (`API_RATE_LIMIT_PER_MINUTE`, `API_RATE_LIMIT_ANONYMOUS_PER_MINUTE`; 0 turns it off).
  - Over the limit: 429 `rate_limited` with `Retry-After`. Health checks and pre-flight requests are exempt.
  - The counter is in memory per worker (constant memory per key, at most 100,000 keys). nginx's `limit_req` zones are the shared limit in front of it.

**Two-step sign-in (TOTP)** (`services/mfa.py`, `core/crypto.py`, migration 0013)
- Standard authenticator codes (RFC 6238: 6 digits, 30 s, one step of clock drift), implemented in-house and checked against the RFC test vectors.
- Setup takes the password, then a QR code (SVG, drawn by segno on the server; the key is also shown to type) and a code.
- **Ten one-time recovery codes** are shown once and stored as SHA-256 only. New ones can be issued with the password and a code.
- The **secret is encrypted** with `DATA_ENCRYPTION_KEY` (Fernet; old keys in `DATA_ENCRYPTION_OLD_KEYS` still decrypt; `rotate-key` re-encrypts). It is never logged or audited, and never returned after setup.
- **Sign-in**: the password step returns a challenge (stored as a hash; five minutes, five tries, one open per person) instead of a session. `POST /auth/login/mfa` with a code or a recovery code completes it on any worker.
  - A code can be used once: a conditional update on the last used time step means racing requests get exactly one session.
  - Wrong codes count towards the account lockout.
- **Workspace policy** (`organizations.require_mfa`, *Team Management → Workspace security*). Only an administrator who has two-step sign-in may turn it on, and only when the key is configured. Anyone without it is held at a setup screen; the API answers 403 `mfa_setup_required` everywhere except `/auth/me`, the setup routes and sign-out.
- **Administration**:
  - A user's page shows *Two-step on*, and administrators can **reset** it (lost phone; sessions end).
  - CLI: `reset-mfa --email`, `generate-key`, `rotate-key`.
  - Every step is audited: `auth.mfa_enabled`, `_disabled`, `_failed`, `_recovery_used`, `_reset`, `workspace.security_updated`.
- Without a key, the feature says it is unavailable (503 `mfa_unavailable`) and everything else works. Production refuses to start without a key.

**Production settings guard** (`check_startup_safety`, extended)
- With `ENVIRONMENT=production` the API refuses to start unless all of these hold:
  - cookies are `Secure`;
  - the database is PostgreSQL;
  - `ALLOWED_HOSTS` is set without `*`;
  - every CORS origin is https;
  - `DATA_ENCRYPTION_KEY` is a valid key.
- `*` in CORS is refused in every environment.
- `ALLOWED_HOSTS` adds host-header checking (`TrustedHostMiddleware`). Version 1.0.0.
- `check-storage [--verify-hashes]` (CLI) confirms every evidence and report file the database refers to exists and, optionally, still matches its SHA-256.

**Web server** (`deploy/nginx/`)
- TLS template (Mozilla intermediate, TLS 1.2/1.3, HTTP → HTTPS, ACME webroot, unknown host names refused at the handshake).
- **Content-Security-Policy for the app**: own scripts and styles only, images also `data:`/`blob:` (graph PNG export), no framing, `upgrade-insecure-requests`. Plus HSTS, nosniff, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, COOP and CORP on every location.
- gzip compression.
- Shared `limit_req` zones (sign-in 30/min with bursts of 20; API 20/s with bursts of 60) and connection limits.
- Body limits and timeouts per route (1 MB; 26 MB imports; 11 MB evidence; 300 s for imports, AI, reports and the audit export).
- `X-Forwarded-For` replaced, not appended. Long caching for hashed assets only.

**Production Docker**
- `docker-compose.prod.yml` runs PostgreSQL, the API and nginx.
  - The API is read-only with tmpfs, drops all capabilities, has `no-new-privileges` and runs as a non-root user.
  - Database and API sit on an internal network without internet. AI needs the `public` network added, which is documented.
  - Health checks on the database and the API (the API's is in its image). The web server has none: its configuration is checked with `nginx -t` in CI, and the health URL is reached through it.
- `frontend/Dockerfile.prod`: Node build, then `nginx:1.27-alpine` with the templates.
- The backend image runs several workers, trusts forwarded headers only from the proxy, and hides the server header. Root `.dockerignore`.
- `deploy/.env.production.example`.

**Backups and restore** (`deploy/scripts/`)
- `backup.sh [--docker]`: database dump plus evidence and report files, `INFO` and a SHA-256 manifest, both parts test-read, private permissions, retention.
- `restore.sh BACKUP [--docker] --yes`: refuses a damaged backup; stops the web server; replaces database and files; migrates; checks storage against the database; restarts.
- Both pass shellcheck.

**Browser suite** (Playwright, `frontend/e2e/`, `npm run e2e`)
- Five specs, ten journeys:
  - sign-in errors, roles and sign-out;
  - assessment → import → finding → evidence → comment → report PDF;
  - the demo graph and risk, read-only;
  - a new account through temporary password, own password, two-step setup, sign-in with a code and a recovery code, and the admin reset;
  - security: cookie flags, CSRF and Origin checks, headers, every main page without console errors or **CSP violations**.
- The fixture fails a test on any unexpected console error or 4xx/5xx.
- `e2e/start-stack.sh` starts a fresh SQLite stack. `E2E_BASE_URL` points it at any deployment (the header test runs only over HTTPS).

**CI** (`.github/workflows/ci.yml`)
- Backend on SQLite (ruff, pytest, `pip-audit`).
- Backend on PostgreSQL 16 with migrations up, `alembic check`, down one, up.
- Frontend (tests, types, lint, build, `npm audit`).
- Playwright journeys with the report kept on failure.
- Deployment files: shellcheck; both compose files; building both production images; `nginx -t` on the rendered configuration inside the image; the API refusing unsafe production settings.

**Documentation**
- `docs/DEPLOYMENT.md`: requirements, configuration, TLS (Let's Encrypt or own CA, renewal), first start and first administrator, what nginx does, backups and restore, operations, AI egress, hardening checklist.
- `docs/SECURITY.md`: control matrix against Module L, threat model, residual risks.

**Frontend**: sign-in second step (code or recovery code, *Start over*); *Settings → Two-step sign-in* (set up, recovery codes, turn off); a forced setup screen when the workspace requires it; *Workspace security* card and *Reset two-step sign-in* on the team pages; `BUILT_PHASE = 12`; package version 1.0.0.

**Configuration**: `DATA_ENCRYPTION_KEY`, `DATA_ENCRYPTION_OLD_KEYS`, `ALLOWED_HOSTS`, `API_RATE_LIMIT_PER_MINUTE`, `API_RATE_LIMIT_ANONYMOUS_PER_MINUTE` (in both `.env.example` files and the dev compose file).

### Files

- Backend new:
  - `app/core/{apilimit,crypto}.py`;
  - `app/services/{throttle,mfa}.py`;
  - `app/models/security.py`;
  - `alembic/versions/0013_hardening.py`;
  - `tests/test_hardening.py` (10), `tests/test_mfa.py` (12).
- Backend changed:
  - `main.py`;
  - `core/{config,errors}.py`;
  - `api/deps.py`;
  - `api/v1/{auth,collaboration}.py`;
  - `schemas/{auth,collaboration}.py`;
  - `services/{auth,team}.py`;
  - `models/{identity,__init__}.py`;
  - `cli.py`;
  - `requirements.txt` (`cryptography` 51, `segno`), `requirements-dev.txt` (`pip-audit`);
  - `Dockerfile`, `.env.example`;
  - tests adjusted (`conftest.py` gains `own_sessions`; `test_auth`, `test_platform`, `test_collaboration`, `test_collaboration_review`, `test_reports`, `test_attack_graph`, `test_review_phase3`).
- Backend removed: `app/core/ratelimit.py` (the per-process limiter).
- Frontend:
  - `api/{types,endpoints}.ts`;
  - `app/{AuthContext.tsx,App.tsx,modules.ts}`;
  - `features/auth/{LoginPage,MfaSetup}.tsx`;
  - `features/settings/{SettingsPage,TwoStepCard}.tsx`;
  - `features/team/{TeamPage,UserPage}.tsx`;
  - `test/phase12.test.tsx` (7);
  - `playwright.config.ts`, `e2e/*`, `package.json`, `tsconfig.json`, `vite.config.ts`, `Dockerfile.prod`.
- Root:
  - `docker-compose.prod.yml`;
  - `docker-compose.yml` (encryption key);
  - `.env.example`, `.dockerignore`, `.gitignore`;
  - `.github/workflows/ci.yml`;
  - `deploy/{nginx/*,scripts/*,.env.production.example}`;
  - `docs/{DEPLOYMENT,SECURITY}.md` (new), `README.md`, this file, `docs/{ARCHITECTURE,ROADMAP}.md`.

## Phase 12 verification (2026-12-06)

| Check | Result |
|---|---|
| Backend pytest — SQLite | **819 passed**, 23 skipped (PostgreSQL-only concurrency tests); was 797. +22 new: the shared throttle (window arithmetic, two app instances sharing one count, the right password held off while blocked, per-person keys), the API limit (session and address keys, exemptions, 429 shape), production guards and trusted hosts, `check-storage`; two-step: RFC 6238 vectors, setup, sign-in, replay, recovery codes, challenge expiry and tries, lockout, disable and new codes, policy, admin reset, CLI `rotate-key`/`reset-mfa` |
| Backend pytest — PostgreSQL 16 | **842 passed** (was 820) |
| Migration 0013 | SQLite (migration and drift tests) and the PostgreSQL load database: upgrade, `alembic check`, downgrade to 0012, re-upgrade in about 5 s |
| `ruff check`, `ruff format --check`, `pip-audit` | clean, 0 known vulnerabilities (after upgrading `cryptography` to 51, see below) |
| Frontend vitest / `tsc -b` / ESLint / `vite build` / `npm audit` | **257 passed** (was 250) / clean / clean (0 warnings) / OK / 0 vulnerabilities |
| Playwright suite | **9 passed, 1 skipped** on the development stack (the header test needs HTTPS); **10/10 over HTTPS in production mode** (PostgreSQL, two workers, nginx with TLS, `ENVIRONMENT=production`), 0 CSP violations, 0 console errors |
| Live probe, Phase 12 (PostgreSQL, two workers) | **29/29**, including:<br>• 12 wrong sign-ins from one address across both workers: 10 × 401, then 429; the right password is also held off, with `Retry-After`; one counter row.<br>• The two-step secret is stored encrypted, recovery codes only as hashes.<br>• The password step gives a challenge, not a session; the second step works on the other worker; one open challenge per person; **a used code is refused (replay)**.<br>• **One recovery code raced six times: exactly one session; one fresh code raced six times: exactly one session**.<br>• Five wrong codes lock the account.<br>• An admin without two-step can't require it; with the policy on, others are held at setup on every route while `/auth/me` explains why, and another workspace is unaffected.<br>• Admin reset; audit entries for every step; no secret or recovery code in the audit trail; no server tracebacks |
| Live probe, Phase 11 re-run on the load database | **110/110** (all earlier checks still pass with the new middleware and migration) |
| Production mode | Starts only with every guard satisfied (each refusal checked); nginx accepts the rendered configuration (`nginx -t`); the app, API and downloads work over HTTPS through it |
| Backups | Backup → wipe → restore round trip on PostgreSQL with evidence and report files: data, files and checksums back; **a tampered or truncated backup is refused** before anything is touched |
| Deployment files | `docker compose config` valid for both compose files; shellcheck and actionlint clean |
| Browser scripts Phases 1–11 on fresh stacks | all 13 passed; the only 4xx were the scripts' deliberate negative checks |

Found and fixed while building:
- **`cryptography` 46 had published advisories** (`pip-audit`); upgraded to 51.0.1.
- Two PostgreSQL report tests raced threads on **one shared test session** ("session in prepared state"). They now get a session per request (`own_sessions` fixture); 5/5 repeated runs pass.
- The workspace-security card briefly showed the old setting after saving; it now uses the server's answer.
- nginx: a duplicate `proxy_read_timeout` (moved to the server level); IPv6 listeners failed where IPv6 is off (removed and documented); misleading `/docs` locations (the API's docs are at `/api/docs` and off in production) removed.
- The web image's health check used a `wget` that couldn't be verified here; removed. CI runs `nginx -t` on the rendered configuration instead, and `/api/v1/health` is reachable through nginx for outside monitoring.
- Tests from Phases 3 and 6 inserted organisations through the ORM in old-migration tests; they now insert only the columns those migrations had.

## Phase 12 review (2026-12-06)

Re-read every Phase 12 file against the ten review points: the throttle, API rate limit, encryption, two-step sign-in, the auth routes and gates, the start-up guard, the CLI, migration 0013, the frontend sign-in, setup, settings and team screens, the nginx template, both compose files, the Dockerfiles, the backup and restore scripts, the CI workflow and the Playwright suite. Then exercised the fixes:
- live on PostgreSQL with two workers;
- through the real nginx configuration over HTTPS;
- in every browser script.

Each fix has a regression test that fails on the old code (checked by putting the old code back). R3 is the exception: it is a race that needs PostgreSQL, and its test passes there.

| # | Severity | Area | Defect | Fix | Regression test |
|---|---|---|---|---|---|
| R1 | **Medium** | Abuse protection | **Made-up session cookies dodged the API rate limit.** The limiter keys on a digest of the session cookie, which is only checked later, so sending a new random cookie with each request gave each request a fresh 600-a-minute bucket: no limit at all, from one address | Requests carrying a session cookie also count against a per-address ceiling of ten sessions' worth (6,000 a minute by default), so an office behind one address works while cookie rotation is capped. Anonymous requests keep their own limit | `test_made_up_session_cookies_cannot_dodge_the_rate_limit` |
| R2 | **Medium** | Availability / operability | **A missing, changed or malformed encryption key answered 500.** After a restore with the wrong `DATA_ENCRYPTION_KEY`, or with a typo in `DATA_ENCRYPTION_OLD_KEYS`, everyone with two-step sign-in got a server error at the second step, and setup failed the same way | Decryption failures become 503 `mfa_unavailable` with a message that says the key doesn't match and that an administrator can reset two-step sign-in; logged for the operator. An invalid old key makes the feature report itself unavailable, and production refuses to start with one | `test_a_wrong_encryption_key_at_sign_in_is_503_not_500`, `test_a_malformed_old_key_makes_two_step_unavailable_not_500`, `test_production_refuses_a_malformed_old_key` |
| R3 | Low | Integrity | **Double submission issued two sets of recovery codes.** Two confirmations at once (a double click, two tabs) both succeeded; the second replaced the first's codes, so the codes shown could already be invalid. *New recovery codes*, turning off and the administrator reset had the same race | The account row is locked and re-read before each of these changes | `test_confirming_setup_twice_at_once_keeps_one_set_of_recovery_codes` (PostgreSQL) |
| R4 | Low | Correctness | A recovery code typed without dashes that happened to be all digits (the alphabet includes 2–9) was taken for an app code and refused | Only six-digit input is treated as an app code | `test_a_recovery_code_made_only_of_digits_still_works` |
| R5 | **Medium** | Frontend–backend integration | **Account checks that start mid-session broke every page.** When an administrator started requiring two-step sign-in, people already signed in got "Your workspace requires two-step sign-in" as an error on each page until they reloaded. A new temporary password set while signed in did the same | The API client announces 403 `mfa_setup_required` / `password_change_required`; the app re-reads the account and shows the setup or password screen | `shows the two-step setup screen when the workspace starts requiring it mid-session` (UI) |
| R6 | Low | Performance | **The team list read every finding in the database** to count each person's open findings (no index led with the owner): about 180 ms on the 507,000-finding load database, and 7 s observed twice when other work loaded the disk | Migration 0014 adds a partial index on owned findings (`owner_id, status`); the same query now takes 0.2 ms | `test_findings_are_indexed_by_owner`; `alembic check` clean |
| R7 | Low | UX / deployment | **Errors nginx itself produces were HTML** (body too large, its rate limit, API unreachable), so the app showed "Request failed (413)." Plain-HTTP requests for unknown host names were redirected rather than refused | JSON error answers for 413, 429 and 502–504 in the API's error shape, with security headers and `Retry-After`. A default server on port 80 closes unknown-host connections. The client also maps body-less errors to readable messages | `gives a readable message when an error has no JSON body` (UI); checked against nginx (413 JSON, 429 JSON, 503 JSON when the API is down, empty reply for an unknown host) |
| R8 | Low | Tooling | `npm run lint` covered only `src/`, so the Playwright specs and configuration weren't linted in CI | Lints the whole frontend | CI step |

Checked and found correct:
- **Throttle arithmetic** (sliding window, `Retry-After`), only failures written, the right password held off while blocked.
- **Second step**: wrong codes feed the account lockout and the per-address throttle; counters reset only after both steps; challenges hashed, single-use, five tries, one per person.
- **Replay**: a used time step can't be reused (conditional update, raced in the live probe).
- **Gates**: `account_ready` is on every authenticated route by default; the setup routes skip only the two-step gate.
- **Proxy**: the forwarded address is replaced, not appended, by nginx.
- **Containers**: the production compose file keeps the database and API off the internet; the API container is read-only with no capabilities.
- **Restore** verifies the manifest before touching anything.
- **Frontend–backend contract**: every two-step and workspace-security field is typed on both sides and exercised in the browser over HTTPS.
- Accepted, not changed: the per-worker API limit multiplies with workers (documented; nginx is the shared ceiling); there is no CAPTCHA, so lockout can still be triggered on purpose.

Files changed by the review:
- Backend:
  - `core/{apilimit,crypto}.py`, `main.py`, `services/mfa.py`, `models/vulnerability.py`;
  - `alembic/versions/0014_owner_index.py` (new);
  - `tests/test_hardening_review.py` (new, 7 tests).
- Frontend:
  - `api/client.ts`, `app/AuthContext.tsx`, `package.json` (lint scope);
  - `test/phase12review.test.tsx` (new, 3 tests).
- Deployment: `deploy/nginx/vulnex.conf.template`, `deploy/nginx/snippets/security-headers-api.conf` (new).
- Docs: `docs/{SECURITY,DEPLOYMENT,ARCHITECTURE}.md`, this file.

### Release 1.0.0 preparation (after the review)

- **README** rewritten for GitHub: overview, features by engine, six screenshots from the demo workspace (`docs/images/`), principles, quick start, architecture diagram, security, configuration, CLI, testing, structure.
- **New documents**:
  - The detailed module walkthroughs moved to `docs/USER_GUIDE.md`.
  - `LICENSE` (MIT; change it if you prefer another), `SECURITY.md` (private vulnerability reporting), `CONTRIBUTING.md`, `CHANGELOG.md`.
  - Issue and pull-request templates, Dependabot, `.editorconfig`, `.gitattributes`.
- **The app no longer mentions build phases**: the sidebar shows `VULNEX v1.0.0` (from `package.json`), and the empty-state texts that said "arrives in Phase N" now describe what to do.

### Verification after fixes

| Check | Result |
|---|---|
| Backend pytest — SQLite | **825 passed**, 24 skipped (PostgreSQL-only concurrency tests); was 819 + 23. +7 review tests (one PostgreSQL-only) |
| Backend pytest — PostgreSQL 16 | **849 passed** (was 842) |
| Migration 0014 | SQLite (migration and drift tests) and the PostgreSQL load database: upgrade 0.9 s, `alembic check` clean, downgrade, re-upgrade |
| `ruff check`, `ruff format --check`, `pip-audit` | clean, 0 known vulnerabilities |
| Frontend vitest / `tsc -b` / ESLint (now the whole frontend) / `vite build` / `npm audit` | **260 passed** (was 257) / clean / clean / OK / 0 vulnerabilities |
| Playwright | development stack: 9 passed, 1 skipped (header test needs HTTPS); **production mode over HTTPS through nginx: 10/10**, 0 CSP violations |
| Live probes (PostgreSQL, two workers) | Phase 12: **29/29**; Phase 11 on the load database: **110/110** (team list 99 ms) |
| nginx | `nginx -t` on the rendered template; JSON 413, 429 and 503 answers with security headers; unknown host on port 80 refused |
| Browser scripts Phases 1–11 | all 13 passed on fresh stacks; the only 4xx were the scripts' deliberate negative checks |
| `actionlint`, `shellcheck` | clean |

## Phase 11 — what is implemented

**Team management** (`/team`, *People* tab; administrators and security managers read, administrators change)
- People list with search (name or e-mail), role and status filters, pagination: role, status (active, deactivated, locked, temporary password), assessments, open findings owned, last sign-in.
- **New user**: e-mail, name and role; the password may be left empty, and the server then generates a **temporary password** (four groups of five characters from an alphabet without look-alikes), shown once in a dialog with *Copy*. A password the admin types is temporary too. Either way the person must choose their own at the first sign-in.
- **User page** (`/team/users/:id`): account facts, findings owned, role, **assessment assignments** (assign to an active assessment with a role, change the role, remove), recent activity from the audit log, and actions: *Edit* (name, role), *Reset password* (new temporary password, all sessions ended, lockout cleared; not for yourself — use Settings — and not for deactivated accounts), *Sign out everywhere*, *Deactivate* / *Reactivate*.
- **Temporary-password gate**: `users.must_change_password`. While it is set, every API route except `/auth/me`, `/auth/change-password` and logout answers 403 `password_change_required`, and the app shows only a *Choose your own password* screen. Changing the password clears it. The CLI gains `set-password --temporary`.
- *My work* tab (everyone): your assessments with your role, and the findings you own, earliest due first.

**RBAC** (unchanged model, new surfaces): `Me.permissions` gains `view_team` and `view_audit_log` (org-wide roles). Viewers and analysts see only *My work*; the *Integrations* switches are for administrators.

**Finding ownership and remediation**
- `vulnerabilities.remediation_due_date` (form field, 2000-01-01 to five years ahead, checked only when changed). **Overdue** = due date before today (UTC), status open, confirmed or retest required, not a merged duplicate; shown on the finding ("— overdue"), in lists ("Overdue · date") and counted.
- Findings list: *Owner* filter (anyone, assigned to me, unassigned, a person), *Overdue* checkbox, *Due date* sort, an *Owner · due* column, and **bulk assignment**: tick findings (or the page), choose a person (assessment members who can own findings, or yourself) or *Unassigned*. `POST /assessments/{id}/findings/assign`, at most 200 findings, write-findings right; rows are locked, each change audited (`vulnerability.updated`, `bulk: true`), the new owner notified once.
- **Remediation card** on each assessment: open, overdue, due within 14 days, without a due date, unassigned; open and overdue per owner (linked to their filtered list); the most overdue findings with days late.
- Demo workspace: due dates by severity (critical 14, high 30, medium 60, low 90 days from first seen) and two sample comments.

**Analyst comments on findings** (`comments` table, `entity_type = vulnerability`, new `edited_at`)
- *Comments* card on each finding: list (paginated), write (up to 5,000 characters), *Notify someone* (up to 10 people who can see the assessment), edit and delete your own (marked "edited"); leads and org-wide roles may delete any. Testers, reviewers, leads and org-wide roles comment; observers read. Archived assessments: read-only (409).
- Text is masked like evidence for readers who may not reveal evidence; markup is shown as text. Comments are deleted with their finding and audited (`vulnerability.commented`, `comment_edited`, `comment_deleted`).

**Notifications** (`notifications` table; bell in the top bar)
- Kinds: finding assigned to you, comment on a finding you own, someone asked for your attention (notify), you were added to an assessment, a report sent for review (the assessment's reviewers and leads), your report approved.
- Only active people in the same workspace are notified, never the person who acted, never in the demo. Titles are masked and cut to 300 characters. The list re-checks that you can still see the assessment, so removing someone hides its notices.
- The bell polls the unread count every 60 seconds and when the window regains focus; the panel lists the newest, links to the item and marks read (one or all). `prune-notifications --days 180` deletes old ones.

**Activity history and the audit log viewer** (*Audit log* tab; org-wide roles, own workspace only)
- Filters: text in the summary, action (exact, or a family such as `vulnerability.`), entity type, person, *system only*, assessment, date range; facets for the filter menus. Each entry opens to show its details, **masked** (recursively).
- **Export CSV** of the filtered entries, newest first, at most 50,000 (the tab says when the filter matches more): UTF-8 with BOM, every cell that starts with `= + - @`, tab or CR prefixed with `'`, `no-store`. The export is itself audited (`audit.exported`, with the filters and row count).
- Finding pages, user pages and the assessment's activity tab read the same trail.

**Integrations page** (`/integrations`) and the importer registry
- `services/integrations.py` is the registry: Burp Suite, Nmap, Nuclei, OpenAPI and CSV, each with vendor, summary, formats (importer, extensions, how to export the file) and `mode = file_import`, `live = false` — the page says "Live integrations: none" and labels each card **File import**. Adding a format is one registry entry plus an importer; a future live connector would add a mode without changing the core.
- Per card: imports, findings created, failed files and last import (from import jobs, only in assessments you can see), *How to export the file(s)*, *Import a file* (opens the import page with that format chosen).
- Administrators can **turn imports of a format off** for the workspace (`PATCH /integrations/{key}`, audited only when it changes; the organisation row is locked so racing switches store one row and one entry). The import page then shows it as "(turned off)" and the server refuses such imports (409).

**Schema** (migration 0012): `users.must_change_password`; `vulnerabilities.remediation_due_date` with indexes (assessment + due, assessment + owner); `comments.edited_at`; audit indexes (org + action + time, org + actor + time, entity); new `notifications` (user, kind, title, entity, assessment, actor, read time; indexes by user and time, by user and read state). Full downgrade.

**API** (new): `/team/users` (list), `/team/users/{id}` (detail), `/assignable-assessments`, `/reset-password`, `/sign-out`; `POST /users` now returns the temporary password once; `GET/POST /vulnerabilities/{id}/comments`, `PATCH/DELETE /finding-comments/{id}`; `/assessments/{id}/mention-candidates`, `/findings/assign`, `/remediation`; `/notifications`, `/notifications/unread-count`, `/notifications/read`; `/audit-logs`, `/audit-logs/facets`, `/audit-logs/export`; `GET /integrations`, `PATCH /integrations/{key}`. Finding list gains `assigned_to_me`, `unassigned`, `overdue` and sort `due`; finding permissions gain `comment`; `GET /importers` gains `enabled`.

**Files**
- Backend:
  - `services/{collaboration,notifications,team,integrations,audit_view}.py`, `api/v1/collaboration.py`, `schemas/collaboration.py`, `alembic/versions/0012_collaboration.py` (new)
  - `models/{identity,vulnerability,collaboration,enums,__init__}.py`, `core/{errors,config}.py`, `api/deps.py`, `api/v1/{__init__,auth,users,vulnerabilities,imports}.py`, `schemas/{auth,vulnerability,imports}.py`
  - `services/{auth,users,vulnerabilities,assessments,demo_seed}.py`, `services/reportforge/service.py`, `services/vulniq/ingest.py`, `cli.py`
  - `tests/test_collaboration.py` (new, 25 tests), `tests/test_vulnerabilities.py`
- Frontend:
  - `features/team/{TeamPage,UserPage,AuditLogTab,dialogs}.tsx`, `features/auth/ForcedPasswordChange.tsx`, `features/vulnerabilities/CommentsCard.tsx`, `features/assessments/RemediationCard.tsx`, `components/layout/NotificationBell.tsx` (new)
  - `features/integrations/IntegrationsPage.tsx` (replaces the placeholder), `features/vulnerabilities/{VulnerabilitiesPage,FindingsTable,VulnerabilityDetailPage,VulnerabilityFormPage,validation}.ts(x)`, `features/assessments/AssessmentDetailPage.tsx`, `features/imports/ImportPage.tsx`, `features/settings/SettingsPage.tsx`, `components/layout/TopBar.tsx`, `components/ui/form.tsx` (dialogs in a portal)
  - `api/{types,endpoints}.ts`, `app/{App,AuthContext,modules}.ts(x)`, `package.json`
  - `test/phase11.test.tsx` (new, 15 tests), `test/{fixtures,phase4}.ts(x)`
- Root: `README.md`, `DEVELOPMENT_STATUS.md`, `docs/{ARCHITECTURE,ROADMAP}.md`

## Phase 11 verification (2026-12-05)

| Check | Result |
|---|---|
| Backend pytest — SQLite | **792 passed**, 22 skipped (PostgreSQL-only concurrency tests); was 767 + 22. +25 in `test_collaboration.py`: the temporary-password gate (every route, uploads, `/auth/me` and change-password open), generated and admin-chosen temporary passwords, reset (sessions, lockout, not self, not inactive), sign-out everywhere, the team list and detail (filters, isolation, rights), assignable assessments; comments (rights by role, masking, notify rules, edit and delete rights, archived, deletion with the finding); bulk assignment (rights, owners who can't own, other assessments, limits, audit, one notification); due dates (range, overdue rule, filters, sort, summary); notifications (who, never the actor, never in the demo, visibility after removal, mark read, prune); report review and approval notices; the audit viewer (rights, filters, prefix, masking, facets, export escaping, BOM, cap, audited); integrations (registry, honest labels, switch rights, demo, enforcement at import, stats scoped to visible assessments) |
| Backend pytest — PostgreSQL 16 | **814 passed** (was 789) |
| Migration 0012 | SQLite (migration and drift tests) and the PostgreSQL load database: upgrade, downgrade to 0011, re-upgrade, `alembic check` clean (18 s on the 507,664-finding database) |
| `ruff check`, `ruff format --check`, `pip-audit` | clean, 0 known vulnerabilities |
| Frontend vitest | **247 passed** (235 at the start; 3 placeholder tests retired, +15 in `phase11.test.tsx`: the forced password screen, team list and new-user dialog with the one-time password, user page actions and assignments, *My work*, the audit log filters and export, the integrations page (honest labels, switch, turned-off import), comments and notify, the bell, bulk assignment, due dates and overdue, the remediation card, and dialogs rendering outside cards) |
| `tsc -b`, ESLint (0 warnings), `vite build`, `npm audit` | clean, 0 vulnerabilities |
| Live probe (PostgreSQL, uvicorn with two workers) | **103/103**, covering:<br>• Temporary passwords: never in the audit trail or stored in clear; every route but `/auth/me` refused (403 `password_change_required`), uploads too; the temporary one can't be kept; reset ends sessions; admin-chosen passwords are temporary.<br>• Team routes: other workspace 404, analysts 403, no CSRF token or foreign Origin 403, unknown fields 422.<br>• Comments: observer reads but can't write; a token in the text masked for observers; isolation on read, write, edit and delete; notify limited to people who can see the assessment (≤10); markup stored as text; **six parallel deletes: one 204, five 404**.<br>• Notifications: the author isn't notified; removed from the assessment → its notices and unread count disappear; someone else's can't be marked read.<br>• Bulk assignment: rights, owners who can't own, a finding from another assessment refused with nothing changed; **eight racing assigns: all 200, one consistent owner, audit entries equal the changes reported**.<br>• Integrations: **eight racing *turn off*: one stored row, one audit entry**; the turned-off import refused (409); another workspace unaffected; every entry `file_import`, not live.<br>• Audit log: analysts and leads 403; another workspace sees none of it; prefix filter; masked details; SQL-like search is text; CSV export `no-store`, **no cell starting with a formula character** (an assessment named `=HYPERLINK(…)` and a user named `@SUM(…)` came out quoted); no secret in the export; export audited.<br>• No server tracebacks |
| Load (507,664 findings, 302,000 audit entries) | audit log first page 50 ms, text search 0.16 s, action family 38 ms, facets 78 ms; **full export capped at 50,000 rows in 2.5 s** (10.8 MB); remediation summary of the largest assessment 51 ms; findings by due date 58 ms; overdue filter 17 ms; team list 88 ms; integrations with statistics 16 ms; notifications 16 ms |
| Browser E2E Phase 11 (live API) | Passed: create an assessment and import; **create a user with a generated temporary password**, assign her to the assessment; **she signs in, sees only the password screen, the API refuses her (403), she chooses her own and the app opens with the assignment notice**; bulk-assign the findings to her; set a past due date ("overdue"), the remediation card shows "4 days late"; she sees it in *Assigned to me*, comments, notifies the admin and edits the comment; the admin's bell links to it; audit log filtered by family and person, **CSV export downloaded and checked**; integrations: turn Nmap off, the import page and the API refuse it (409), turn it on; **reset her password: her session ends**; a viewer sees only *My work*, no switches, the audit log refused, the demo remediation card and sample comments read-only. No console errors; the only 4xx were the deliberate 409 and the 401 after the reset |
| Browser E2E Phases 1–10 re-run on fresh stacks | all passed after the two fixes below (the Phase 4 script now follows a card's *Import a file* on the new Integrations page); the only 4xx were the scripts' deliberate negative checks |

Found and fixed while building:
- **Dialogs opened from a card could be covered by the next card** (usability, visible in Phase 11): cards fade in with an animation that keeps them a stacking context, so a dialog rendered inside one (e.g. *Add evidence* on a finding) was painted under the new *Comments* card below it, which swallowed the click on *Add evidence*. Dialogs now render into `<body>` through a portal; a UI test checks it. The Phase 9 browser script found it.
- **The import page could say "Choose an assessment."** when *Import* was pressed before the assessment list had loaded, even with `?assessment=` in the link (the preselection is checked against that list). *Import* now waits for the list. The Phase 10 browser script hit it once.
- `GET /users` must never carry a field named like a password, so the gate's flag lives on `/auth/me` (`must_change_password`), not on the user record.
- The integrations page crashed on an entry without formats; guarded.
- The Phase 4 browser script followed the old placeholder's single link on `/integrations`; it now uses a card's *Import a file*.

## Phase 11 review (2026-12-05)

Re-read every Phase 11 file (team, collaboration, notifications, audit viewer, integrations, the router, schemas, migration 0012, the temporary-password gate and its wiring, the finding and report hooks, the demo seed) and the frontend's team, audit, integrations, comments, bell, remediation and forced-password screens, against the ten review points. Then exercised the fixes on PostgreSQL with two workers (live probe) and in every browser script. Each fix has a regression test that fails on the old code (checked by putting the old code back), except R5, whose UI test fails without its fix.

| # | Severity | Area | Defect | Fix | Regression test |
|---|---|---|---|---|---|
| R1 | **Medium** | Session security | **The notification bell defeated the idle timeout.** It asks for the unread count every minute, and every authenticated request refreshes the session's last-seen time, so a signed-in tab left open in the foreground kept its session alive until the 12-hour absolute limit instead of ending after 2 idle hours (A3) | The unread-count poll no longer counts as activity (`BACKGROUND_PATHS` in `api/deps.py`; `resolve_session(touch=False)`). Opening the panel or anything else the person does still counts. Once the session is idle past the timeout, the next poll gets 401 and the app returns to sign-in | `test_the_notification_poll_does_not_keep_an_idle_session_alive`; live probe: four polls across both workers left the clock unchanged, a real request moved it |
| R2 | Low | Account security | **Temporary passwords never expired.** A password handed over by an administrator and never used stayed valid indefinitely, so a leaked hand-over message (chat, ticket, e-mail) stayed exploitable | Unused temporary passwords stop working after `TEMPORARY_PASSWORD_DAYS` (default 7, 1–90). Signing in with an expired one is refused with `temporary_password_expired` and "ask an administrator for a new one" (the password was right, so saying why leaks nothing); it isn't counted as a failed guess and is audited. The team list and user page mark it *Temporary password expired — reset it*. A person's own password never expires | `test_an_unused_temporary_password_expires`, `test_a_temporary_password_inside_its_window_and_an_old_own_password_still_work`, 1 UI test; live probe |
| R3 | Low | Isolation hygiene | Editing or deleting a comment **locked its row before checking access**, so a request naming another workspace's comment briefly locked it (and waited if it was locked) before answering 404 — the pattern the Phase 5 review removed from merges | Access is checked first; only then is the comment locked (and re-read, so a concurrent delete is a 404) | `test_a_comment_the_caller_cannot_see_is_never_locked` (PostgreSQL: the request no longer waits on a held lock), `test_comment_edits_and_deletes_still_work_after_the_reorder` |
| R4 | Low | UX | A notice for **several findings assigned at once** opened the assessment page, not the findings | It opens the findings list filtered to that assessment and *Assigned to me*, earliest due first | 1 UI test |
| R5 | Low | UX | The audit log's *Person* filter lists the first 100 people; a person chosen from further down (e.g. a link with `actor=`) showed as a blank selection while the list was filtered by them | The chosen person stays selected as *Chosen person* | 1 UI test |

Checked and found correct:
- **The temporary-password gate covers every route**: a new structural test walks all API routes and fails if any route other than sign-in, sign-out, `/auth/me` and change-password lacks the gate, so routes added later are gated by default (`test_every_route_sits_behind_the_temporary_password_gate`).
- **Rights and isolation** on every Phase 11 route (team, comments, assignment, remediation, notifications, audit, integrations), re-checked by the live probe: other workspaces 404, analysts and leads 403 where org-wide or administrator rights are needed, observers read comments but don't write, demo read-only, archived assessments 409.
- **Secrets**: temporary passwords are in no audit entry, log or response other than the one-time one; comment text, notification titles, audit summaries and details are masked; the CSV export escapes formula characters.
- **Concurrency**: bulk assignment, comment deletion and the integration switch under parallel requests on two workers (one consistent owner; one deletion; one stored row and one audit entry).
- **Database**: migration 0012 unchanged by the review (upgrade, downgrade, re-upgrade and `alembic check` on the load database); notifications and comments go with their assessment (cascade); indexes serve the audit filters, the due-date sort and per-user notifications (timings in the verification table above).
- **Frontend–backend contract**: new fields (`temporary_password_expired`, notification kinds and links) typed on both sides; every Phase 11 screen exercised against the live API in the browser run.
- Accepted, not changed: *Notify someone* shows the names (not e-mails) of administrators and managers to testers, because they can be notified about the assessment; owners who leave an assessment or are deactivated keep their findings until someone reassigns them (as since Phase 3); a person can notify at most 10 people per comment, with no per-day cap.

Files changed by the review:
- Backend: `api/deps.py`, `core/{config,errors}.py`, `services/{auth,team,collaboration}.py`, `schemas/collaboration.py`, `.env.example`; `tests/test_collaboration_review.py` (new, 6 tests)
- Frontend: `components/layout/NotificationBell.tsx`, `features/team/{TeamPage,UserPage,AuditLogTab}.tsx`, `api/types.ts`, `test/phase11.test.tsx` (+3)
- Docs: `README.md`, `DEVELOPMENT_STATUS.md`, `docs/ARCHITECTURE.md` (A3, A33)

### Verification after fixes

| Check | Result |
|---|---|
| Backend pytest — SQLite | **797 passed**, 23 skipped (PostgreSQL-only concurrency tests); was 792 + 22. +6 review tests |
| Backend pytest — PostgreSQL 16 | **820 passed** (was 814) |
| `ruff check`, `ruff format --check`, `pip-audit` | clean, 0 known vulnerabilities |
| Frontend vitest / `tsc -b` / ESLint / `vite build` / `npm audit` | **250 passed** (was 247) / clean / clean (0 warnings) / OK / 0 vulnerabilities |
| Live probe (PostgreSQL, two workers) | **110/110**: the 103 checks plus the review's (the poll leaves the idle clock alone on both workers and a real request moves it; an 8-day-old unused temporary password refused with its code, not counted as a guess, flagged on the team list, and a reset works) |
| Browser E2E Phases 1–11 on fresh stacks | all passed (Phase 11 included); the only 4xx were the scripts' deliberate negative checks |

## Phase 10 — what is implemented

**ReportForge** turns an assessment's chosen findings into an editable report and exports it as PDF, Word or Excel. A report is a draft owned by one assessment; nothing in it changes a finding, an evidence item or an AI analysis.

**Report types** (`services/reportforge/catalog.py`): Executive Summary, Technical VAPT, Web Application, API Security, Network, Mobile, Retest, Vulnerability Summary and Custom. A type decides which of the 18 sections start switched on, the methodology wording, and which findings are suggested:
- by status: open, confirmed, retest required and accepted risk; the Retest type picks fixed, closed and retest required instead;
- by asset type for Web Application (web applications, endpoints, domains), API Security (APIs, endpoints), Network (hosts, IPs, domains, cloud resources) and Mobile;
- never false positives or merged duplicates; most severe first; at most 1,000.
Up to three unrestricted text or image items of each finding and its merged duplicates are chosen as evidence. *Suggest findings* can be turned off to start empty.

**Sections** (all present in every report, each on or off): cover page, confidentiality statement, executive summary, scope, methodology, testing limitations, assets tested, vulnerability statistics, risk distribution, summary of findings, detailed findings, remediation plan, attack path analysis, retest results, overall conclusion, and — inside each detailed finding — technical evidence, reproduction steps and business impact (description, remediation and references are always shown).
- Every section can be renamed, reordered and given text (up to 20,000 characters); an empty text uses the template wording (confidentiality, methodology and limitations have one, with the client's name, the recipients and the testing window filled in), generated at export from the current settings so it follows later changes. Data sections may have a short introduction above their table.
- Each section records where its text came from: template, analyst, or AI draft.

**Findings in the report** (`report_findings`, `report_evidence`)
- Add (search, paginated picker; blocked findings say why), remove and reorder. Only these findings are exported. A finding that becomes a false positive or is merged into another after being chosen is left out of every export, named in a warning, and blocks *final*.
- **Evidence** is chosen per finding from the finding and its merged duplicates (labelled "recorded on merged duplicate VX-…"). Restricted evidence can be chosen only by someone who may reveal it; it is still masked, and a report holding it can then be previewed and exported only by such people.
- **Report-only wording**: description, reproduction steps, business impact and remediation can be reworded for one report (`overrides`); removing such a finding asks first, because its wording goes with it. Title, severity, CVSS, CWE, OWASP, endpoint and the rest always come from the finding.

**AI drafts**
- *Insert AI draft* lists the succeeded analyses of the same assessment that fit: executive summary ← executive summary; remediation plan ← remediation, prioritisation, retest; attack path analysis ← attack path; retest results ← retest; conclusion ← executive summary, prioritisation; a finding's description ← explanation; business impact ← business or technical impact; remediation ← remediation. A finding field takes only analyses that covered that finding. Failed and rejected analyses, and analyses of other assessments, are refused.
- The draft is the analysis's summary, its facts (with the cited evidence named, not "EV-n"), recommendations, priorities, hypotheses marked "(not verified)" and open questions. It is copied into the report and marked *AI draft · needs review*; editing keeps the mark. The report can't be approved as final until each AI draft is confirmed as reviewed. The stored analysis is not modified.
- When AI text is used, the exported report says that parts were drafted with an AI assistant and reviewed by the team.

**Workflow and concurrency**
- draft ⇄ in review → final → (reopen, with a required reason) draft. Final reports are locked and can't be deleted; reopening is recorded with its reason.
- Every change sends the report version it started from; a stale change is refused (409, "changed by … since you opened it") with a *Reload* button in the editor. Ten concurrent edits across two workers: exactly one wins.
- Every change is audited (`report.created`, `updated`, `status_changed`, `findings_changed`, `finding_wording_changed`, `evidence_changed`, `ai_draft_inserted`, `deleted`, `exported`, `issued`, `downloaded`, `artifact_deleted`).

**Rights** (new capabilities; `permissions` on each report):

| | Org-wide | Lead | Tester | Reviewer | Observer |
|---|---|---|---|---|---|
| Read reports | ✅ | ✅ | ✅ | ✅ | ✅ |
| Create and edit drafts | ✅ | ✅ | ✅ | ❌ | ❌ |
| Approve as final | ✅ | ✅ | ❌ | ✅ | ❌ |
| Reopen a final report, delete a report or an issued file | ✅ | ✅ | ❌ | ❌ | ❌ |
| Preview, download, issue files | ✅ | ✅ | ✅ | ✅ | ❌ |

Other workspaces get 404. Archived assessments: changes 409, exports allowed (a read). Demo workspace: read-only; its sample report can be previewed and downloaded by everyone (sample data), not issued, and those downloads aren't written to the shared demo log so it never collects other workspaces' names. Viewer accounts never export, whatever their seat.

**Export** (`document.py` builds one document model; `render_pdf.py`, `render_docx.py`, `render_xlsx.py` render it)
- **PDF** (ReportLab): cover page, contents with page numbers, header and footer with title, classification, client, version and "Page x of y", severity colours, a severity bar chart, finding detail tables, masked evidence excerpts in monospace, embedded screenshots.
- **Word** (python-docx): the same structure with Word styles, a contents field (pre-filled with the section names; Word adds page numbers when fields are updated), page-number fields, shaded tables and images.
- **Excel** (OpenPyXL): Summary, Findings (one row per finding, every field), Evidence, Assets, Remediation, Attack paths and Retest sheets, with filters and frozen headers.
- Content: the official CVSS score, version and vector exactly as recorded, with severity overrides flagged; the saved contextual priority beside it, labelled as VULNEX's and model-versioned; potential attack paths through the report's findings with each step's validation status and the statement that none was carried out; the remediation plan by saved priority, then severity; retest results with the latest status change, who made it and the note; merged duplicates listed on the kept finding with every source.
- Reports that aren't final carry their status on every page (diagonal watermark in PDF, header line in Word, status in Excel). A final report whose findings, wording or evidence changed after approval is marked CHANGED SINCE APPROVAL the same way (review D4).
- **Safety**: all text is masked like everywhere else and cleaned of characters XML can't hold and of bidirectional control characters. PDF text — table-of-contents entries included — is escaped, because ReportLab's paragraph markup can load files (`<img src>`); Word text goes into plain runs; Excel cells are strings with a quote prefix, never formulas, cut at 32,767 characters. Images are opened by Pillow only as PNG, JPEG, GIF or WebP; their size is read from the header first and images over 20 megapixels are not embedded (review D3); others are re-encoded and scaled (1,600 px; never enlarged in the document), at most 100 per report; an unreadable image is noted and reported as a warning, never fatal. PDF evidence is named, not embedded.
- **Preview** shows the document model in the browser (React escapes all text), with the same warnings as the files; images are checked by their headers, not decoded.
- **Download now** renders the current version without keeping it (audited). **Issue a file** keeps it as an immutable record: report version and status, finding count, whether it holds restricted evidence, size, SHA-256, under a random name in `REPORT_STORAGE_DIR` (0600). Downloads verify the checksum (409 if the file changed, 404 if it is missing). At most 50 issued files per report (`REPORT_MAX_ARTIFACTS`).
- Rendering runs outside database locks in a worker thread; before a file is recorded the report version is checked again (409 "changed while the file was being generated"). At most two renders per worker (`REPORT_CONCURRENT_RENDERS`); more wait 20 s, then get 429.
- Deleting a report or an assessment removes its issued files after the commit; `prune-files` (alias `prune-evidence-files`) also clears report files no row refers to.

**Schema** (migration 0011): `reports` gains version, updated_by, finalized_at and finalized_by, and an index for listing; `report_findings` gains `overrides`; new `report_evidence` (same-assessment foreign keys to reports and evidence); `report_artifacts` gains assessment_id with a same-assessment foreign key to its report, file name, size, report version and status, finding count, `contains_restricted`, who generated it, and an index.

**API**: `GET /reportforge/catalog`, `GET /assessments/{id}/reports`, `POST /reports`, `GET/PATCH/DELETE /reports/{id}`, `POST /reports/{id}/status`, `POST /reports/{id}/findings`, `GET /reports/{id}/finding-options`, `PUT /reports/{id}/findings/{vid}/overrides/{field}`, `POST /reports/{id}/findings/{vid}/evidence`, `GET /reports/{id}/ai-options`, `POST /reports/{id}/ai-draft`, `GET /reports/{id}/preview`, `GET /reports/{id}/render?format=`, `GET/POST /reports/{id}/artifacts`, `GET /report-artifacts/{id}/download`, `DELETE /report-artifacts/{id}`. Assessment permissions add `write_reports`.

**Frontend**
- *ReportForge* (`/reports`): assessment picker, search, status and type filters, pagination, *New report* (type cards with what each selects, optional title, suggestions on or off).
- Report editor (`/reports/:id`), with status actions (*Send for review*, *Back to draft*, *Approve as final* with its blockers listed, *Reopen* with a reason, *Delete*; held while edits are unsaved), warnings, and tabs (editing tabs keep unsaved edits when you switch):
  - *Sections*: on/off, order, titles, texts with the template wording as placeholder, *Edit the template text* and *Use the template text*, *Insert AI draft* (blocked while edits are unsaved), *I have reviewed this AI draft*;
  - *Findings*: add (picker), remove (asks when wording would be lost), reorder, evidence choice per finding (restricted locked without the reveal right), report-only wording with AI drafts and review;
  - *Settings*: title, client, recipients, author, classification, date, document version, images, excerpt length, which assets to list;
  - *Preview*; *Export*: download now in three formats, issue files, the issued files with checksum, download and delete.
- File downloads go through `fetch`, so refusals (403, 429) show as messages rather than error pages. `BUILT_PHASE = 10`; version 0.10.0.

**Demo workspace**: a sample Technical VAPT report, in review, built by the same rules as a real one, with a sample executive summary labelled as such.

**Deployment**: the Docker image installs DejaVu fonts and creates the report folder; `docker-compose.yml` adds a `reports` volume; `REPORT_*` settings are in `backend/.env.example`. New dependencies: reportlab, python-docx, openpyxl, pillow; pypdf for tests.

**Files**
- Backend:
  - `services/reportforge/{__init__,catalog,content,service,document,render_pdf,render_docx,render_xlsx,artifacts}.py`, `api/v1/reports.py`, `schemas/report.py` (new)
  - `models/{report,__init__}.py`, `alembic/versions/0011_reportforge.py`
  - `services/{access,assessments,demo_seed}.py`, `schemas/assessment.py`, `api/v1/{__init__,assessments}.py`, `core/config.py`, `cli.py`
  - `tests/test_reports.py`, `tests/golden/reportforge/*` (new), `tests/{conftest,test_assessments,test_evidence}.py`
  - `requirements.txt`, `requirements-dev.txt`, `Dockerfile`, `.env.example`
- Frontend:
  - `features/reportforge/*` (list, editor, tabs, AI draft dialog, badges, labels)
  - `api/{types,endpoints,client}.ts`, `app/{App,modules}.ts(x)`, `components/ui/form.tsx` (wide dialogs), `package.json`
  - `test/phase10.test.tsx` (new), `test/fixtures.ts`
- Root: `docker-compose.yml`, `README.md`, `DEVELOPMENT_STATUS.md`, `docs/{ARCHITECTURE,ROADMAP}.md`

## Phase 10 verification (2026-12-05)

| Check | Result |
|---|---|
| Backend pytest — SQLite | **753 passed**, 22 skipped (PostgreSQL-only concurrency tests); was 721 + 20. +34 report tests: the catalogue; default selection by type (statuses, asset types, never false positives or merged duplicates; evidence from merged duplicates, never restricted); sections (template text, edits, reorder, on/off, missing, repeated or unknown keys, length, settings validation); findings (add, remove, reorder, blocked choices, other assessments, the picker); a finding that becomes a false positive (left out, blocks *final*); version conflicts; report-only wording (the finding unchanged); evidence choice and restricted evidence; AI drafts for sections and finding fields (wrong type, wrong finding, failed and foreign analyses, review before *final*, the analysis unchanged); the status workflow; rights and isolation on every route; archived assessments; CSRF; markup, formula, masking and control-character safety in all three formats; the Excel cell limit; images (embedded, re-encoded, unreadable, turned off); attack paths and retest results; every type in every format; download headers; issued files (checksum, tampering, missing file, rights, limit, audit); a report changed while rendering; the render limit (429); clean-up on report and assessment deletion; the prune command; listing filters; the demo report; viewer accounts; and **golden files** for the document model and the text of the PDF, Word and Excel output |
| Backend pytest — PostgreSQL 16 | **775 passed** (was 741), including concurrent edits (one wins, one 409) and an edit committed while a file renders (the issue is refused, nothing stored) |
| Migration 0011 | SQLite (migration and drift tests) and the PostgreSQL load database: upgrade, downgrade to 0010, re-upgrade, `alembic check` clean |
| `ruff check`, `ruff format --check`, `pip-audit` | clean, 0 known vulnerabilities (with reportlab, python-docx, openpyxl, pillow) |
| Frontend vitest | **230 passed** (214 at the start of this phase; +16 in `phase10.test.tsx`: list and filters, read-only roles, creation, section editing and the version sent, AI drafts and review, the workflow and conflict recovery, the locked final report and reopen, findings, evidence and wording, the removal confirmation, restricted evidence locked, the preview showing markup as text, downloads, issuing and a busy server, the demo report, restricted reports) |
| `tsc -b`, ESLint (0 warnings), `vite build`, `npm audit` | clean, 0 vulnerabilities |
| Live probe (PostgreSQL, uvicorn with two workers, files on disk) | **63/63**, covering:<br>• Creation: the type's findings, restricted evidence never chosen; observer, reviewer and other workspace refused; no CSRF token or a foreign Origin 403; unknown fields 422.<br>• Isolation on eight routes (404); observers read but can't preview or export; another assessment's finding refused.<br>• **Ten concurrent edits across two workers: exactly one 200, nine 409.**<br>• Exports: types, attachment names, sandboxing CSP, `no-store`; real files; no unmasked secret in any format; the screenshot embedded; DRAFT marking; one-off downloads audited.<br>• A finding titled `<img src="/etc/passwd"/> =cmd\|calc` printed as text in the PDF; Excel cells strings, no formulas.<br>• Issued files: random 0600 file holding the recorded size and SHA-256; download byte-identical; observer 403; a changed file refused (409); delete rights; file removed.<br>• Twelve parallel renders across two workers: no errors.<br>• Workflow: tester can't approve, reviewer approves, final locked, final file marked final, reopen needs a reason.<br>• Restricted evidence: added explicitly, masked in the preview, recorded on the issued file.<br>• Deleting a report and then the assessment removed every file; no stray or temporary files; no server tracebacks |
| Load (507,664-finding PostgreSQL database) | creating a technical report on the largest assessment (1,000-finding cap): 0.3 s; rendering 1,000 findings: Excel 1.1 s, Word 17 s, PDF 20 s; report detail 0.1 s |
| Browser E2E Phase 10 (live API) | Passed: create from the list; edit, disable and rename sections (AI insertion blocked while unsaved); report-only wording; removal confirmation for a reworded finding; remove and re-add a finding; settings; preview; **download a PDF and check its text**; issue a Word file and download it; review → final (locked) → reopen with a reason; a viewer account opening the demo report, its preview and an Excel download, with no write controls. No console errors, no failed requests |
| Browser E2E Phases 1–9 re-run on fresh stacks | all passed; the only 4xx were the scripts' deliberate negative checks |

Found and fixed while building:
- **The PDF contents page re-parsed headings as markup** (security): ReportLab's table of contents takes each heading's plain text, which undoes escaping, and parses it again. A finding titled `<img src="/etc/passwd"/>` made the renderer try to open that server file (it failed as "not an image" and the request ended in a 500). Contents entries are now escaped again; the markup-safety test covers it.
- **Unreadable images weren't reported in the preview**, which skipped images; it now decodes them (without sending bytes) so its warnings match the files.
- **Issued-file times lost their time zone on SQLite** ("5 hours ago" for a new file); now normalised like every other time in the API (test fails on the old code).
- **Word export was slow** (30 s for 1,000 findings): python-docx looked up styles by name, scanning every style per paragraph, and grew tables row by row. Styles are set by ID and tables built at once: 17 s, same output (golden files unchanged).
- **The section editor could get stuck as "unsaved"** when the server normalised a value; edits are now compared with the version they started from, and *Reload* after a conflict drops stale edits.
- **Removing a reworded finding silently dropped its wording**; the editor now asks first.
- **Numbered reproduction steps ran together on one line**; numbered lines now stay separate.
- **Evidence from a merged duplicate was shown under the kept finding without saying so**; it is now labelled with the duplicate's ID in every format.
- **The demo report couldn't be previewed** (nothing in the demo is writable): exporting now has its own rule — everyone in the demo may download the sample report (unaudited, so the shared log never holds other workspaces' names), and issuing stored files is a separate right that the demo never has.

## Phase 10 review (2026-12-05)

Re-read every Phase 10 file (catalogue, content, service, document model, the three renderers, issued files, API, schemas, migration 0011, rights, the demo report and the ReportForge frontend) and their touchpoints (findings, evidence, AI analyses, assessment deletion). Then exercised them: long and unusual evidence, oversized images, multi-finding analyses, edits after approval, observers, and the editor's tab and save flows, plus the live probe on PostgreSQL with two workers and every browser script. Each fix has a regression test (`tests/test_reports_review.py`, 14 tests, and 5 UI tests); all but the D10 and D11 backend tests fail on the old code (D10 keeps the behaviour and makes it cheaper; D11's listing was right, the hint is new), and D3's memory use was measured.

| # | Severity | Area | Defect | Fix | Regression test |
|---|---|---|---|---|---|
| D1 | **Medium** | Correctness | **Template text was copied into each section when the report was created.** It then never followed the settings: after setting *Prepared for* or changing the client, the confidentiality statement still named the old recipient. Clearing a section's text printed an **empty section** instead of the template | Template sections store no text; the wording is generated at export from the current settings. Sending the template text back unchanged keeps it a template; clearing own text returns to it; copies stored by older reports are cleared on the next save. The editor gains *Edit the template text* (copies it in to change it) | `test_a_cleared_section_prints_the_template_which_follows_the_settings`; golden files (the statement now names the recipients); 1 UI test; browser run |
| D2 | **Medium** | Availability | **PDF export failed (500)** when a text evidence excerpt was taller than a page — a 600-line log at the default 3,000 characters, or any long excerpt at 20,000. The excerpt was one table cell, which ReportLab can't split across pages | Excerpts are shaded monospace paragraphs of at most 60 lines, which break across pages | `test_long_text_evidence_renders_as_pdf` (2 cases; 500 before) |
| D3 | **Medium** | Availability | **Images were decoded at full size.** A small, well-compressed PNG of 9,000 × 9,000 pixels (81 MP, accepted by the 100 MP cap) decoded to hundreds of MB per render, with two renders per worker. The preview also decoded every image just to check it | The size is read from the header first; images over **20 megapixels** are not embedded (a note and a warning). Others are decoded at reduced size where possible (JPEG draft) and shrunk before conversion. Measured peak above the baseline: JPEG +46 MB, RGB PNG +116 MB, palette GIF +211 MB, RGBA +192 MB; the 81 MP image is skipped. The **preview reads only image headers** (the first 256 KB; the whole file if the header lies further in). Images past Pillow's bomb limit are reported as too large, not "unreadable" | `test_images_over_the_pixel_cap_are_not_decoded`, `test_the_preview_checks_images_without_decoding_them`, `test_the_preview_finds_a_jpeg_header_behind_large_metadata` |
| D4 | **Medium** | Integrity | **A final report could change silently.** Reports read findings and evidence live, so a finding edited in VulnIQ after approval changed what the "final" report's new files said, still marked final and approved | Approving stores a SHA-256 fingerprint of the document (leaving out time, author, status and image handling). If the content later differs, new files are marked **CHANGED SINCE APPROVAL** (PDF watermark and footer, Word header and cover note, Excel status: "not the approved version"), and the preview and the report page warn. Reopening clears the fingerprint; approving again records a new one. Issued files are unchanged and stay the approved record. Drafts now say "not final" rather than "not the approved version" | `test_a_final_report_that_changed_since_approval_says_so`, `test_a_draft_is_marked_not_final_rather_than_changed`; 1 UI test |
| D5 | **Medium** | AI integrity | **A finding's text drafted from an analysis of several findings copied the whole analysis** — its overall summary and facts and recommendations about the other findings — into that one finding | Only the facts and recommendations that cite that finding are used, without the summary; if there are none the draft is refused (422, "says nothing specific") | `test_a_finding_field_draft_uses_only_what_the_analysis_says_about_that_finding` |
| D6 | **Medium** | Confidentiality | **Section texts and report-only wording were returned unmasked** to everyone who can read the report, observers included. A request pasted into a section with its token was visible to them (the files were masked) | Masked, like other text, for anyone without the reveal right; authors still see what they wrote | `test_section_text_is_masked_for_people_who_may_not_reveal_evidence` |
| D7 | **Medium** | Data loss / UX | **Unsaved edits were lost or bypassed in the editor.** Switching tabs dropped unsaved section and settings edits; any other change (e.g. a finding added) reset the settings form; *Send for review* and *Approve as final* worked with unsaved edits, so a report could be locked without them | Editing tabs stay mounted once opened (each in its own labelled tab panel). A newer version carries edits over when it didn't touch that part (otherwise saving is refused with *Reload*). Status actions are disabled until edits are saved or undone ("Unsaved changes"). *Preview* and *Export* say they show the saved version. A tab's own save now resets it from the copy the server returned, whatever renders first, and a fresh fetch wins over an older change result at the same version | 2 UI tests (`keeps unsaved edits across tabs…`, `carries section edits over a settings save…`); browser run |
| D8 | Low | Confidentiality | A finding's **references** (URLs) were printed unmasked, so a link with credentials (`https://user:pass@…`) reached the files | Masked like other text | `test_credentials_in_references_are_masked` (fails on the old code) |
| D9 | Low | Robustness | An AI analysis whose stored output no longer matched the schema made *Insert AI draft* fail with 500 | 409 with "run it again in AI Security Analyst" | `test_an_unreadable_analysis_is_refused_cleanly` |
| D10 | Low | Performance | Choosing evidence automatically loaded the full text of every evidence item of the chosen findings (up to 2,000,000 characters each) only to check that it had text | The database checks it | `test_text_evidence_without_text_is_not_chosen_automatically` (behaviour unchanged) |
| D11 | Low | UX | The editor lists a finding's chosen evidence and the 25 newest others, without saying so | "Showing N of M" with a link to the finding's evidence in the Evidence Library | `test_the_editor_lists_chosen_and_newest_evidence_with_the_total`; 1 UI test |

Checked and found correct:
- **Rights and isolation** on every report route (observers, reviewers, testers, leads, managers, another workspace → 404, archived assessments, the demo), re-checked by the live probe.
- **Output safety**: markup, formulas, bidirectional and control characters, masking and the Excel cell limit in all three formats; the contents-page escaping fix holds.
- **Concurrency**: stale versions refused; ten concurrent edits across two workers (one wins); an edit during rendering prevents recording the file; the render limit (429).
- **Issued files**: immutable, checksummed, tamper and missing-file detection, deletion with reports and assessments, `prune-files`.
- **The fingerprint** is the same for every reader (the document doesn't depend on who builds it), ignores what may differ between two renders of the same content, and uses only recorded data (saved risk scores, saved graph records), so it doesn't drift by itself.
- **Frontend–backend contract**: the new `changed_since_final` field and preview metadata are typed on both sides; every editor action sends `base_version`.
- **Migration 0011**: unchanged by the review (the fingerprint lives in the report's `content`).

Files changed by the review:
- Backend: `services/reportforge/{content,service,document,render_pdf,render_docx,render_xlsx,artifacts}.py`, `services/evidence/storage.py` (`head()`), `schemas/report.py`; `tests/test_reports_review.py` (new), `tests/test_reports.py`, `tests/golden/reportforge/*`
- Frontend: `features/reportforge/{ReportEditorPage,SectionsTab,SettingsTab,FindingsTab,PreviewTab,FilesTab,reportMeta}.ts(x)`, `api/types.ts`, `test/phase10.test.tsx`
- Docs: `README.md`, `DEVELOPMENT_STATUS.md`, `docs/ARCHITECTURE.md` (A32)

### Verification after fixes

| Check | Result |
|---|---|
| Backend pytest — SQLite | **767 passed**, 22 skipped (PostgreSQL-only concurrency tests); was 753 + 22. +14 review tests |
| Backend pytest — PostgreSQL 16 | **789 passed** (was 775) |
| `ruff check`, `ruff format --check`, `pip-audit` | clean, 0 known vulnerabilities |
| Frontend vitest / `tsc -b` / ESLint / `vite build` / `npm audit` | **235 passed** (was 230) / clean / clean (0 warnings) / OK / 0 vulnerabilities |
| Golden files | regenerated and reviewed: the confidentiality statement names the recipients (D1), status notes and the preview's image note (D3, D4); nothing else changed |
| Live probe (PostgreSQL, two workers, files on disk) | **63/63**, run before and after the last fixes: 1,000-finding renders Excel 1.0–1.3 s, Word 18–23 s, PDF 21–26 s (the higher figures with the PostgreSQL suite running alongside); no server tracebacks |
| Browser E2E Phase 10 | Passed, now also: unsaved edits hold *Send for review*, survive a tab switch and are undone; *Edit the template text*; the confidentiality statement following *Prepared for*. The script scopes to the visible tab panel, since editing tabs stay mounted |
| Browser E2E Phases 1–9 on fresh stacks | all passed; the only 4xx were the scripts' deliberate negative checks |

## Phase 9 — what is implemented

The **Evidence Library** keeps the proof behind findings and attack-graph relationships: requests, responses, screenshots, notes, logs, scanner output, reproduction steps and supporting documents. It is preserved as captured, shown masked, and revealed only to the right people, with an audit entry.

**Adding evidence** (`POST /evidence`, multipart; from the library or *Add evidence* on a finding)
- Upload a file **or paste text**, with a type, title, optional description, finding, capture time and *restricted* flag.
- **Checks** (`services/evidence/files.py`):
  - an extension allowlist: images .png .jpg .jpeg .gif .webp; .pdf; text .txt .log .http .req .res .json .xml .har .md .csv .yaml .yml;
  - the content's own signature (PNG, JPEG, GIF, WebP, `%PDF-`), and the extension must match it (a PNG named `.jpg` is refused);
  - text must decode as UTF-8 or BOM-marked UTF-16 and contain no NUL bytes;
  - SVG, HTML, archives, executables and everything else are refused;
  - images at most 16,384 px a side and 100 megapixels, read from the PNG, GIF, JPEG or WebP header (decompression bombs; WebP added in the review);
  - the type must suit the content (screenshot → image; document → PDF, image or text; the others → text);
  - `EVIDENCE_MAX_BYTES` per file (10 MB) and `EVIDENCE_MAX_TEXT_CHARS` (2,000,000); the upload routes accept at most that plus 64 KB (413 beyond), every other `/evidence` route keeps the 1 MB limit;
  - a per-assessment quota, `EVIDENCE_ASSESSMENT_QUOTA_BYTES` (2 GB, every stored file counted once, earlier versions included), checked under the assessment lock so parallel uploads can't overrun it.
- **Storage** (`services/evidence/storage.py`): files go to `EVIDENCE_STORAGE_DIR` under random names (`ab/<32 hex>`), never the uploaded name. Keys are checked against a strict pattern and must resolve inside the storage folder. Writes are atomic (temporary file, fsync, rename), files are 0600 in 0700 folders. The original file name is kept only for display, stripped of any path and control characters.
- The file is written before the database row and removed if the row (or its commit) fails. Files of deleted evidence, versions and assessments are removed after the commit. `python -m app.cli prune-evidence-files [--dry-run] [--min-age-minutes 60]` removes files no row refers to and unfinished uploads, leaving files younger than the age limit alone (review fix).
- Credential-like values are detected (`is_sensitive`) for masking on read; the stored text and file are the original.

**Reading**
- Text is shown and downloaded **masked** (the Phase 4 masker, on the preview window plus 8 KB, so a secret cut at the edge is still masked); masked downloads are always `.txt`. Images show inline (loaded lazily); PDFs download. A file missing from disk is a 404 with a message for the administrator, not an error.
- **Reveal** (`POST /evidence/{id}/reveal`), the **original text file**, and any opening of a restricted item need the reveal right: testers, reviewers, leads and managers/administrators. It also works on archived assessments (it is a read), never for observers and never in the demo workspace. Every one is written to the audit log (`evidence.revealed`, `evidence.file_opened`, and `evidence.downloaded` for a masked download of restricted evidence) with the version, never the content.
- **Restricted** evidence (an analyst's choice) shows its title and file details to everyone with access, but its content — and the free text around it: description, comments, change notes — only to people with the reveal right, on the library, the finding page and the attack-graph inspector. Its description can't be searched by others, and restricting imported evidence also hides the scanner record it came from. **It is never sent to the AI analyst**; nor are images or PDFs. For everyone else, descriptions, comments and change notes are masked like the content (review fixes).
- Files are served with `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; img-src 'self'; sandbox`, an RFC 6266 file name, and `inline` only for images.
- **Scanner records**: the record a scanner produced for a finding (kept since Phase 4, shown nowhere until now) opens from the finding's *Reported by* list, masked, with an audited reveal (`evidence.record_revealed`).

**Changing evidence**
- *Edit* changes the title, type (within what the content allows), description, finding, capture time and restriction; *New version* replaces the file or text. **Every change first copies the current state into the history** (`evidence_revisions`: fields, file and text), with who, when and an optional note. Earlier versions can be viewed, revealed and downloaded.
- Changes are serialised per item, so concurrent edits each get their own version (tested on PostgreSQL and across two workers).
- **Imported evidence** keeps its content and finding (409) and can't be deleted here; import undo owns it. Title, description, capture time and restriction can be changed.
- **Deleting** (leads, managers, administrators) removes all versions, comments and files. Evidence that supports **any** attack-graph relationship is refused (409, unlink first), not only confirmed ones.
- Attaching to or detaching from a finding is recorded in the finding's history as well as the evidence's.

**Comments**: reviewers, testers, leads and managers comment; authors delete their own, leads and managers any. Observers read.

**Graph links**: the evidence page lists the relationships it supports and links to more through a searchable list of the assessment's relationships (labelled `source → type → target`). Linking uses the Phase 6 endpoint and its rules, so a link never changes a relationship's validation.

**Rights** (new capabilities, returned in `permissions`):

| | Org-wide | Lead | Tester | Reviewer | Observer |
|---|---|---|---|---|---|
| Read (masked), unrestricted images, masked download | ✅ | ✅ | ✅ | ✅ | ✅ |
| Reveal, original text files, restricted content, scanner records | ✅ | ✅ | ✅ | ✅ | ❌ |
| Upload, edit, new version | ✅ | ✅ | ✅ | ❌ | ❌ |
| Delete | ✅ | ✅ | ❌ | ❌ | ❌ |
| Comment | ✅ | ✅ | ✅ | ✅ | ❌ |

Other workspaces get 404; the demo workspace is read-only and reveals nothing; archived assessments refuse changes (409) but allow reveal.

**Schema** (migration 0010): `evidence` gains description, restricted, captured_at, version and updated_by, and an index for the library. `evidence_revisions` becomes a full snapshot (title, type, description, finding, file name, MIME type, size, hash, sensitivity, restriction, capture time) and gains `assessment_id` with a composite same-assessment foreign key to `evidence`. Partial indexes on `(assessment_id, size_bytes) WHERE storage_key IS NOT NULL` keep the quota check cheap.

**API**: `GET /evidence/limits`, `GET /assessments/{id}/evidence` (search, type, finding incl. merged duplicates, source, restricted; paginated), `POST /evidence`, `GET/PATCH/DELETE /evidence/{id}`, `POST /evidence/{id}/content`, `GET /evidence/{id}/preview`, `GET /evidence/{id}/text`, `POST /evidence/{id}/reveal`, `GET /evidence/{id}/file`, `POST /evidence/{id}/comments`, `DELETE /evidence-comments/{id}`, `GET /vulnerability-sources/{id}/record`, `POST /vulnerability-sources/{id}/reveal`, `GET /assessments/{id}/graph/relationship-options`. Finding detail: evidence items carry `restricted`, `hidden`, `kind`, `has_file`; sources carry `id` and `has_record`; permissions add `add_evidence` and `reveal_evidence`. Assessment permissions add `manage_evidence` and `reveal_evidence`.

**Frontend**
- *Evidence Library* (`/evidence`): assessment picker, search, type, source and restricted filters, a finding filter (from a finding's page), pagination, storage use, and *Add evidence*.
- Evidence page (`/evidence/:id`): masked preview with *Reveal unmasked* / *Mask again*, image preview (restricted images load only after *Show image*), masked-text and original-file downloads, details (finding, source, file, hash, capture time, who and when), *Edit*, *New version*, *Delete*, history with each version viewable, comments, and graph relationships with *Link* / *Unlink*.
- Upload dialog: type, title, file or pasted text, finding search, capture time, description, restriction; the same checks run in the browser first (type, extension, size), and server errors land on the right field.
- Finding page: *Add evidence*, *Open in library*, restricted items shown without content, image and PDF items, and *View scanner record* on each source. The graph inspector shows the same and links to the library.
- `BUILT_PHASE = 9`; version 0.9.0.

**Demo workspace**: a reproduction note with an earlier version and a comment, a synthetic screenshot (a generated gradient, stored as a real file) and a restricted log with a fake cookie. Rebuilding the demo removes the previous demo files.

**Deployment**: `docker-compose.yml` stores evidence in a named volume (`evidence`), the backend image creates the folder for its non-root user, and new `.dockerignore` files keep `.env`, local data (including evidence) and caches out of the images.

**Files**
- Backend:
  - `services/evidence/{storage,files,display,library}.py`, `api/v1/evidence.py`, `schemas/evidence.py`
  - `models/evidence.py`, `alembic/versions/0010_evidence_library.py`
  - `services/access.py`, `services/vulnerabilities.py`, `services/attackgraph/graph.py`, `services/ai/context.py`, `services/assessments.py`, `services/demo_seed.py`
  - `schemas/{vulnerability,assessment}.py`, `api/v1/{__init__,assessments}.py`, `core/{config,bodylimit}.py`, `main.py`, `cli.py`
  - `tests/test_evidence.py` (new), `tests/conftest.py`, `tests/{test_assessments,test_vulnerabilities,test_review_phase4,test_ai}.py`
  - `.env.example`, `Dockerfile`, `.dockerignore` (new)
- Frontend:
  - `features/evidence/*` (library, evidence page, dialogs, shared parts, helpers)
  - `features/vulnerabilities/{SourcesEvidence,VulnerabilityDetailPage,VulnerabilityFormPage}.tsx`, `features/attack-graph/{Inspector,dialogs}.tsx`
  - `api/{types,endpoints}.ts`, `app/{App,modules}.ts(x)`, `hooks/useUrlState.ts`, `package.json`
  - `test/phase9.test.tsx` (new), `test/fixtures.ts`, fixtures in `test/phase3–8.test.tsx`, `.dockerignore` (new)
- Root: `docker-compose.yml`, `.env.example`, `.gitignore`

## Phase 9 verification (2026-12-05)

| Check | Result |
|---|---|
| Backend pytest — SQLite | **710 passed**, 17 skipped (PostgreSQL-only concurrency tests); was 641 + 15. +71 evidence tests: storage keys and path checks, file permissions, the file-type matrix (9 accepted, 15 refused incl. SVG, HTML, a PNG named `.jpg`, NUL bytes, bad UTF-16, oversized image headers), file-name cleaning, type rules, text/paste/image/PDF uploads, download headers, validation (10 fields), size limits and the pattern-based body limit, the quota, cleanup when the insert fails, rights (observer, reviewer, tester, lead, other workspace 404 on 11 routes, demo, archived), CSRF / Origin / 415, reveal and its audit, the original-text-file rule, restriction on the library, finding page and graph inspector, AI exclusion of restricted evidence and images, edits and versions, revealing an earlier version, imported evidence rules, deletion and file removal, refusal when linked, assessment deletion, the prune command, comments, listing filters, scanner records, demo data |
| Backend pytest — PostgreSQL 16 | **727 passed** (was 656), including concurrent edits (six writers → versions 1–6, no errors) and concurrent uploads against a quota of three files (eight writers → exactly three stored, five refused) |
| Migration 0010 | SQLite (migration and drift tests) and the PostgreSQL load database (507,664 findings, 820,188 evidence rows): upgrade 2–3 s, downgrade, re-upgrade; constraints and indexes checked in the catalogue |
| `ruff check`, `ruff format --check`, `pip-audit` | clean, 0 known vulnerabilities |
| Frontend vitest | **214 passed** (192 at the start of this phase; +21 in `phase9.test.tsx`, +1 in `phase4.test.tsx` for the finding's empty *Evidence* card with *Add evidence*; fixtures in earlier tests updated to the new fields) |
| `tsc -b`, ESLint (0 warnings), `vite build`, `npm audit` | clean, 0 vulnerabilities |
| Live probe (PostgreSQL, uvicorn with two workers, evidence on disk) | **78/78**, covering:<br>• Uploads: random 0600 file on disk holding the exact bytes; path in the name dropped; SVG, HTML, mismatched signatures, executables, NUL text, wrong kind for the type and a 30,000 px image header refused; a 10.2 MB body 413; no CSRF token or a foreign Origin 403; JSON 415; observer and reviewer 403; another workspace 404.<br>• Serving: images inline with `nosniff` and a sandboxing CSP, a GIF with a script after its header still served as a sandboxed image, PDFs as downloads, masked text for observers, the original text file only for testers (audited).<br>• Reveal and restriction: observer 403, reviewer reveal audited; a restricted log is title-only for the observer on the library and the finding page.<br>• Versions: an edit keeps the previous state, a new image keeps version 1's file; **24 concurrent edits on two workers → versions 1–24, no errors**.<br>• Comments and rights; graph link, refusal to delete while linked, deletion after unlinking with every version's file removed; imported evidence kept.<br>• Scanner records masked, reveal audited, other workspace 404; isolation on six routes.<br>• **AI**: the unrestricted note reached the (stub) Messages API, the restricted log didn't, and no image or PDF bytes were sent.<br>• Deleting the assessment removed all its files; no stray or temporary files; no server tracebacks |
| Load (60,000-evidence assessment, PostgreSQL) | library page 1: 30–65 ms; page 200: 35–57 ms; search: 57–125 ms; type filter: 33–55 ms; storage use: 9–21 ms; evidence detail: 17–44 ms (one cold read 386 ms) |
| Browser E2E Phase 9 (live API) | Passed:<br>• *Add evidence* from a finding with pasted text: masked preview, *Reveal unmasked* with the audit notice, *Mask again*.<br>• Restrict with a change note; new version; version 1 viewed masked from the history.<br>• Comment; link to a relationship.<br>• Library: screenshot upload, filters, the image rendered at its real size.<br>• Scanner record dialog.<br>• Observer: restricted content hidden, no change controls, masked text and reveal refused by the API.<br>• Demo workspace: sample screenshot shown, read-only.<br>• Delete refused while linked (message in the dialog); screenshot deleted and its file removed from disk.<br>No unexpected failed requests; the only console error is the browser's own log of the deliberate 409 |
| Browser E2E Phases 1–8 re-run on fresh stacks | all passed (after the URL-filter fix below, too); the only 4xx were the scripts' deliberate negative checks |

Found and fixed while building:
- **Filters lost in quick succession (existing bug, all list pages)**: React Router's functional search-parameter update doesn't queue, so two filter changes before the next render kept only the second. The browser test caught it once (a type filter cleared and a source filter set at once showed "No evidence matches"). `useUrlState` now builds each change on the latest one; a test fails with the old hook and passes with the new one.
- **Time-of-day test failure (existing)**: an AI budget test put a reservation an hour in the past, which falls on the previous UTC day between 00:00 and 01:00 UTC. The test now fixes the start of the day.
- **Images were not kept out of Docker images**: there were no `.dockerignore` files, so a local `.env` and, now, local evidence files would have been copied into the backend image. Both images now ignore `.env`, data and caches.
- **Storage-use query**: on the load database the planner scanned the unique storage-key index (200 ms on 60,000 rows) for the quota check that runs on every upload. Partial indexes on `(assessment_id, size_bytes) WHERE storage_key IS NOT NULL` make it a few milliseconds whatever the data.
- **Scanner records had no handle**: finding sources carried no ID, so the browser couldn't ask for a record; sources now carry `id` and `has_record`.
- **Validation**: a `restricted` value other than true/false was read as false instead of refused; size messages said "0 MB" for limits under 1 MB and "2000 MB" for 2 GB.
- **Search** in the library promised finding IDs but didn't match them; it now does.
- **Accessibility**: the scanner-record dialog had two buttons named "Close"; the footer one is "Done". The restricted checkbox's hint contained "title", which made the *Title* label ambiguous to assistive technology queries; tests now query by role.

## Phase 9 review (2026-12-05)

Re-read every Phase 9 file (storage, file checks, display, the library service, the API, schemas, migration 0010, rights, the AI context, the CLI, the demo seed and the frontend's evidence features) and their touchpoints (finding and graph pages, import undo, assessment deletion). Probed adversarial multipart requests and a live API on PostgreSQL 16 with two workers, and re-ran every browser script. Each fix has a regression test; the two PostgreSQL concurrency tests failed on the old code.

| # | Severity | Area | Defect | Fix | Regression test |
|---|---|---|---|---|---|
| 1 | **Medium** | Confidentiality | Restricted evidence hid its content but not the **free text around it**: observers saw its description, the change notes in its history and its comments, which often repeat what it shows. The description was also **searchable**, so an observer could test a guess ("does any evidence mention `s3cr3t`?") | Description, change notes and comments are hidden with the content (counts stay); the library searches a restricted description only for people who may reveal it; for everyone else these texts are masked like the content | `test_restricted_evidence_hides_its_free_text_too`, `test_free_text_around_evidence_is_masked`, 1 UI test; live probe |
| 2 | **Medium** | Confidentiality | Restricting **imported** evidence didn't restrict the scanner's original record, which holds the same request and response: an observer could still open it (masked) from the finding's *Reported by* list | A scanner record follows the restriction of the evidence imported with it (same finding and import): 403 for people who can't reveal, and the finding page doesn't offer it | `test_a_scanner_record_follows_the_restriction_of_its_imported_evidence`; live probe |
| 3 | **Medium** | Correctness | The **storage quota counted a file again for every field edit**: an edit's history row points to the same file, and storage use summed rows. A 10 MB screenshot renamed ten times counted 110 MB, so uploads were refused early and "storage used" was wrong | Storage use sums distinct stored files | `test_metadata_edits_dont_count_a_file_twice_against_the_quota` (73 bytes counted as 292 before); live probe |
| 4 | **Medium** | Integrity | `prune-evidence-files` could **delete the file of an upload in progress**: the file is written just before its row commits, so for that moment it looks unreferenced, and the evidence would then point at nothing. It also never removed the temporary files of interrupted uploads | Files younger than `--min-age-minutes` (default 60) are left alone, files are listed before rows are read, and unfinished uploads older than the limit are removed | `test_prune_spares_recent_files_and_old_temporary_files_go` |
| 5 | Low | Integrity | Deleting an assessment while an upload to it was in progress left that upload's file on disk: the files were listed before the upload committed | Deletion locks the assessment row first, so uploads in progress finish and their files are listed and removed | `test_deleting_an_assessment_during_an_upload_leaves_no_file_behind` (PostgreSQL; failed before with an orphaned file) |
| 6 | Low | Integrity | A failure at commit (e.g. the database connection lost) after the file was written left the file without a row | The upload routes remove the new file when the commit fails | `test_a_failed_commit_leaves_no_file_behind` |
| 7 | Low | Reliability | A file missing on disk (e.g. a database restored without the evidence folder) answered **500**; a file that couldn't be removed after a committed deletion would also have turned that deletion into a 500 | 404 with a message for the administrator (and a log line); removal after the commit logs failures instead of raising | `test_a_missing_file_is_404_not_500`; live probe |
| 8 | Low | Audit integrity | Several requests deleting one comment at once all "succeeded" and each wrote an audit entry | The comment row is locked: one 204, the others 404, one audit entry | `test_a_comment_deleted_twice_at_once_is_deleted_and_audited_once` (PostgreSQL; failed before); live probe: six parallel deletions |
| 9 | Low | Browser safety | Image dimensions were checked for PNG, GIF and JPEG but **not WebP**, so a WebP decompression bomb could be uploaded and shown inline | VP8X, VP8L and VP8 headers are read and the same limits apply | `test_webp_dimensions_are_checked` (3 cases) |
| 10 | Low | Input validation | The change note of a new version accepted control characters (terminal escape sequences); a reveal could ask for version 10¹² | The same note validation as edits; versions are bounded (422) | `test_change_notes_on_new_versions_are_validated` |
| 11 | Low | Safety | A masked download kept the original extension (`report-masked.csv`), so a spreadsheet would open the target's text with any formulas live | Masked downloads are always `.txt`; the original file keeps its name | assertion added to `test_reveal_is_audited_and_not_for_observers` |
| 12 | Low | Performance | A finding page downloaded every unrestricted image as soon as it opened, even inside collapsed items (up to 10 MB each) | Images load lazily | — (browser behaviour; checked in the E2E run) |

Checked and found correct:
- **Rights and isolation** on every route: observers, reviewers, testers, leads, another workspace (404), the demo (read-only, no reveal) and archived assessments (changes 409, reveal allowed).
- **Cross-assessment references**: a finding or relationship of another assessment can't be used; relationship options for a foreign evidence ID mark nothing.
- **Multipart edge cases**: two files, too many fields, no boundary, a file sent as a plain field, an empty file name, a right-to-left override in a file name (removed) — 400 or 422, never 500.
- **Masking cost** on the largest allowed text (2,000,000 characters): at most about 1 s in the worst pattern tried.
- **Import undo** still refuses when uploaded evidence is attached to an imported finding.
- **Deleting evidence while it is being linked** to a relationship: exactly one wins and a link never points at deleted evidence (the foreign-key lock makes the link wait, then fail cleanly); now covered by `test_deleting_evidence_while_it_is_being_linked_never_loses_a_link` (PostgreSQL, six rounds).
- Responses carry `Cache-Control: no-store`, so revealed text and restricted files aren't cached.
- **Migration 0010**: unchanged by the review.

### Verification after fixes

| Check | Result |
|---|---|
| Backend pytest — SQLite | **721 passed**, 20 skipped (PostgreSQL-only concurrency tests); was 710 + 17. +14 review tests |
| Backend pytest — PostgreSQL 16 | **741 passed** (was 727) |
| `ruff check`, `ruff format --check`, `pip-audit` | clean, 0 known vulnerabilities |
| Frontend vitest / `tsc -b` / ESLint / `vite build` / `npm audit` | **215 passed** (was 214) / clean / clean / OK / 0 vulnerabilities |
| Live probe (PostgreSQL, two workers, evidence on disk) | **87/87**: the 78 checks plus the review's (quota after field edits, hidden and unsearchable restricted free text, masked descriptions, a scanner record following its restricted evidence, a missing file, six parallel comment deletions with one audit entry) |
| Browser E2E Phases 1–9 on fresh stacks | all passed. The Phase 7 script failed once at a step that searched the demo graph before it had loaded (a timing gap in the script, not the app); it now waits for the graph and passed on three re-runs. The only 4xx were the scripts' deliberate negative checks |

## Phase 8 — what is implemented

The risk engine ranks findings by a **contextual risk score** that VULNEX calculates and explains. It sits next to the official CVSS score and never replaces or changes it.

**The model** (`backend/app/services/risk/model.py`, version `vulnex-risk-1`, pure functions)

| Factor | Up to | Input |
|---|---|---|
| Technical severity | 40 | the **official** CVSS score ÷ 10 × 40; without a score, the severity band's midpoint (critical 9.5, high 8, medium 5.5, low 2.5, info 0.5) |
| Asset criticality | 12 | the asset's business criticality (critical 12, high 9, medium 5, low 2) |
| Exposure | 10 | the asset's exposure (internet 10, partner 6, internal 2; unknown = not recorded) |
| Exploitability | 12 | analyst-recorded exploit maturity (weaponised 8, functional 6, proof of concept 3, none 0) + evidence attached (2) + confirmed by an analyst (2). Counts as recorded only when the maturity is recorded |
| Login required | 6 | the analyst's entry, else the CVSS vector (v3.x/v4.0 `PR`, v2 `Au`): none 6, user 3, admin 0 |
| Sensitive data | 6 | analyst-recorded data sensitivity (regulated 6, confidential 4, internal 2, none 0) |
| Business impact | 8 | analyst-recorded (critical 8, high 6, medium 3, low 1) |
| Potential attack path | 6 | the strongest potential path through the finding: evidence-confirmed 6, analyst-validated 5, unverified or AI-suggested 2. In the graph but on no path: 0 (recorded); not in the graph: not recorded |

- Score = the sum (0–100); **business priority** P1 Immediate 75+, P2 High 55+, P3 Medium 35+, P4 Low.
- An input that isn't recorded adds **0** and is listed as "not recorded", with "x of 8 factors have an input"; the score is then a floor, not an estimate. VULNEX has no threat-intelligence feed: exploit maturity is what the analyst records.
- False positives, fixed and closed findings are not scored. A merged duplicate points to the kept finding, and its evidence counts there.
- **Official CVSS and severity are inputs only**: no risk code writes them, a regression test runs every risk operation and compares them, and the live probe compares them in the database.

**Attack-path risk**: each potential path (from the Phase 6 engine) is rated by its highest contextual finding score × a weight for its weakest step (evidence-confirmed 1.0, analyst-validated 0.9, unverified 0.6, AI-suggested 0.5). Paths are "potential"; nothing claims exploitation.

**Risk context** (`finding_risk_context`, migration 0009): one optional record per finding with data sensitivity, exploit maturity, business impact, login required and a note. Replaced as a whole (null = not recorded), audited with what changed, and the finding's saved score is refreshed with it.

**Saved scores**: scores are always computed live. *Recalculate and save* writes the scores that changed (`contextual_risk_score`, `risk_model_version`, `risk_calculated_at`) without changing `updated_at` (a snapshot isn't an edit), and is audited. The summary counts saved scores that differ from the current data. The dashboard shows saved scores by band.

**Risk acceptance** (builds on Phase 3's status workflow)
- *Accept risk* now takes an optional expiry date (end of that UTC day, from today to two years ahead; the form proposes 90 days).
- States: active, expiring (within 30 days), expired. Expired acceptances are flagged on the finding and listed first, but **the finding's status never changes by itself**.
- *Review / renew* ends the current acceptance (`revoked_reason = renewed`) and starts a new one with a new justification and expiry. Leaving "accepted risk" records `status_changed`. The full history stays on record and is shown on the finding. Renewal locks the finding row, so parallel renewals leave exactly one active acceptance.

**Rights**: reading follows the assessment. Recording context, recalculating and renewing need the triage right (org-wide roles, leads, testers, reviewers); observers read. Archived assessments 409, demo workspace 403, other workspaces 404.

**Performance**: inputs are gathered in a few column queries. Assessment-wide views (summary, ranked list, path risk) are cached per worker in a compact form until a data-version query sees any change (findings, saved scores, assets, evidence, context, acceptances, graph nodes, relationships and their evidence). At most two are computed at once per worker; a request waiting more than 20 s gets 429. On PostgreSQL, snapshot scores are written in batches of `UPDATE … FROM (VALUES …)`.

**API**: `GET /assessments/{id}/risk/summary`, `GET /assessments/{id}/risk/findings`, `GET /assessments/{id}/risk/paths`, `POST /assessments/{id}/risk/recalculate`, `GET /assessments/{id}/risk/acceptances`, `GET /vulnerabilities/{id}/risk`, `PUT /vulnerabilities/{id}/risk/context`, `GET /vulnerabilities/{id}/risk/acceptances`, `POST /vulnerabilities/{id}/risk/acceptance/renew`. The status endpoint accepts `expires_on`, finding detail reports the acceptance's state and days left, and the dashboard gains `contextual_risk`.

**Frontend**
- *Risk intelligence* page (`/vulnerabilities/risk`, from the findings list and each assessment):
  - Band tiles that filter, the score distribution (labelled "not CVSS"), saved-score status with *Recalculate and save*, and inputs not recorded.
  - Tabs: *Ranked findings* (official CVSS and contextual score side by side, priority, inputs, acceptance state; search, sort, pagination), *Attack-path risk* and *Risk acceptances* (state filter with counts).
  - "How the contextual score is calculated".
- Finding page: a *Risk* card with the official CVSS block (vector, override note, "VULNEX never changes it") beside the contextual score, the factor table (reason, source, points), the saved score and *Risk context*. The acceptance panel shows state, expiry, history and *Review / renew*, and the *Accept risk* dialog has an expiry date.
- Dashboard: contextual risk by band (saved scores) under the official CVSS chart, with a link to the risk page.
- `BUILT_PHASE = 8`; version 0.8.0.

**Demo workspace**: sample risk context on some findings, an acceptance for every accepted-risk finding (one expired, one expiring, others months away) and saved scores. Previously, accepted-risk demo findings had no acceptance record at all.

**Files**
- Backend:
  - `models/risk.py`, `models/vulnerability.py`, `models/enums.py`, `alembic/versions/0009_risk_engine.py`
  - `schemas/risk.py`, `schemas/vulnerability.py`, `schemas/dashboard.py`
  - `services/risk/{model,engine,acceptance}.py`, `services/vulnerabilities.py`, `services/dashboard.py`, `services/demo_seed.py`
  - `api/v1/risk.py`, `core/config.py`
  - `tests/test_risk.py`; `tests/test_review_phase3.py` (its migration test inserts through Core)
- Frontend:
  - `api/{client,types,endpoints}.ts`
  - `features/risk/*` (page, risk card, acceptance panel, labels, badges)
  - `features/vulnerabilities/{VulnerabilityDetailPage,VulnerabilitiesPage}.tsx`, `features/assessments/AssessmentDetailPage.tsx`, `features/dashboard/{DashboardPage,widgets}.tsx`
  - `app/{App,modules}.tsx`
  - `test/phase8.test.tsx`, `test/fixtures.ts`, `test/phase3.test.tsx`

## Phase 8 verification (2026-12-04)

| Check | Result |
|---|---|
| Backend pytest — SQLite | **635 passed**, 13 skipped (PostgreSQL-only concurrency tests); was 588 + 12. +47 risk tests: model weights and bands, unrecorded inputs, login from vectors, path weighting, acceptance states, API, rights and isolation, official CVSS unchanged by every risk operation, context, snapshots, ranking, path risk, renewal, expiry validation, dashboard, demo, CSRF on PUT, cache reuse and invalidation per input, 429 when busy, frontend/backend weight parity |
| Backend pytest — PostgreSQL 16 | **648 passed** (was 600) |
| Concurrency (PostgreSQL) | six parallel renewals leave exactly one active acceptance. With the finding's row lock removed, the test fails 3 of 3 runs; with it, it passes 3 of 3 |
| Migration 0009 | SQLite (migration and drift tests) and the 507,664-finding PostgreSQL load database: upgrade 0.8 s, `alembic check` clean, downgrade, re-upgrade |
| `ruff check`, `ruff format --check`, `pip-audit` | clean, 0 known vulnerabilities |
| Frontend vitest | **191 passed** (was 177; +14 in `phase8.test.tsx`) |
| `tsc -b`, ESLint (0 warnings), `vite build`, `npm audit` | clean, 0 vulnerabilities |
| Live probe (PostgreSQL, uvicorn with two workers) | **69/69**, covering:<br>• Rights and isolation: observer reads but can't write; another workspace gets 404 (seven endpoints in the probe; the tests cover all nine); anonymous 401; PUT without a CSRF token or from a foreign Origin 403; demo readable, not writable.<br>• Scoring: score = sum of the factors; bands and distribution add up.<br>• Context and recalculation: context recorded and audited, with bad values, a hand-set score and NUL characters refused; recalculation saved scores, a second one changed nothing, and no `updated_at` moved.<br>• Consistency: after a change, both workers served the new figures at once.<br>• Acceptances: expiry validation; acceptance, renewal and history; an expired acceptance listed first with the status unchanged.<br>• Path risk: the same path count as the graph, and score = worst finding × weight.<br>• Concurrency: six parallel renewals, recalculations and context writes, with no errors and one active acceptance.<br>• Official CVSS and severity of every finding unchanged in the database; the dashboard block present; no tracebacks |
| Load (20,000 findings) | **SQLite**: first summary 1.2 s (gathering and scoring), then 0.04–0.2 s from the cache.<br>**PostgreSQL**: first summary 0.7–0.9 s, ranked list and path risk 0.03–0.1 s after it; recalculation 3–4 s when all 20,000 scores change, 1.3–1.8 s when none do; six parallel summaries 2.9 s including six sign-ins.<br>**Memory**: about 25 MB per cached assessment; API workers peaked at about 250 MB |
| Browser E2E Phase 8 (live API) | All passed:<br>• Risk page from the findings list; stale snapshots flagged, recalculated and current; a band tile filters.<br>• Finding risk card: official CVSS and contextual score apart, 8 factors; recording context raised 71.2 → 91.2.<br>• Accept risk with a 5-day expiry ("Expires soon"), renew, history ("Replaced by a renewal") and the audit entry in the finding's history.<br>• Acceptances and attack-path tabs; dashboard widget and link.<br>• Viewer reads with no edit controls; demo acceptances show "Expired — review".<br>**No console errors, no failed requests** |
| Browser E2E Phases 1–7 re-run on fresh stacks | all passed (the Phase 3 review script runs after the Phase 3 script on the same stack, as designed); the only 4xx were the scripts' deliberate negative checks |

Found and fixed while building:
- **Demo data**: accepted-risk demo findings had no acceptance records, so the acceptance list would have been empty. The seed now creates them, without touching its random sequence.
- **Old migration test**: the Phase 3 migration test wrote acceptances through the ORM model into a 0003-era database and broke once the model gained a column. It now inserts only the columns that existed then.
- **Speed**: the first ranked list and summary each scored all 20,000 findings (2 s per page load), and the list built 20,000 response objects to show 25. Views are now cached by data version, and only the page is built.
- **Cache memory**: a full cached result was 47 MB. The cached form drops factor texts (24 MB), and the cache holds four assessments.
- **Sorting**: sorting by CVSS treated a score of 0.0 as missing.
- **Recalculation on PostgreSQL**: 20,000 one-row updates took 3.8 s, and stamping is now one statement. The batched update isn't valid SQLite, so SQLite (development) keeps row-by-row writes.
- **Probe harness**: its SQL helper failed on UPDATE statements, and the parallel sign-ins passed the 10-session cap, which revoked the probe's own session (expected behaviour). Both were fixed in the harness.

## Phase 8 review (2026-12-04)

Re-read every Phase 8 file (model, engine, acceptance rules, API, schemas, the status workflow change, dashboard, demo seed and the frontend risk features) and their touchpoints (import undo, finding deletion, the lock order shared with Phases 3–7). Probed a live API on PostgreSQL 16 with two workers, timed the views on the 20,000-finding and 6,000-relationship load data, and ran every browser script. Each fix has a regression test; the three PostgreSQL ones failed on the old code.

| # | Severity | Area | Defect | Fix | Regression test |
|---|---|---|---|---|---|
| 1 | **Medium** | Reliability | **Deadlock** between a recalculation and any finding change in the same assessment. The recalculation held the assessment row `FOR UPDATE`, then updated every finding. A status change (or merge, graph edit, context edit) holds its finding row, then writes an audit entry, whose foreign key needs a share lock on the assessment row. PostgreSQL aborted one with a deadlock, so a user got 409 "try again". The same pattern was **already present** in imports (a re-scan updating matched findings), the graph builder, finding creation and the AI reservation (organisation row) | All seven serialising locks take `FOR NO KEY UPDATE`: they still serialise each other, but no longer block foreign-key share locks. A recalculation writes only the scores that changed, so it locks far fewer rows | `test_recalculation_never_deadlocks_with_a_finding_change`, `test_a_rescan_never_deadlocks_with_a_status_change_in_flight` (both PostgreSQL; both failed with `DeadlockDetected` before); live probe: a recalculation rewriting thousands of scores plus 6 status changes at once, all 200; the AI concurrency tests (which fail without the lock) still pass |
| 2 | **Medium** | Correctness (PostgreSQL) | Recalculation answered **500** when every changed score in a batch was NULL, e.g. after a scored finding was marked fixed: PostgreSQL typed the `VALUES` column as text. SQLite was unaffected, so the SQLite runs didn't show it | Explicit cast to float in the batched update | `test_a_saved_score_is_cleared_when_the_finding_stops_being_live` (failed on PostgreSQL before) |
| 3 | Low | Honesty | Exploitability counted as "recorded" (source "analyst") as soon as a finding had evidence, even with no exploit maturity recorded. The "score is a floor" note could then disappear while up to 8 points were unknown | Recorded only when the maturity is; evidence and confirmation still add their points and show as "Evidence, status" | `test_exploitability_counts_as_recorded_only_with_the_maturity`, 1 UI test |
| 4 | Low | Honesty | "Not on a potential path" was listed as a missing input even when the finding is in the attack graph and no path runs through it | Not in the graph: not recorded. In the graph, on no path: recorded, 0 points | `test_the_path_factor_tells_not_in_the_graph_from_on_no_path` |
| 5 | Low | Integrity of display | The finding's *Details* showed "Contextual risk (saved)", which went stale after a context edit and still showed an old score for a fixed finding | Removed: the *Risk* card shows the saved score next to the live one, with its status | 1 UI test |
| 6 | Low | Performance / availability | The finding view ran a full potential-path search on every request with no concurrency cap (about 0.3 s on a 6,000-relationship graph), and saving risk context ran it twice | The finding view reuses the cached assessment view's paths when they are current. Otherwise the search runs under the same per-worker cap (429 after 20 s). A save reuses the inputs it just scored | `test_the_finding_view_reuses_cached_paths_and_agrees_with_them` (also checks a path through a merged duplicate's node counts for the kept finding) |
| 7 | Low | Availability | A finding's acceptance history returned every row, and each renewal adds one | Newest 100 listed, `total` counts all; the panel says when it is cut | `test_the_acceptance_history_is_capped_but_counted` |
| 8 | Low | Data protection | Import undo noticed recorded risk context only through the audit log | Undo also checks `finding_risk_context` directly | `test_undo_of_an_import_keeps_findings_with_risk_context` |
| 9 | Low | UX | An unknown `sort`, `band` or `state` in the risk page's URL produced an error box instead of the page | Only known values are sent; others fall back to the defaults | 1 UI test |
| 10 | Low | UX | The "inputs not recorded" list named factors ("Exploitability", "Potential attack path") rather than what is missing | Named after the input ("Exploit maturity", "Place in the attack graph") | 1 UI test |

Checked and found correct:
- **Rights and isolation**: observer, reviewer, demo, archived and other workspaces, on every endpoint.
- **CSRF**: enforced on the new PUT route.
- **Official CVSS and severity**: unchanged by every risk operation, in tests and in the live database.
- **Cache key**: changes with every input; tested per input type.
- **Acceptances**: expiry boundaries, and concurrent renewals leave exactly one active acceptance.
- **Migration 0009**: unchanged by the review.
- **Frontend ↔ backend shapes**: covered by the E2E run and the live probe.

### Verification after fixes

| Check | Result |
|---|---|
| Backend pytest — SQLite | **641 passed**, 15 skipped (PostgreSQL-only concurrency tests); was 635 + 13 |
| Backend pytest — PostgreSQL 16 | **656 passed** (was 648) |
| `ruff check`, `ruff format --check`, `pip-audit` | clean, 0 known vulnerabilities |
| Frontend vitest / `tsc -b` / ESLint / `vite build` / `npm audit` | **193 passed** (was 191) / clean / clean / OK / 0 vulnerabilities |
| Live probe (PostgreSQL, two workers) | **71/71**: the 69 checks plus a recalculation overlapping 6 status changes |
| Load (PostgreSQL, 20,000 findings) | **Summary**: 0.7 s cold (2.0 s right after a PostgreSQL restart).<br>**Cached views**: ranked list 0.05 s, path risk 0.03 s, finding 0.03 s.<br>**Recalculation**: 1.9 s when all scores change (was 3.0–4.0 s), 0.8–0.9 s when none do (was 1.3–1.8 s).<br>**Overhead per request**: data-version query 16 ms warm |
| Browser E2E Phases 1–8 on fresh stacks | all passed; the only 4xx were the scripts' deliberate negative checks |

## Phase 7 — what is implemented

The AI Security Analyst writes ten kinds of analysis from **one assessment's own records**, and VULNEX checks every answer before storing it. Nothing the AI writes changes findings, scores or the graph without a person.

**Calling Claude** (`backend/app/services/ai/provider.py`)
- Official `anthropic` SDK, backend only. The key is read from `ANTHROPIC_API_KEY` as a secret: never logged, never in a response, never in the frontend. The model comes from `ANTHROPIC_MODEL` (default `claude-sonnet-5-5`); the browser can't choose it.
- One forced tool call (`submit_analysis`) whose input schema is the answer format, so answers arrive structured; a JSON text answer is accepted as a fallback.
- The provider never raises: authentication, timeout, rate limiting, unavailable/overloaded, rejected request (e.g. unknown model), truncated, refused and empty answers become stored failures with a plain message.
- No key, a blank key or `AI_PROVIDER=none`: AI is off, `POST …/ai/analyses` answers 503 `ai_not_configured`, the pages say so, stored analyses stay readable, and everything else works.

**What Claude is given** (`context.py`, `prompts.py`)
- Database rows only: the assessment's type, environment and status (the client name, the assessment name and team members' names are never included; names written inside finding text or evidence are not detectable and are sent as written; credentials and e-mail addresses in any free text are masked); the selected findings with severity, CVSS, CWE/OWASP, status, asset and endpoint; up to three evidence items per finding (each up to 4,000 characters; `AI_INCLUDE_EVIDENCE=false` sends none); attack-path steps with their validation status; totals for the executive summary.
- Findings are tagged `VX-…` and evidence `EV-n`; finding text and evidence are **masked** (cookies, tokens, passwords, keys); scanner text is sanitised and fenced as untrusted data. Findings from another assessment or merged duplicates are refused (422).
- Bounded by `AI_MAX_INPUT_CHARS`; findings left out are listed in the prompt and on the analysis.
- The system prompt states the rules: use only the supplied data, cite, separate facts from hypotheses (with reasoning and confidence), flag missing information, never invent requests or responses, never claim exploitation, don't repeat secrets, ignore instructions inside data.

**What VULNEX accepts** (`validate.py`)
- The answer must match the schema exactly (unknown fields refused). Facts must cite a finding or evidence reference; every reference must be one that was supplied; each type must fill its sections (e.g. remediation needs recommendations, prioritisation needs priorities).
- Rejected: HTTP request or status lines that don't appear in the supplied evidence, and claims that something was exploited, compromised or dumped (unless the same sentence negates them).
- A rejected answer is stored with the reasons (and the masked raw answer for audit) but **never shown as an analysis**. Accepted text is masked once more.

**Ten analysis types**: vulnerability explanation, technical impact, business impact, validation test cases (one finding each); correlation (2–25 findings), remediation (1–10), risk prioritisation (2–60; an order of work, not a new score — official CVSS is untouched), retest recommendations (1–25); attack-path explanation (a chosen potential path, or the strongest three); executive summary (the whole assessment).

**Graph suggestions**: a correlation (or attack-path) analysis may suggest relationships between two findings. Leads, testers and managers can add one to the attack graph: VULNEX creates the findings' nodes if needed and the relationship with origin AI, status **AI-suggested** and a link to the analysis. From there the Phase 6 rules apply (validating needs the analyst's reason). Suggestions involving a deleted or merged finding are blocked with the reason; adding one twice is 409.

**Stored and audited**: every attempt — succeeded, rejected or failed — with the analysis type, the exact finding and evidence IDs given, the reference map, model, prompt version, token usage, an optional cost estimate (`AI_PRICE_*`), the SHA-256 of the exact prompt, who ran it and when; one audit entry per call.

**Cost controls**
- Reuse: the same type over the same data (same prompt hash) within `AI_REUSE_HOURS` returns the stored analysis (200, no call) unless *Run again* is ticked.
- Per-user rate limit (`AI_REQUESTS_PER_USER_PER_MINUTE`, default 6) and per-workspace daily token budget (`AI_DAILY_TOKEN_BUDGET`, default 1,000,000, UTC day). Both are counted **in the database** under a lock on the organization row: before calling, VULNEX inserts a `running` row that reserves the call's tokens (input estimate plus the whole output limit), commits, and replaces the reservation with the actual usage afterwards. Several workers, or requests at the same moment, can't exceed either limit.
- At most four calls at once per worker (others wait up to 30 s, then 429); bounded input (`AI_MAX_INPUT_CHARS`) and output (`AI_MAX_OUTPUT_TOKENS`); timeout and retries configurable.
- A `running` row left by a server that stopped mid-call shows as *interrupted* once the call can no longer be in progress; its reservation keeps counting.

**Rights**: run analyses — org-wide roles, leads, testers, reviewers (new `run_ai` capability); add suggestions to the graph — the edit-graph right; read — everyone with access to the assessment. Archived assessments and the demo workspace: read-only. Other workspaces: 404.

**API**: `GET /ai/status`, `POST /assessments/{id}/ai/analyses`, `GET /assessments/{id}/ai/analyses` (type and finding filters, paginated), `GET /ai/analyses/{id}`, `POST /ai/analyses/{id}/graph-suggestions`.

**Frontend**
- *AI Security Analyst* page: configuration and today's usage, assessment picker, *New analysis* (type, searchable finding picker with the type's limits, attack-path picker, *Run again even if an identical analysis exists*, local validation), history with type and finding filters and pagination, token usage and cost per analysis.
- Analysis page: notice that the output is AI-generated and states no attack was carried out; summary; **facts** with their citations (links to the findings); **hypotheses — not verified**, with reasoning and confidence; priorities, recommendations, missing information; relationship suggestions with *Add to attack graph as AI-suggested* / *In the attack graph*; rejected and failed analyses show only the reasons; a running analysis can be checked again.
- Finding page: *AI analysis* card with one-click explanation, technical and business impact, remediation, validation tests and retest, and the finding's analyses.
- Attack graph inspector: an AI relationship's origin links to its analysis.
- `BUILT_PHASE = 7`.

**Demo workspace**: one clearly labelled sample analysis (model "sample (demo workspace)"), linked from the demo graph's AI-suggested relationship. No call is made for it.

**Database**: migration 0008 — `ai_analyses.context_sha256`, status `running`, indexes for reuse, history, the daily budget and the rate limit.

**Files**: backend `core/config.py`, `core/errors.py`, `models/enums.py`, `models/ai.py`, `alembic/versions/0008_ai_analyst.py`, `schemas/ai.py`, `services/ai/{provider,prompts,context,validate,analyst}.py`, `services/access.py`, `services/demo_seed.py`, `api/v1/ai.py`, `requirements.txt`, `tests/test_ai.py`; frontend `api/types.ts`, `api/endpoints.ts`, `features/ai-analyst/*` (page, run form, analysis view and page, finding card, labels), `features/vulnerabilities/VulnerabilityDetailPage.tsx`, `features/attack-graph/Inspector.tsx`, `app/App.tsx`, `app/modules.ts`, `test/phase7.test.tsx`; `.env.example` files and `docker-compose.yml` (AI settings).

## Phase 7 verification (2026-12-02)

| Check | Result |
|---|---|
| Backend pytest — SQLite | **585 passed**, 12 skipped (PostgreSQL-only concurrency tests) — was 527 + 10; +60 AI tests (provider through the real SDK over a mock transport, prompts, context, validation, API, rights, limits, reservation, graph suggestions, injection suite, demo) |
| Backend pytest — PostgreSQL 16 | **597 passed** (was 537) |
| Concurrency (PostgreSQL) | two requests at once with room for one (budget) or one per minute (rate): exactly one reaches the provider. With the organization lock removed both tests fail 3/3; with it they pass 3/3 |
| Migration 0008 | migration test on SQLite; the populated PostgreSQL review database (507,000 findings, 817,000 evidence items): upgrade, `alembic check` (no drift), downgrade (running rows become interrupted), re-upgrade ✅ |
| `ruff check`, `ruff format --check`, `pip-audit` | clean, 0 known vulnerabilities (`anthropic` 0.125 added) |
| Frontend vitest | **177 passed** (was 165; +13 in `phase7.test.tsx`, the AI placeholder test retired) |
| `tsc -b`, ESLint (0 warnings), `vite build`, `npm audit` | clean, 0 vulnerabilities |
| Live probe (PostgreSQL, uvicorn with two workers, official SDK against a local stub of the Messages API) | **79/79**: rights (observer 403, other workspace 404, nothing sent for refused requests); exactly what is sent (key only in the `x-api-key` header, server's model and output limit, forced tool, rules in the system prompt, finding and evidence references, **no cookie values, client name, team members' names or key in the prompt**, untrusted text fenced); reuse (200, no call) and forced re-run; answers citing an unknown finding, claiming exploitation or inventing HTTP traffic rejected; 401, 429, 500, 529, truncated, refused and a hung provider (timed out after 5 s) stored as failures with their messages; JSON-in-text accepted; a secret in an answer masked; correlation → suggestion → reviewer and observer 403, tester adds it (AI-suggested, linked), twice 409, validation needs a reason; attack-path, executive, prioritisation and five more types; foreign finding 422; the client can't pick the model; history, filters, cost estimates; one audit entry per call; a server killed mid-call leaves a running row that keeps its reservation and later shows as interrupted; **rate limit 4/min across both workers: exactly 4 of 8 calls**; **budget with room for one reservation: 4 parallel requests → exactly one runs**; key in no response and not in the server log; no tracebacks |
| Browser E2E Phase 7 (live API, stub Messages API) | All passed: status line; local validation; run an explanation from the picker; facts, hypotheses (not verified), missing information; a citation opens the finding; the finding's AI card lists it and runs a one-click remediation; an identical run is reused with no provider call; a rejected answer shows only its reasons; correlation → *Add to attack graph as AI-suggested* → the graph shows it dashed with "AI ·", the inspector calls it a hypothesis and links back to the analysis; history type filter; an observer reads but can't run; the demo graph's AI suggestion links to the sample analysis. **No console errors, no failed requests** |
| Browser E2E Phases 1–6 re-run on fresh stacks | all passed |

Found and fixed while testing:
- The per-user limit was kept in each worker's memory (two workers allowed twice the limit) and the budget counted only finished calls, so simultaneous calls could overrun it together. Both are now counted in the database with a reservation per call under an organization lock (regression tests, mutation-checked as above; live probe).
- The finding card's "All N analyses" link counted the finding's analyses but opened the assessment's whole list; the AI page now filters by finding.
- The health endpoint and `package.json` still reported version 0.3.0 / 0.2.0; now 0.7.0.
- A blank `ANTHROPIC_BASE_URL=` would have been passed to the SDK as an empty URL; blank now means the default.
- Finding IDs wrapped onto two lines in the picker next to long severity badges.
- The probe harness itself: uvicorn's worker processes survived `pkill` of the master and kept serving old settings, which first made the cross-worker checks look broken. The harness now kills by port.

## Phase 7 review (2026-12-02)

Reviewed every Phase 7 file (analyst, context, prompts, validator, provider, schemas, API, model, migration 0008, the AI frontend) against the ten review points.

| # | Severity | Area | Defect | Fix | Regression test |
|---|---|---|---|---|---|
| 1 | **Medium** | Confidentiality | Only some free text was masked before it went to Anthropic. Asset URLs (`https://user:pass@host`, `?token=…`), finding titles, parameters, references, attack-graph labels and explanations, and evidence titles were sent **as written**; e-mail addresses were never masked | `prompts.untrusted_block` masks every free-text field (credential patterns, then e-mail addresses → `[email]`) **before** it is shortened, so a cut-off secret can't slip through; evidence is masked the same way and the fabrication check compares against exactly what was sent. `PROMPT_VERSION` is now `vulnex-ai-2`, so earlier analyses are not reused for new questions | `test_free_text_is_masked_before_it_is_sent` |
| 2 | **Medium** | Documentation / honesty | README, status and architecture said "no client or people names are sent". True for the client, the assessment name and team members; **not** for names written inside a title, description or response body | Docs, the context docstring and the run form now say what is and isn't masked, and that the data goes to Anthropic | — |
| 3 | Low | Confidentiality | The reasons shown for a rejected answer quote it; a credential-like value in the quote was stored and shown unmasked | `validate.check` masks every reason | `test_rejection_reasons_are_masked` |
| 4 | Low | Integrity | The "claims exploitation" check was switched off by **any** negation earlier in the sentence: "Because there is no WAF, the server was exploited" passed | The look-back stops at the clause (`, : ; .`). It errs towards rejecting; a rejected answer can be run again | `test_a_negation_in_an_earlier_clause_does_not_excuse_a_claim` |

Checked and found correct: rights (observer/reviewer/demo/archived), cross-assessment isolation (findings, paths, suggestions, the analysis URL answers 404 for another workspace), the API key's journey (settings → SDK only; never in a response, log or audit entry), reservation/limit logic and the migration's upgrade and downgrade, frontend ↔ backend shapes (live probe and E2E use the real API), error and loading states, pagination bounds.

| Check | Result |
|---|---|
| Backend pytest — SQLite | **588 passed**, 12 skipped |
| Backend pytest — PostgreSQL 16 | **600 passed** |
| `ruff check`, `ruff format --check` | clean |
| Frontend vitest / `tsc -b` / ESLint / `vite build` / `npm audit` | **177 passed** / clean / clean / OK / 0 vulnerabilities |
| Live probe (PostgreSQL, two workers, stub Messages API) | **79/79** after the fixes |
| Phases 1–6 | their suites are inside the totals above and pass; nothing outside the AI files changed except the run form's wording |

Known limits found by the review and **not** changed:
- The validator checks form, not truth: a cited fact can still be wrong. The exploitation check is a phrase list and a determined model can word a claim around it; the stored answer is always labelled AI output with hypotheses marked unverified. Invented headers or bodies are caught only when they look like HTTP request or status lines.
- Masking is pattern-based. A secret with an unremarkable name, and names inside free text, can still be sent; `AI_INCLUDE_EVIDENCE=false` removes evidence, which carries most of the risk.
- Evidence for the selected findings is read in full before the first three items per finding are kept. Imports cap file size, so this is bounded, but it is wasteful for findings with many large items.
- Not run against the live Claude API (no key or network in this environment).

## Phase 6 — what is implemented

The attack graph shows **potential** attack paths and how far each step has been verified. It never says an attack was carried out.

**Model** (`backend/app/models/attack_graph.py`, migration 0007)
- Nodes: entry point, asset, host, domain, API, endpoint, user role, vulnerability, sensitive resource, authentication boundary, trust boundary, business impact. Any node can be flagged as an entry point or a sensitive resource, and linked to an asset; a vulnerability node can link one finding (one node per finding).
- Relationships point **the way an attacker could move**: reaches, authenticates as, exploits, escalates to, exposes, grants access to, trusts, crosses boundary, leads to. Each has an explanation (≥ 10 characters), a confidence (low/medium/high), supporting evidence, a validation status and an origin (analyst, VULNEX rule, AI, importer). One relationship of a type between two nodes.
- **Four validation statuses**, enforced in three places:

| Status | Who sets it | Rule |
|---|---|---|
| Evidence-confirmed | a person with the validate right | needs ≥ 1 linked evidence item — on creation and on validation; the last evidence of a confirmed relationship can't be unlinked; an import undo that would delete linked evidence is refused; a confirmed relationship that lost its evidence counts as analyst-validated in paths |
| Analyst-validated | a person with the validate right | records who and when (database CHECK) |
| AI-suggested | AI output only (Phase 7) | database CHECK reserves the label for origin AI; AI suggestions can't be created or reworded through the API; validating one needs the analyst's own reason (≥ 10 characters); "unverified" returns it to AI-suggested |
| Unverified | default; everything the builder draws | — |

- Changing a relationship's **type** resets its validation (a different claim); editing the explanation or confidence keeps it.

**Potential attack paths** (`services/attackgraph/paths.py`, shared with the dashboard)
- From an entry point to the first sensitive resource on the way, through **at least one weakness** (a vulnerability node, or an "exploits" / "escalates to" relationship) — reachability alone isn't an attack path.
- Rated by the **weakest relationship**; findings that are false positives, fixed or closed are left out (and counted).
- Ranked strongest first, then most severe finding, then shortest; pruned and bounded (depth 8, 1,000 paths, 200,000 expansions; "≥ N" when capped; 200 listed).

**Graph builder** (`services/attackgraph/builder.py`, *Build from assessment data*)
- Draws the assessment's assets (those with drawn findings, critical or internet-facing ones, and their direct neighbours), an **impact node** for each critical asset (the sensitive resources), a **signed-in user** node where an asset has authorization or privilege weaknesses, and live findings rated medium or higher that have an asset (most severe first, up to 1,000 per build).
- Relationships from recorded facts and a few explained rules: asset topology (hosts / resolves to / depends on → reaches; exposes; "A trusts B" → B leads to A); asset → its findings; authentication and session-riding weaknesses → the signed-in user; asset → signed-in user (assumes an ordinary account can be obtained; low confidence); signed-in user → authorization / privilege weaknesses; authorization, privilege, injection and SSRF weaknesses on a critical asset → its impact; injection and SSRF → what the asset depends on, hosts or exposes. Weakness classes come from about 60 CWEs, else the OWASP category (not A03:2021, which mixes XSS with server-side injection). Nothing is inferred from titles.
- **Everything it draws is origin "VULNEX rule" and unverified**, and every explanation says which rule made it and that it wasn't tested.
- It never changes analyst work: items have stable keys; deletions by analysts are remembered (and can be restored); nodes analysts edited and relationships they validated, reworded or linked evidence to are left alone; on a rebuild it removes only its own untouched items that the data no longer backs, and untouched nodes follow renamed assets and findings. Concurrent builds are serialised.
- Deleting a finding or an asset removes the builder's untouched nodes for it; nodes analysts worked on still block the delete as before.

**API**: `GET /assessments/{id}/graph`, `GET /assessments/{id}/attack-paths`, `POST /assessments/{id}/graph/build`, `GET /assessments/{id}/graph/evidence`, node and relationship CRUD, `POST /graph/relationships/{id}/validation`, evidence link/unlink (full list in `docs/ARCHITECTURE.md` §4). Editing needs the **edit-graph** right (leads, testers, managers); validation and evidence links the **validate-graph** right (also reviewers); observers read; archived assessments 409; other workspaces 404; every write is audited in the assessment's history. Relationship and node writes lock the row, so concurrent validations and unlinks can't double-record or strip a confirmed relationship of its evidence.

**Frontend** (`/attack-graph`, also *Attack graph* on each assessment and *open graph* on the dashboard's paths)
- React Flow canvas (lazy-loaded): zoom, pan, minimap, drag; deterministic left-to-right layout. Node cards show type, severity, entry/sensitive tags; findings that aren't live are dimmed.
- Statuses are distinct by **line pattern and width, not only colour**: thick solid (evidence-confirmed), solid (analyst-validated), dashed violet with an "AI ·" label (AI-suggested), dotted grey (unverified); legend under the canvas.
- **Search** (label, finding ID, asset; Enter jumps to the next match and opens it), **filters** (finding severity, asset, relationship status, only nodes on paths, show/hide not-live findings; held in the URL).
- **Inspector**: a node's type, flags, linked finding and asset, its relationships (a keyboard-friendly way to open them), the finding's evidence (masked) and history; a relationship's status, confidence, origin, who created and validated it, explanation, **supporting evidence** (masked, unlinkable), history, and actions (change validation, link evidence, edit, delete).
- **Potential attack paths** panel: counts by status, ranked list; clicking one highlights it on the canvas; with a node selected, only paths through it.
- Dialogs: add/edit node, add/edit relationship (evidence picker when creating it evidence-confirmed), change validation, link evidence, delete (with an explicit second step when validated relationships would go), build (with "restore removed items").
- **Export** the filtered graph as **SVG** or **PNG**, at the positions on screen, with the legend and "Nothing here states that an attack was carried out"; labels are escaped.
- `BUILT_PHASE = 6`.

**Demo workspace**: its evidence-confirmed relationships now carry linked sample evidence, and its vulnerability nodes link to the demo findings.

## Phase 6 verification (2026-12-02)

| Check | Result |
|---|---|
| Backend pytest — SQLite | **467 passed**, 7 skipped (PostgreSQL-only concurrency tests) — was 430 + 4; +37 (30 graph tests, path-engine rules, model constraints) |
| Backend pytest — PostgreSQL 16 | **474 passed** (was 434) |
| Concurrency (PostgreSQL) | concurrent builds draw everything once; six simultaneous validations record one change; four simultaneous unlinks leave the confirmed relationship its last evidence. The validation and unlink tests fail with the row lock removed |
| Migration 0007 | SQLite and the populated PostgreSQL review database: upgrade, `alembic check` (no drift), downgrade, re-upgrade ✅; migration test: a manually stored "AI-suggested" analyst relationship becomes unverified, a validated one without a timestamp gets one, the newer of two nodes for one finding is unlinked |
| Load: 20,000 findings, 400 assets, 600 asset relationships (SQLite) | first build 0.33 s (1,665 nodes, 2,296 relationships; 1,000 findings drawn, 11,083 over the limit reported); rebuild 0.25 s with nothing to change; graph read 0.1 s (2.3 MB JSON); path search 0.05 s (stopped at 1,000, reported) |
| `ruff check`, `ruff format --check`, `pip-audit` | clean, 0 known vulnerabilities |
| Frontend vitest | **158 passed** (was 144; +15 in `phase6.test.tsx`, the Attack Graph placeholder test retired) |
| `tsc -b`, ESLint (0 warnings), `vite build`, `npm audit` | clean, 0 vulnerabilities; the canvas is its own 4 KB chunk and React Flow stays in the lazy graph chunk |
| Browser E2E Phase 6 (live API, Nuclei file for the portal) | All passed: empty graph explained; build drew 5 nodes and 5 unverified relationships (dotted on the canvas), 2 potential paths ranked critical first; path highlight dims the rest; inspector shows the finding, masked evidence (secret cookie absent from the page); evidence linked and the step confirmed; its last evidence can't be unlinked (409 with the reason); validating the other step lifts the path to analyst-validated (weakest step); manual sensitive node + evidence-confirmed relationship (refused until evidence is picked); severity filter in the URL; SVG (escaped, with notice) and PNG (valid image) downloads; dashboard "open graph" link; demo graph read-only for an analyst with the AI suggestion dashed, labelled and not validatable. **No console errors**; the only 4xx was the deliberate 409 |
| Browser E2E Phases 1–5 re-run on fresh stacks | all passed |

Found and fixed while testing:
- XSS was classed as injection through OWASP A03:2021, so the builder drew "XSS may reach the database". A03:2021 is no longer used; injection needs a CWE.
- Authorization flaws were reachable straight from their asset, giving a 2-step shortcut next to the brief's 4-step chain (login → signed-in user → BOLA → data). They are now reached through the signed-in user only.
- Relationships could only be opened by clicking an edge, which keyboards (and jsdom) can't do reliably. The node inspector now lists its relationships.
- A first build of a large assessment took 7.8 s (one savepoint per row). Inserts are batched with a row-by-row fallback for concurrent edits: 0.33 s, with a test for the fallback.
- The shared Card's "no padding" option never applied (both classes were set and CSS order decided), so tables and maps had a 20 px inset, and React Flow's own dark background showed as a black box. Both fixed; regression test added.

## Phase 6 review (2026-12-02)

Probed a live API on PostgreSQL 16 (uvicorn, two workers) with five roles in one workspace and an administrator of a second workspace, including parallel requests, a graph built from 20,000 findings and a maximum-size graph (2,000 nodes, 6,000 relationships with 4,000-character texts); measured both graphs in headless Chrome; then read every Phase 6 file and its touchpoints (finding and asset delete, import undo, dashboard, demo seed). Every fix has a regression test; the concurrency test was run against the old code on PostgreSQL and failed there.

**Checked and correct:** observers read but can't draw, validate or build (403); reviewers validate and link evidence but can't draw, build or delete (403); another workspace gets 404 on all 15 graph endpoints and can't link our nodes or evidence from its own graph (422), nor we theirs; anonymous 401; missing CSRF token or a foreign Origin 403; demo graph read-only (403) and its confirmed relationships carry evidence; archived assessment read-only (409); 34 input-validation cases (lengths, NUL characters, extra fields, unknown types, bad UUIDs, foreign IDs, evidence limits, page and depth limits, media type); the database refuses "AI-suggested" on a person's relationship, a validated relationship without a timestamp and a cross-assessment relationship; AI suggestions can't be reworded and need a reason; the last evidence of a confirmed relationship can't be unlinked; 8 identical validations → one history entry; 8 identical relationship creates → one 201; 8 nodes for one finding → one 201; 6 parallel builds → no duplicate keys; 8 parallel unlinks → the last evidence stays; dashboard and graph count the same paths.

### Issues found and fixed

| # | Severity | Area | Issue | Fix | Regression test |
|---|---|---|---|---|---|
| 1 | **Medium** | Availability | The graph listing returned every explanation and description in full. A maximum-size graph was **36 MB of JSON** per read, sent to every reader and re-read after every edit, and pushed API workers to about **450 MB** | The listing carries the first 200 characters of long texts (flagged, cut in SQL); the inspector loads the full node or relationship. Evidence counts come from one grouped query instead of one per relationship, and the path engine reads evidence presence in one query | `test_graph_listing_cuts_long_texts_and_the_detail_has_them_all`; re-measured below |
| 2 | **Medium** | Reliability | Editing or deleting a node while another request deleted it returned **500** (16 tracebacks in the probe); node and relationship detail could fail the same way | A row that disappeared before it was locked or read is a 404 | `test_a_node_deleted_by_another_request_is_404_not_500`; live re-probe: 404s, 0 tracebacks |
| 3 | **Medium** | Usability / performance | Large graphs were slow in the browser: the maximum graph took 6.4 s to draw, **9.3 s per filter change** and 593 MB of JS heap; a 1,500-node built graph 3.8 s | Graphs over 400 nodes open showing nodes on potential paths (with a notice; one click shows everything); above 300 nodes only elements in view are rendered; above 600 relationships, labels are drawn only for the selected or highlighted ones; the view refits when the set of nodes changes | 1 UI test; browser re-measure below |
| 4 | Low | Integrity | A build running while an analyst edited a drawn node overwrote the analyst's change (lost update); a finding delete could remove a drawn node an analyst was editing at that moment | The builder and the derived-node cleanup lock the nodes they read | `test_a_build_never_overwrites_an_edit_made_while_it_runs` (PostgreSQL; fails without the lock) |
| 5 | Low | Correctness | The evidence search treated `%` and `_` as wildcards ("%" matched everything), unlike every other search | Escaped like the others | `test_evidence_search_treats_wildcards_literally`; live probe |
| 6 | Low | Accessibility | Selecting a node or relationship with the keyboard (Tab, Enter) didn't open the inspector; only mouse clicks did | Selection changes open the inspector | browser run |
| 7 | Low | UX | The node dialog offered only the first 100 findings and assets; the evidence search fetched on every keystroke; the search counter could read "5 of 3" after a filter change; a link to an assessment of another workspace silently showed "Choose an assessment"; a node's relationship list was unbounded | Searchable, debounced finding and asset pickers; debounced evidence search; clamped counter; an explanatory notice; the list shows 50 with a note | 4 UI tests |
| 8 | Low | Consistency | A finding node's inspector showed only the finding's own evidence, not its merged duplicates' (the finding page shows both) | Included, marked "via VX-…" | `test_node_detail_includes_merged_duplicates_evidence` |

### Verification after fixes

| Check | Result |
|---|---|
| Backend pytest — SQLite | **471 passed**, 8 skipped (PostgreSQL-only concurrency tests) — was 467 + 7 |
| Backend pytest — PostgreSQL 16 | **479 passed** (was 474) |
| Live probe on PostgreSQL (106 checks: roles, workspaces, demo, archived, CSRF, validation, honesty rules, concurrency, database) | 106/106 as expected (was 101/106); 0 server tracebacks (was 16) |
| Load (API, two workers) | graph built from 20,000 findings: build 0.7 s, read 0.11 s (2 MB), paths 0.04 s; maximum graph: read **0.22 s, 6 MB** (was 0.6 s, 36 MB), paths 0.07–0.16 s; six parallel graph/path reads 0.8 s (was 1.8 s); peak worker memory about **200 MB** (was about 450 MB) |
| Load (browser) | built graph opens in 1.9 s (was 3.8 s); maximum graph opens in 2.1 s (was 6.4 s); showing everything on it takes 3.1 s and a filter change 5.4 s (was 9.3 s); JS heap 289 MB (was 593 MB) |
| `ruff check`, `ruff format --check`, `pip-audit` | clean, 0 known vulnerabilities |
| Frontend vitest | **163 passed** (was 158) |
| `tsc -b`, ESLint (0 warnings), `vite build`, `npm audit` | clean, 0 vulnerabilities |
| Browser E2E Phases 1–6 on fresh stacks (Phase 6 now also selects a node by keyboard) | all passed; no console errors; the only 4xx were deliberate (Phase 6: last-evidence unlink 409) |

## Phase 5 — what is implemented

Duplicates are **suggested, explained and decided by an analyst**. Nothing is merged automatically, and every decision can be reversed.

**How a pair is judged** (`backend/app/services/vulniq/similarity.py`, pure functions)

| Rule | Points |
|---|---|
| Identical fingerprint (asset, endpoint, method, parameter, weakness) | 100 — certain |
| Same asset / same host recorded as two assets (e.g. host + web app) | +15 / +8 |
| Different assets on different hosts | never compared |
| Same CWE / related CWE (curated families: XSS 79/80/83…, SQLi 89/564/943, …) / same category | +35 / +25 / +20 |
| Different, unrelated CWEs | not a match, unless titles are ≥ 80% alike (−15) |
| Title word overlap (stop-words removed, XSS/SQLi/HSTS… expanded) | up to +25 |
| Same endpoint (path only; IDs and `{id}`/`:id` templates folded) / different | +15 / −40 |
| Same parameter / different | +10 / −40 |
| Same HTTP method / different | +3 / −10 |

A pair is suggested at **60+**; **85+** is "strong". A title can't carry a match on its own: without an agreeing CWE or category, the titles must share at least half their significant words *and* the location points must add up. A different endpoint or parameter always keeps a pair below 60 (the same weakness in two places is two findings), so such pairs aren't even scored. Every rule that fires is returned with its points and shown in the UI.

**Finding candidates**: findings are compared only within one place (host or asset) and one endpoint (findings without an endpoint pair with any), through an inverted index on weakness keys and title words. 5,000 findings take about 0.05 s; a budget of 300,000 scored pairs bounds pathological cases, and the page says when it was reached.

**Decisions** (`services/vulniq/dedup.py`)
- **Merge** (`POST /vulnerabilities/{keep}/merge`, up to 50 at once): the duplicates get `duplicate_of_id` + who/when. They keep every field, source and evidence item, leave lists, counts, the dashboard and correlation groups, and their sources and evidence are shown on the kept finding ("via VX-0004"). **The kept finding is not changed** — its severity and official CVSS stay; the suggestion warns when they differ. A suggested "keep" is proposed (already has duplicates → more severe → triaged → more sources → has CVSS → found first) and can be swapped; merging a more severe finding into a less severe one needs a reason (review fix 2).
- Rules: no self-merge (also a database CHECK), no chains (a duplicate can't be kept; a finding with duplicates can't be merged away), same assessment only. Both rows are locked in id order, so opposite merges can't create a cycle (PostgreSQL race test).
- **Unmerge** restores the finding exactly and, by default, records "not a duplicate" so the pair isn't suggested again.
- **Not a duplicate** (`duplicate_dismissals`, migration 0006) removes a pair from suggestions; it can be withdrawn ("Suggest again"). Merging a dismissed pair replaces the decision.
- Every decision is written to **both findings' history** with the optional note. Testers, reviewers, leads and managers can decide (the triage right); observers and viewers can read. Archived assessments are read-only; other workspaces get 404.
- A re-scan reporting a merged duplicate adds its source to the kept finding instead of re-creating it. The import filter on the findings list includes kept findings whose duplicates came from that import. Import undo is refused once any of its findings was merged or dismissed.

**Correlation groups** (`GET /assessments/{id}/correlations?by=weakness|endpoint|asset`): open, confirmed and retest-required findings (duplicates excluded) that share a weakness (CWE, else category), an endpoint on one asset, or an asset; groups of two or more, most severe first, with severity counts, asset/endpoint/weakness counts and the findings. They are factual groupings and the screen says they don't mean the issues can be chained (attack paths are Phase 6).

**Related findings** (`GET /vulnerabilities/{id}/related`): a finding's possible duplicates, other findings at the same endpoint and with the same weakness.

**Frontend**
- **Duplicates & correlation** (`/vulnerabilities/duplicates`, from the findings list and each assessment): assessment picker and four tabs — *Possible duplicates* (side-by-side comparison with differences marked, reasons with points, warnings, keep choice, Merge and Not a duplicate with notes; strong-only filter; capped notice), *Not duplicates* (with Suggest again), *Merged* (with Unmerge) and *Correlation groups* (by weakness, endpoint or asset, with links into the findings list).
- Finding page: banner on a merged duplicate (with Unmerge), **Merged duplicates** card, **Mark as duplicate** (search and pick the finding to keep), **Related findings** card, and "via VX-…" on aggregated sources and evidence.
- Findings list: "merged into VX-…" and "N duplicate(s) merged in" labels.
- `BUILT_PHASE = 5`.

## Phase 5 verification (2026-12-02)

| Check | Result |
|---|---|
| Backend pytest — SQLite | **422 passed**, 2 skipped (PostgreSQL-only row-lock tests) — was 387 + 1; +36 |
| Backend pytest — PostgreSQL 16 | **424 passed** |
| Merge race (PostgreSQL): opposite merges of two findings | second request waits for the first and then gets 409; no cycle. Confirmed to fail with the row locks removed |
| Migration 0006 on the populated review database with a planted self-duplicate and a chain A→B→C | self-reference cleared, chain flattened (A→C, B→C), CHECK enforced, `alembic check` clean, downgrade and re-upgrade ✅ |
| Scoring and candidate tests | cross-scanner SQLi (80) and XSS with related CWEs (93) suggested; same weakness on another endpoint/parameter, other hosts and unrelated CWEs not suggested; identical titles alone never enough; dismissals, focus and budget honoured; location pruning verified by the number of pairs scored |
| Performance (synthetic) | 5,000 findings / 5 assets: 0.05 s, not capped; 20,000 / 2 assets: 1.7 s, not capped; 20,000 on one asset with 20 endpoints: capped at 300,000 pairs in 2.9 s (reported to the user) |
| `ruff check`, `ruff format --check`, `pip-audit` | clean, 0 known vulnerabilities |
| Frontend vitest | **140 passed** (was 124; +16 in `phase5.test.tsx`) |
| `tsc -b`, ESLint (0 warnings), `vite build`, `npm audit` | clean, 0 vulnerabilities |
| Browser E2E Phase 5 (live API, Burp XML + a Nuclei file for the same portal) | All passed: 2 suggestions (XSS strong 93 with related CWE-79/80; SQLi likely 80 with a severity warning); merge with a note; not-a-duplicate recorded, listed and withdrawn; kept finding shows the merged duplicate, both scanners, 4 evidence items "via VX-0001" with the Nuclei cookie masked, and related findings; unmerge from the duplicate's page; "Mark as duplicate" from the finding page; correlation by weakness (CWE-89 · SQL/NoSQL injection), endpoint (/search) and asset; findings list hides the duplicate. **No console errors, no 4xx/5xx** |
| Browser E2E Phases 1–4 re-run on fresh stacks | all passed |

Found and fixed while testing: a dismissal response crashed (500) on a query result type (caught by the API tests); a different endpoint or parameter could still reach 63 points when everything else agreed (penalties raised so location disagreement always stays below the threshold); correlation subtitles were computed with the newly chosen grouping while the previous groups were still on screen (now labelled by the data's own grouping and dimmed while loading — regression test added).

## Phase 5 review (2026-12-02)

Probed a live API on PostgreSQL 16 (uvicorn, two workers) with five roles in one workspace and an administrator of a second workspace, including parallel requests and a 20,000-finding assessment, then read every Phase 5 file and its Phase 4 touchpoints (ingest, import undo, import filter). Every fix has a regression test; the concurrency tests were run against the old code on PostgreSQL and failed there.

**Checked and correct:** observers read but can't decide (403); another workspace gets 404 on all seven endpoints, including merging its finding into ours and ours into theirs; demo workspace read-only (403); archived assessment read-only (409); 17 input-validation cases (empty/oversized lists, self-merge, unknown IDs, NUL and oversized notes, extra fields, bad UUIDs, wrong media type, score and page limits); 8 identical merges or unmerges → one 200; 8 opposite merges → one direction, no cycle; deleting a finding removes its "not a duplicate" decisions; a kept finding can't be deleted; the database refuses a self-duplicate; dashboard, assessment and asset counts leave duplicates out; no server tracebacks.

### Issues found and fixed

| # | Severity | Area | Issue | Fix | Regression test |
|---|---|---|---|---|---|
| 1 | **High** | Availability | On a 20,000-finding assessment, one suggestions request from any reader (an observer is enough) took 6.4 s and pushed an API worker to **1.15 GB**; six parallel requests took 21 s. Every finding was loaded with its full text, all 300,000 matching pairs were kept in memory, and every page recomputed everything. Related findings and correlation groups also loaded full rows | Only the columns matching needs are loaded; only the best 2,000 pairs are kept (totals stay exact; `listed` says how many can be paged); results are reused per assessment until its findings, assets or decisions change (up to 5 minutes, per worker); at most two analyses run at once per worker, and a request waiting more than 20 s gets 429 with `Retry-After` | `test_large_assessments_keep_only_the_best_suggestions`, `test_results_are_reused_until_the_data_changes`, `test_a_busy_worker_answers_429_instead_of_queueing_forever`; re-measured below |
| 2 | **Medium** | Integrity | A more severe finding could be merged into a less severe one with no reason given, so a Critical left counts and the dashboard behind a High. The suggested "keep" could itself be the less severe finding (it preferred triaged or scored findings) | The server requires a reason of at least 10 characters when a duplicate is rated higher than the kept finding, and records both severities in the history. The more severe finding is now suggested as the one to keep. A kept finding warns when a merged duplicate is rated higher. The merge and "Mark as duplicate" dialogs ask for the reason | `test_merging_a_more_severe_finding_away_needs_a_reason`, `test_the_more_severe_finding_is_suggested_as_the_one_to_keep`, 4 UI tests, live probe |
| 3 | Low | Audit integrity | Eight simultaneous "not a duplicate" requests wrote 12 history entries instead of 2; eight simultaneous withdrawals all returned 204 and each wrote history | Only the request that creates a decision writes history; a withdrawal locks the row, so one succeeds and the others get 404 | `test_concurrent_dismissals_record_one_decision_and_log_once`, `test_concurrent_withdrawals_delete_and_log_once` (PostgreSQL; both fail on the old code) |
| 4 | Low | Hygiene | A merge naming another workspace's finding ID briefly locked that row before answering 404 | Locks are limited to the kept finding's assessment | `test_merge_never_touches_rows_of_another_assessment` |
| 5 | Low | API | Suggestions for a finding that is itself merged answered 404 "Finding not found" | Empty result (its pairs belong to the kept finding) | `test_suggestions_for_a_merged_duplicate_are_empty_not_missing` |
| 6 | Low | Performance | A kept finding's page listed every merged duplicate, however many | The first 100 are listed; all are counted and their sources and evidence aggregated | `test_finding_page_lists_some_duplicates_but_counts_and_aggregates_all` |
| 7 | Low | Test reliability | The Phase 1 browser script's date-range step raced the URL update (2 failures in about 10 runs) | The step waits for each date to reach the URL | 4 consecutive passes |

### Verification after fixes

| Check | Result |
|---|---|
| Backend pytest — SQLite | **430 passed**, 4 skipped (PostgreSQL-only concurrency tests) — was 422 + 2 |
| Backend pytest — PostgreSQL 16 | **434 passed** (was 424) |
| Live probe on PostgreSQL (53 checks: roles, workspaces, demo, archived, validation, concurrency, database) | 53/53 as expected (was 50/53); 0 server tracebacks |
| Load: 20,000 findings with 3 KB descriptions, two workers | peak worker memory **176 MB** (was 1,152 MB); first full analysis 2.5 s (was 6.4 s), next pages 0.03 s; related findings 0.5 s (was 1.6 s); correlation groups 0.2–0.3 s (was 0.7–1.1 s); six parallel requests 2.6 s (was 21.3 s) |
| `ruff check`, `ruff format --check`, `pip-audit` | clean, 0 known vulnerabilities |
| Frontend vitest | **144 passed** (was 140) |
| `tsc -b`, ESLint (0 warnings), `vite build`, `npm audit` | clean, 0 vulnerabilities |
| Browser E2E Phases 1–5 on fresh stacks | all passed; no console errors; the only 4xx were the Phase 4 script's deliberate XXE (422) and refused undo (409) |

## Phase 4 — what is implemented

VULNEX imports scanner **files**. It never connects to a scanner or a target; the screens and the API say "file import" everywhere.

**Formats** (one parser module each, in `backend/app/services/vulniq/importers/`)

| Format | Accepted | Creates |
|---|---|---|
| Burp Suite XML | `.xml` export ("Report selected issues" → XML), Base64 or plain requests | Web-application assets (origin), findings with request/response evidence; HTML descriptions converted to text, first CWE, references; Burp confidence kept in the description; no CVSS invented |
| Burp Suite JSON | `.json`: the REST API scan result (`issue_events`), `{"issues": [...]}` or a bare issue array | as above |
| Nmap XML | `.xml` (`-oX`) | Host assets (hostname or IP, service versions as technology); each open port as an **informational "Exposed service"** finding; NSE results stating `VULNERABLE` / `LIKELY VULNERABLE` as findings (risk factor → severity, CVEs → references). Version-matching scripts (vulners, vulscan) stay evidence, not findings. Down hosts are counted in a warning |
| Nuclei JSON / JSONL | `.json` array or `.jsonl` (bad lines reported individually) | Web, domain or host assets by protocol; findings with request, response and curl evidence; CVSS, CWE and CVE from the template classification. `matcher-status: false` results are skipped |
| OpenAPI | 3.x or Swagger 2.0, `.json` / `.yaml` / `.yml` | One API asset and one endpoint asset per path (operations in its description; its URL when the server is known, otherwise named after the API), linked by "exposes". **No findings** |
| CSV | `.csv` / `.txt`, comma, semicolon or tab; downloadable template | One finding per row: `title` plus a severity or a CVSS score/vector is required; asset columns create or reuse assets |

**Pipeline** (`services/vulniq/ingest.py`, one transaction)
1. Checks: write-findings **and** manage-assets rights, active (non-archived, non-demo) assessment, extension for the chosen format, non-empty, ≤ 25 MB (`IMPORT_MAX_BYTES`), ≤ 20,000 findings (`IMPORT_MAX_FINDINGS`).
2. **Parse** with hardened loaders: XML through `defusedxml` with entities and external references refused (XXE, billion laughs, parameter entities; an external DTD is never fetched); YAML through a safe loader that also refuses aliases; JSON refuses NaN/Infinity and deep nesting; text must be UTF-8 or UTF-16 with BOM; binary files are refused. A file that can't be read at all is recorded as a **failed import** with a plain reason, and nothing is added.
3. **Idempotency**: the SHA-256 of the file is checked under a lock on the assessment row. The same file imported again into the same assessment returns the earlier import (`already_imported`) and adds nothing; a partial unique index (`uq_import_once`, migration 0005) backs this. Failed imports can be retried.
4. **Assets** are matched by the same natural key as manual entry (host name, IP, canonical URL) and created only when new. A URL or IP the rules refuse is dropped with a warning, not the asset. Relationships likewise.
5. **Findings**: every value goes through the manual-entry rules (CVSS validated, CWE normalised, unsafe reference links dropped, control characters cleaned, length limits). A valid CVSS vector wins over a contradicting scanner score (warning); an invalid one is dropped (warning); a record with neither a severity nor a CVSS is skipped (error). Imported findings start as **open** (CSV may say confirmed).
6. **Matching, not duplicating**: a record with the fingerprint (asset + endpoint + method + parameter + CWE/category/title) of an existing finding adds a **scanner source** and its evidence to that finding and updates `last_seen_at`. The existing finding's severity, CVSS and text are **not changed**. Two records of the same file with the same fingerprint merge into one finding. A matched finding that was fixed/closed is listed as "seen again"; it is **not reopened automatically**.
7. **Original data is kept**: each record's raw scanner data (cleaned, size-capped) is stored on its source row; requests, responses and scanner output become evidence linked to the finding and the import (up to 6 items per record, 100,000 characters each).
8. **Per-record report**: counts (records, new, matched, merged, skipped, assets, relationships, evidence) plus errors and warnings with record numbers (the first 200 of each are kept). Every import, failure and undo is in the audit log.

**Undo** (`DELETE /imports/{id}`, leads and org-wide roles): removes what the import added — its evidence and scanner sources, the findings it created, its relationships and the assets it created that nothing else uses — **only while none of its findings has been worked on** (history entries, risk decisions, reports, graph nodes, duplicates, or sources/evidence from elsewhere). Otherwise 409 with the finding IDs. It locks the import and its findings first: a second undo of the same import gets 404, and while one of its findings is being changed at that moment undo answers 409 "try again" instead of waiting. Failed imports can't be undone (they added nothing).

**Credential masking** (`services/vulniq/redact.py`): imported requests often hold live cookies and tokens. Evidence is **stored exactly as imported** and flagged sensitive, and every API read masks it before it is shortened for display: credential headers (also inside curl arguments), `name=value` pairs and JSON, XML, HTML-form and multipart fields whose name contains password, secret, token, API key, session… (`auth_token`, `accessToken`, `DB_PASSWORD`), bearer/basic values, JWTs, AWS key IDs, private-key blocks, passwords in URLs and common token formats. Text copied from a scanner record into the finding (description, remediation, endpoint, Nuclei extracted values) is masked on import; the scanner's original record is kept with the finding, and the import report says how many findings had text masked. The finding page shows masked evidence with a "Masked" badge.

**Load**: findings, sources and evidence are written in bulk batches. At most two imports run at once per API worker; another waits up to 60 s, then gets 429 "try again".

**API**: `GET /importers` (catalogue with instructions and limits), `GET /importers/csv/template`, `POST /imports` (multipart: `assessment_id`, `importer`, `file`; Origin + CSRF checked before the body is parsed; at most one file and four fields), `GET /imports` (workspace or assessment, paginated), `GET /imports/{id}`, `DELETE /imports/{id}`. `GET /vulnerabilities` gains `import_id`; finding detail gains `sources` and `evidence`.

**Frontend**
- **Import scan results** (`/vulnerabilities/import`, also from the findings list and each assessment): assessment picker (only assessments you can import into), file picker that **detects the format** from the name and first bytes, per-format export instructions, CSV template download, client checks (format/extension, empty, size), and the imports list (paginated; scoped to the chosen assessment).
- **Import report** (`/imports/:id`): status, counts, errors and warnings, findings seen again, file hash, "View imported findings" (findings list filtered by the import, shown as a removable chip), and **Undo** with the server's reasons when refused.
- Finding page: **Reported by** (each scanner source, linked to its import) and **Evidence** (expandable, masked).
- Assessment page: **Scan imports** card. The Integrations placeholder (Phase 11) links to the working import screen.
- `BUILT_PHASE = 4`.

## Phase 4 verification (2026-12-01)

| Check | Result |
|---|---|
| Backend pytest — SQLite | **387 passed**, 1 skipped (PostgreSQL-only row-lock test) — was 327 + 1; +60 (59 import and loader tests, 1 UTC-offset test) |
| Backend pytest — PostgreSQL 16 | **388 passed** |
| Migration 0005 on a populated PostgreSQL database: upgrade, `alembic check`, downgrade, re-upgrade | ✅ no drift |
| `ruff check`, `ruff format --check`, `pip-audit` | clean, 0 known vulnerabilities |
| Hostile-input tests | XXE (file and HTTP entities), billion laughs, parameter entities, internal entities, external DTD (parsed with network access blocked: never fetched), YAML aliases and `!!python` tags, NaN, 100,000-deep JSON nesting, binary, Latin-1, wrong root element for the chosen format, wrong extension, empty file, oversize (413), too many findings, control characters, unsafe reference links, path in the file name — all refused (recorded as a failed import when the content is refused) or cleaned |
| Frontend vitest | **124 passed** (was 96; +28 in `phase4.test.tsx`) |
| `tsc -b`, ESLint (0 warnings), `vite build`, `npm audit` | clean, 0 vulnerabilities. The deprecated Rolldown `advancedChunks` option was renamed to `codeSplitting` (same chunks, no build warning) |
| Browser E2E Phase 4 (live API + Vite + headless Chrome, real fixture files) | All passed: assessment → import shortcut with the assessment preselected; Burp XML (2 new, 1 malformed record skipped with its reason); imported findings via the filter chip; evidence shows `Cookie: [redacted]` and `password=[redacted]`, request before response, and the secret is absent from the page; same file again → "already imported", nothing added; Burp JSON, Nmap XML, Nuclei JSONL, OpenAPI YAML and CSV each imported with the expected counts; XXE file refused and recorded as a failed import; undo refused after a finding was confirmed (lists VX-0001); undo of the Nmap import removed 4 findings and 2 assets; viewer sees past imports but cannot import. **No console errors**; the only 4xx were the deliberate XXE (422) and refused undo (409) |
| Browser E2E Phases 1–3 re-run on fresh stacks | passed (the Phase 1 script failed once on a timing step and passed on two re-runs) |

## Phase 4 review (2026-12-02)

Probed a live API on PostgreSQL 16 (uvicorn, two workers) with five roles in one workspace and an administrator of a second workspace, including parallel requests, hostile files and imports of every format at the 25 MB / 20,000-finding limits; then read every Phase 4 file (parsers, loaders, ingest, masking, undo, API, import pages) and the Phase 5/6 code that touches imports. Every fix has a regression test; the concurrency tests were run against the old code on PostgreSQL and failed there.

**Checked and correct:** observers and reviewers can't import (403); testers can't undo (403); another workspace gets 404 on import, read, list and undo, and never sees our imports; non-members 404; anonymous 401; missing CSRF token or a foreign Origin 403; JSON body 415; archived assessment 409 (import and undo); demo assessment 403; 26 input cases (missing/bad fields, two files, too many or oversized form parts, wrong extension, empty, 25 MB + 1 byte, 26.5 MB body 413, path and control characters in the file name, a file of another format, XXE, 200,000-deep XML, 100,000-deep JSON, 50,000-deep YAML, page limits); the same file six times at once → one 201 and five 200s, one job, no duplicate findings; four imports and eight manual findings at once → contiguous, unique finding IDs; undo after a merge or graph work refused, builder-only graph nodes removed with it.

### Issues found and fixed

| # | Severity | Area | Issue | Fix | Regression test |
|---|---|---|---|---|---|
| 1 | **Medium** | Confidentiality | Evidence masking missed common credential forms. Through the API, any reader (an observer is enough) saw: header values inside curl commands; camelCase or suffixed names (`accessToken`, `refreshToken`, `auth_token`, `DB_PASSWORD`, `api-key=`); the rest of a quoted value after its first word; XML elements (`<password>`); private-key blocks; and bare JWTs and AWS keys anywhere outside a recognised header. Evidence was also shortened for display before masking, so a secret cut at the boundary escaped the patterns | Masking rewritten: credential headers (also in quoted curl arguments), `name=value`/JSON/XML/HTML-form/multipart fields by name part, quoted values in full, JWTs, AWS key IDs, private keys, URL passwords, GitHub/Slack/Google/Stripe tokens. All patterns are bounded (100 KB of hostile text masks in under 0.15 s). Evidence is masked before it is shortened. CORS headers and prose ("Basic authentication") are left alone | 24 credential forms, 6 prose cases, 7 hostile inputs, `test_evidence_is_masked_before_it_is_shortened`; live probe: 0 of 22 planted secrets readable (11 of the first 19 checked were) |
| 2 | **Medium** | Confidentiality | Secrets were copied **unmasked into finding text**: Nuclei's extracted values (often the key a template found) and its matched-at URL, and Burp issue details such as "session token in URL", went into the description; Burp paths with tokens became the endpoint. Finding text is not evidence, so nothing masked it, and Phase 7 (AI) and Phase 10 (reports) will reuse it | Text copied from a scanner record (description, reproduction steps, impact, remediation, endpoint) is masked on import; Nuclei extracted values are all masked for secret-hunting templates and token-like ones otherwise. The scanner's original record is kept with the finding (Burp's issue detail added to it). The import report says how many findings had text masked | `test_secrets_copied_into_finding_text_are_masked_on_import`, `test_extracted_values_of_secret_templates_are_all_masked`, `test_extracted_values_that_look_like_tokens_are_masked` |
| 3 | **Medium** | Availability | Large imports were slow and unbounded. Each new finding was written with its own round trips, so 20,000 Nuclei findings took **46 s** with the assessment locked (other imports and manual findings in it waited); CSV and Nmap at 20,000 took 28 s. Any number of 25 MB imports could run at once in one worker (about 300 MB each; three at once: 92 s, 540–700 MB) | Findings, sources and evidence are written as bulk batches; matching reads only the columns it needs; Nuclei JSONL is read line by line. At most two imports per worker at once; another waits up to 60 s, then gets 429 with `Retry-After` | `test_a_large_import_is_written_in_batches` (600 findings: under 40 INSERTs, was 1,800), `test_imports_beyond_the_per_worker_limit_get_429`, `test_rescan_updates_last_seen_of_matched_findings`; re-measured below |
| 4 | Low | Audit integrity | Four simultaneous undos of one import all returned 200 and each wrote an "import reverted" audit entry (the later ones worked from the import as read before the lock) | The import is read again under the lock; later undos get 404 | `test_concurrent_undos_undo_once_and_audit_once` (PostgreSQL; fails without the fix), `test_a_second_undo_of_one_import_is_404` |
| 5 | Low | Reliability | Undo could **deadlock** with a status change, merge or graph-node edit on one of the import's findings: that change holds its row and needs the assessment's lock to record its history, while undo held the assessment lock and waited for the row. One of the two then failed with 500 | Undo locks the findings and their drawn graph nodes without waiting and answers 409 "being changed right now, try again"; any lock conflict PostgreSQL reports is 409, not 500 | `test_undo_refuses_instead_of_deadlocking_with_a_change_in_flight` (PostgreSQL; fails without the fix), `test_lock_conflicts_are_409_not_500` |
| 6 | Low | Data quality | OpenAPI: the same path of two different APIs (`/health` of Payments and of Users) became **one** endpoint asset, exposed by both | Endpoints carry their API's URL when the server is known, or the API's name otherwise | `test_openapi_endpoints_belong_to_their_api` |
| 7 | Low | Data quality | One attribute the rules refuse (a scanner's malformed IP, a Swagger `wss://` host) dropped the whole asset, leaving its findings or the API's endpoints unlinked | That attribute is dropped with a warning; the asset is kept | `test_an_unusable_ip_or_url_is_dropped_not_the_asset` |
| 8 | Low | Usability | File names over 255 characters were cut before the extension check, so a valid `.csv` was refused as the wrong type; a CSV cell over 128 KB refused the whole file with a technical message; the import page showed an endless placeholder when the list of formats failed to load | Names keep their extension; long cells are accepted and cut by the text limits; the page shows the error with a retry | `test_long_file_names_keep_their_extension`, `test_csv_cells_over_128_kb_are_cut_not_refused`, 2 UI tests |

### Verification after fixes

| Check | Result |
|---|---|
| Backend pytest — SQLite | **527 passed**, 10 skipped (PostgreSQL-only concurrency tests) — was 471 + 8 |
| Backend pytest — PostgreSQL 16 | **537 passed** (was 479) |
| Live probe on PostgreSQL (68 checks: roles, workspaces, demo, archived, CSRF, inputs, hostile files, idempotency, concurrency, undo, masking, formats) | 68/68 as expected (was 62/67); 0 server tracebacks |
| Load (API, two workers; time / peak worker memory) | Nuclei 20,000 findings with 60,000 evidence items (20 MB): **13–15 s** (was 46 s), re-scan 11–12 s (was 22 s); Burp XML 5,000 issues (23 MB): 4.4 s (was 12 s); Nmap 20,000 open ports: 5.2 s (was 28 s); CSV 20,000 rows: 6.8 s (was 28 s); OpenAPI 2,000 paths: 0.5 s (was 3 s); three 20 MB imports at once: 38 s (was 92 s), peak about 600 MB on one worker; a single maximum-size import peaks around 300–350 MB. Undo of 20,000 findings: about 5 s when the database is not under write pressure |
| `ruff check`, `ruff format --check`, `pip-audit` | clean, 0 known vulnerabilities |
| Frontend vitest | **165 passed** (was 163) |
| `tsc -b`, ESLint (0 warnings), `vite build`, `npm audit` | clean, 0 vulnerabilities |
| Browser E2E Phases 1–6 on fresh stacks | all passed; no console errors; the only 4xx were the scripts' deliberate negative checks |

## Phase 3 — what is implemented

No migration was needed: the Phase 1 schema already had `assets`, `asset_relationships`, `vulnerabilities` and `risk_acceptances`, with same-assessment composite foreign keys.

**Assets (Asset Intelligence)**
- CRUD for all nine asset types (domain, subdomain, IP, host, web app, API, mobile app, cloud resource, endpoint) with environment, URL, IP, technology tags, business criticality, exposure and description.
- **Normalisation and natural keys**: URLs are canonicalised (scheme/host lowercased, default port dropped, trailing slash). Hostnames are lowercased, stripped of the trailing dot, converted to punycode and validated (wildcards `*.` allowed); URL hosts get the same treatment and unsafe URL characters are escaped. IPs are canonicalised. Domains, subdomains and hosts are identified by their host name. A second asset with the same identity in the same assessment returns **409** with a link to the existing one. URLs that **contain credentials** or use a non-http(s) scheme are rejected.
- **Relationships**: hosts, exposes, resolves to, depends on, trusts. Both assets must be in the same assessment. Self-links and duplicates are rejected.
- **Relationship map** (React Flow): layered left-to-right layout (domains → subdomains → hosts/IPs → applications → APIs → endpoints, empty layers skipped). The left border shows criticality, a badge shows open findings coloured by the highest severity, and clicking a node opens the asset. It caps at 500 nodes with a notice and is code-split, so React Flow downloads only when the map is opened.
- **Delete** refuses while findings or attack-graph nodes reference the asset (409 with counts). "Detach and delete" explicitly unlinks findings first; the findings are kept.
- Lists: search, type/criticality/exposure filters, sort, pagination, and per-asset active-finding counts by severity. Filters live in the URL.

**Vulnerabilities (VulnIQ)**
- The full common schema: title, category, asset, endpoint, method, parameter, severity, CVSS version/score/vector, CWE, OWASP category, description, reproduction steps, business impact, remediation, references, owner, source, first/last seen, fingerprint.
- **Finding IDs** `VX-0001…` are sequential per assessment, with a retry on concurrent creation.
- **CVSS rules**
  - v3.0/v3.1 base scores are **computed from the vector** (spec Roundup), and vectors are stored canonically.
  - A supplied score must match the vector within ±0.05; the computed score is stored.
  - v2/v4.0 vectors are validated against their metric tables and stored canonically; their score must be entered.
  - **Severity is derived** from the score when omitted; v2 uses its own bands.
  - An explicit severity that differs from the CVSS band is kept, flagged (`severity_matches_cvss=false`) and shown as an override. **The official score is never changed.**
- **Status workflow** (server-enforced transition table): Open, Confirmed, Fixed, Retest required, False positive, Accepted risk and Closed.
  - False positive and accepted risk require a justification of at least 10 characters.
  - Accepting risk creates a risk-acceptance record; leaving that status revokes it.
  - Every change is in the finding's history with its note.
- **References**: http(s) links or plain identifiers (CVE-…, A03:2021-…). Other link schemes, protocol-relative `//` links and obfuscated forms are rejected server- and client-side. Links render with `rel="noopener noreferrer nofollow"`.
- **Owner**: must be an active user of the same workspace who is org-wide or a lead/tester/reviewer of the assessment.
- **Delete** is blocked while the finding has a risk decision on record or is referenced by reports, evidence, attack-graph nodes or duplicates (409 with counts). The UI suggests False positive/Closed instead.
- Fingerprint (asset + endpoint identity + method + parameter + CWE/category/title) is computed now, ready for Phase 4 imports and Phase 5 deduplication.
- List: status tabs with live counts, severity chips with counts, assessment/asset/source filters, search (ID, title, CWE, endpoint, parameter), sort and pagination. Duplicates are hidden unless requested.

**Permissions** (capabilities returned by the API; the UI shows only usable controls)

| Capability | Who |
|---|---|
| Manage assets / write findings | Administrators and Security Managers; assessment leads and testers |
| Triage (status changes) | the above, plus reviewers |
| Delete assets/findings | Administrators, Security Managers, assessment leads |
| Read | assessment members incl. observers; org-wide roles |

Archived assessments are read-only (**409**, not 403, so the UI can say why). The demo workspace stays read-only.

**Frontend**
- Pages: assets list (table/map toggle), asset create/edit/detail (attributes, relationships, findings), findings list, finding create/edit/detail.
- The finding form has a **live CVSS calculator preview** that mirrors the server. A vector auto-fills version and score. Severity can be "derived" (and keeps tracking the score on edit) or an explicit override. It also offers OWASP Top 10 2021 and API Top 10 2023 suggestions, owner choices from the assessment team, and server field errors mapped onto fields (including per-line reference errors). PATCH sends only changed fields.
- Finding detail: workflow buttons from the server's allowed transitions, a justification dialog, the risk-acceptance panel, and history with notes.
- The assessment detail page links its asset/finding counts to filtered lists and shows active findings with "Add asset" / "New finding" shortcuts.
- `BUILT_PHASE = 3`: Asset Intelligence and Vulnerability Management left the placeholder state.

## Phase 3 verification (2026-12-01)

| Check | Result |
|---|---|
| Backend pytest — SQLite | **276 passed** (Phase 2: 182; +94: assets 31, CVSS/normalisation 29, vulnerabilities 34) |
| Backend pytest — PostgreSQL 16 | **276 passed** |
| Schema drift (`compare_metadata` test), `ruff check`, `ruff format`, `pip-audit` | clean, 0 known vulnerabilities |
| CVSS calculator | reference vectors incl. scope-changed and zero-impact cases; client preview tested against the same values |
| Frontend vitest | **72 passed** (46 earlier + 26 new; the two "coming soon" placeholder tests for these modules retired with `BUILT_PHASE = 3`) |
| `tsc -b`, ESLint (0 warnings), `vite build`, `npm audit` | clean, 0 vulnerabilities; React Flow in its own lazy chunk |
| Browser E2E Phase 3 (live API + Vite + headless Chrome, three users) | All passed: assessment + tester; assets with URL canonicalisation; duplicate → link to existing; credential URL rejected; relationships; map (3 nodes, 2 edges, click-through); finding create (VX-0001, CVSS 9.8, CWE normalised, `javascript:` reference blocked); severity override flagged with CVSS kept; confirm → accept risk (justification required) → reopen revokes acceptance; severity filter in URL; tester can create but not delete; non-member viewer gets 404; detach-and-delete keeps the finding; demo workspace renders. **No console errors**; the only 4xx were the three deliberate negative checks |
| Browser E2E Phases 1–2 re-run on a fresh stack | passed (dashboard, auth, assessments, CSRF recovery, rate limits) |

## Phase 3 review (2026-12-01)

Probed a live API on PostgreSQL 16 with three users in two workspaces, then read every Phase 3 file. Every fix has a regression test. The row-lock test was run against the old code on PostgreSQL and failed there; the migration was run on the probe database, which still held the duplicate acceptances.

### Issues found and fixed

| # | Severity | Area | Issue | Fix | Regression test |
|---|---|---|---|---|---|
| 1 | **High** | Availability | Any tester could break the **Overview dashboard for the whole workspace**: one finding with `first_seen_at` in year 1 made the trend exceed its point cap, so every bucket size returned 422 | First-seen must be 1990 or later; without an explicit date range the trend shows the most recent window that fits the cap. An explicit too-wide range is still a clear 422 | `test_one_very_old_finding_does_not_break_the_dashboard` (day/week/month), `test_ancient_first_seen_date_is_rejected` |
| 2 | **Medium** | Data integrity | Six concurrent "accept risk" requests gave three 200s and **three active risk acceptances** for one finding | Status changes, edits and deletes take a row lock (`SELECT … FOR UPDATE`). A partial unique index allows one active acceptance per finding (migration 0004, which first revokes older duplicates) | `test_status_changes_on_one_finding_are_serialised` (PostgreSQL; fails without the lock), `test_database_allows_only_one_active_risk_acceptance`, migration test; live re-probe: one 200, five 409s |
| 3 | **Medium** | Audit integrity | Deleting a finding **cascaded away its risk-acceptance records** (documented as never deleted) and would drop it from issued reports | Delete is refused while risk decisions (even revoked) or report inclusions exist; the UI explains why | `test_finding_with_a_risk_decision_cannot_be_deleted`, `test_finding_in_a_report_cannot_be_deleted`, UI test, browser run |
| 4 | **Medium** | Usability / integrity | Every PATCH re-validated the **existing** owner, so once the owner left the assessment or was deactivated, no field could be edited ("owner must be a member" on a field nobody touched) | Only a changed owner/asset is validated; assigning a departed user is still refused | `test_departed_owner_does_not_block_unrelated_edits` |
| 5 | **Medium** | Data integrity | CVSS v4.0 vectors were checked by shape only: `CVSS:4.0/XX:Y` became the "official" vector, while valid supplemental values (`U:Clear`) were **rejected**. v2 temporal values were not checked | Full v4.0 and v2 metric tables (all base metrics, known values, no repeats), canonical spec order; same tables in the client preview | 14 vector tests + 9 preview parity tests |
| 6 | Low | Correctness | A derived severity went stale when only the vector/score changed through the API (became an unintended "override") | Severity that followed its band keeps following it; explicit overrides stay | `test_derived_severity_follows_a_new_vector_but_overrides_stay` |
| 7 | Low | Correctness | A supplied score within ±0.05 of the vector was stored as supplied | The computed base score is stored | `test_supplied_score_is_replaced_by_the_computed_base_score` |
| 8 | Low | Security hygiene | References accepted `mailto:`, protocol-relative `//host` and entity-obfuscated `jav&#x61;script:` (rendered as text today, but Phase 10 reports would carry them) | Entities decoded and whitespace dropped before checking; non-http(s) link schemes, `//` and UNC paths refused; identifiers like `A03:2021-Injection` still allowed; same rule client-side | 13 API + 9 UI cases |
| 9 | Low | Data quality | Domains/hosts were keyed by URL when one was given (same domain addable twice); URL hosts weren't IDNA-normalised or label-checked; spaces weren't escaped | Host-like assets keyed by host name (migration 0004 recomputes keys without collisions); punycode hosts, label validation, percent-escaping | 5 asset tests + migration test |
| 10 | Low | Integrity | Detaching findings on asset delete left fingerprints stale and nothing in the findings' history | Per finding: fingerprint refreshed, history entry written | `test_detaching_findings_refreshes_fingerprint_and_history`, browser run |
| 11 | Low | Performance | The asset list's finding-count subquery scanned every finding in the database | Scoped to the listed assessments | `test_asset_counts_ignore_other_workspaces` |
| 12 | Low | Integration | Findings embedded on an asset/assessment page used the **selected** workspace, so a demo asset opened from a link showed "no findings" | List endpoints infer the workspace from the filtered assessment/asset (still access-checked); embedded tables rely on it | 2 API tests, UI test, browser run |
| 13 | Low | UX | Server errors on list items (a technology entry) or on fields not in the form showed "fix the highlighted fields" with nothing highlighted; workspace switch kept a stale `asset` filter; delete dialogs reopened in their old state (Cancel didn't reset them); client CWE allowed 6 digits | Item errors mapped to their field, other errors listed in the banner; `asset` filter cleared on switch; Cancel resets; 5 digits | 5 UI tests |

### Verification after fixes

| Check | Result |
|---|---|
| Backend pytest — SQLite | **327 passed**, 1 skipped (the row-lock test needs PostgreSQL) — was 276 |
| Backend pytest — PostgreSQL 16 | **328 passed** |
| Migration 0004 on the probed PostgreSQL database (three active acceptances on one finding): upgrade, `alembic check`, downgrade, re-upgrade | ✅ two revoked, index created, no drift |
| `ruff check`, `ruff format --check`, `pip-audit` | clean, 0 known vulnerabilities |
| Frontend vitest | **96 passed** (was 72) |
| `tsc -b`, ESLint (0 warnings), `vite build`, `npm audit` | clean, 0 vulnerabilities |
| Live re-probe on PostgreSQL (cross-workspace, roles, archived, demo, inputs, CVSS, workflow, races) | all expected codes; 0 server tracebacks; dashboard 200 with the year-1 finding still in the data |
| Browser E2E Phases 1–3 + review checks (demo asset findings with Acme selected; delete refused with reason) | all passed; only the deliberate negative checks returned 4xx |

## Phase 2 — what is implemented

**Authentication**
- Email + password sign-in with **Argon2id** hashes (rehash-on-login when parameters change).
- **Opaque server-side sessions**: 256-bit token in an httpOnly, `SameSite=Strict` cookie (`Secure` when configured); only the SHA-256 digest is stored. Idle timeout (2 h) and absolute lifetime (12 h). Logout, password change, deactivation and role changes revoke sessions immediately.
- **CSRF**: per-session synchronizer token (`X-CSRF-Token`, compared to the stored digest) + Origin allowlist on every write (including login) + JSON-only bodies (415 otherwise) + 1 MB body cap (413).
- **Brute force**: generic error for every failure, timing-equalized for unknown emails; account lockout (5 failures → 15 min, DB-backed); per-IP login limit (10 / 5 min, 429 + `Retry-After`).
- Password policy: 12–128 characters, not repetitive, not containing the email name (length-based, no composition rules).
- Endpoints: login, logout, me, change-password, sessions list, sign out other sessions.
- CLI `create-user` for the first administrator (no public sign-up) and `set-password` for operator resets.
- Startup guard now requires `SESSION_COOKIE_SECURE=true` for `ENVIRONMENT=production`.

**Authorization (RBAC)** — see the access matrix in `docs/ARCHITECTURE.md` §3
- Administrators/Security Managers see all workspace assessments; Analysts/Viewers see member assessments only; analyst **leads** can edit and manage their assessment's team; Viewers are read-only.
- Demo workspace readable by every signed-in user, writable by nobody.
- Every non-public route requires a session (verified by walking the whole OpenAPI surface).
- Cross-workspace IDs return **404** on every assessment, member, activity, dashboard, options and user endpoint, with no side effects (tested per endpoint).
- Guards: last active administrator, last assessment lead (for analyst actors), archived assessments read-only except status.

**Assessment management**
- CRUD with all brief fields (name, client, application, type, environment, scope, dates, status, description); case-insensitive unique names per workspace; date-order validation on create and on partial updates.
- Members: add (same workspace, active users only), change role, remove; creator becomes lead.
- Activity history per assessment (paginated).
- List: search, status/type filters, sort, pagination, counts (team, assets, findings) and the caller's role/permissions.
- **Audit**: every write (assessment, member, user, auth event) records actor, IP and a change summary in the same transaction. Long text is marked "changed", never copied. Audit entries survive assessment deletion (migration 0002 makes the link `SET NULL`).
- Dashboard and assessment filters are now scoped to what the caller can see; sign-in events never appear in the dashboard feed.

**Frontend**
- Sign-in page (safe `next` redirects only), session check on load, automatic return to sign-in on any 401, sign-out in the top bar.
- Assessments: list (search/filter/sort/paginate), create/edit form (client validation + server field errors, PATCH sends only changed fields), detail page (overview, status change, team management, activity history, delete with typed-name confirmation). Controls appear only when the API says the user may use them.
- Settings: account details, change password, active sessions with "sign out other sessions".
- Sidebar phase badges driven by `BUILT_PHASE`; unbuilt modules keep their honest placeholder.

## Phase 2 verification (2026-12-01)

| Check | Result |
|---|---|
| Backend pytest — SQLite | **153 passed** at delivery (Phase 1: 70) → **182** after review |
| Backend pytest — PostgreSQL 16 | **153 passed** → **182** after review |
| Migration 0002 on PostgreSQL with pre-existing data (users, assessments, audit logs): upgrade, `alembic check`, downgrade, re-upgrade | ✅ counter backfilled, audit rows survive assessment deletion |
| `ruff check`, `pip-audit` | clean, 0 known vulnerabilities |
| Frontend vitest | **41 passed** (Phase 1: 29) → **48** after review |
| `tsc -b`, ESLint, `vite build`, `npm audit` | clean, 0 vulnerabilities |
| Browser E2E (live API + Vite + headless Chrome, two users) | wrong password → generic error; sign-in with `next`; cookies httpOnly + SameSite=Strict, session cookie unreadable by JS; create/validate/duplicate-name; status change; add member; analyst sees only member assessments, gets "no access" for others, read-only detail, read-only demo; typed-name delete; sessions page; sign-out — all passed |

## Phase 2 review (2026-12-01)

Probed against a live API on PostgreSQL 16, then read every Phase 2 file. Every fix has a regression test; the chunked-body and lockout-race tests were confirmed to fail against the old code.

### Issues found and fixed

| # | Severity | Area | Issue | Fix | Regression test |
|---|---|---|---|---|---|
| 1 | **High** | Input / DB | A NUL character in any text field or search box caused a **500 on PostgreSQL**, including the unauthenticated sign-in form | Control-character validation on every name/text/email/search input (single-line: none; multi-line: tab/CR/LF only); `DataError` → 422 and `IntegrityError` → 409 safety nets | `test_control_chars_*`, `test_database_errors_are_mapped_not_500` |
| 2 | **High** | Sessions | Lost CSRF cookie ⇒ **logout returned 403**: the user could not end the session, and nothing re-issued the cookie | Logout exempt from the CSRF token (Origin still checked); `/auth/me` re-issues the cookie; client retries a failed write once | `test_logout_works_without_csrf…`, `test_me_reissues_lost_csrf_cookie`, browser run |
| 3 | **High** | Availability | Per-IP limit counted **successful** sign-ins: only 3 of 12 correct logins from one IP got through | Only failures count (also for password changes, where only wrong current passwords count) | `test_successful_logins_do_not_consume_the_ip_limit`, browser run |
| 4 | **Medium** | DoS | Body cap only checked `Content-Length`; a 2 MB chunked body was buffered and parsed | ASGI middleware counts streamed bytes; 413 with security headers | `test_chunked_body_over_limit_rejected` |
| 5 | **Medium** | Brute force | Lockout counter was read-modify-write: parallel guesses could lose increments and exceed 5 attempts | Atomic SQL increment | `test_lockout_counter_is_atomic_across_sessions` |
| 6 | **Medium** | Sessions | Re-login left the previously presented session valid (fixation / orphaned sessions); sessions table grew without bound | Presented session revoked at sign-in; dead sessions pruned; live sessions capped at 10 per user | `test_login_replaces_a_presented_session`, `test_sessions_are_pruned_and_capped` |
| 7 | **Medium** | DoS | Unbounded concurrent Argon2 hashing (~64 MiB each) during sign-in bursts | At most 4 hashes at once | — (load behaviour; noted) |
| 8 | **Medium** | Data integrity | Assessment-name uniqueness was case-insensitive only in the service; a race could store "Portal" and "PORTAL" | Unique index on `(organization_id, lower(name))` (migration 0003) | `test_case_insensitive_name_unique_at_db_level` |
| 9 | Low | Authorization | Viewers could be made assessment leads/testers | Viewers can only be observers; demotion to Viewer converts memberships | `test_viewers_can_only_be_observers`, `test_demoting_to_viewer…` |
| 10 | Low | Info disclosure | Analysts saw the workspace's total assessment count, including ones they cannot access | Counts scoped to visible assessments | `test_restricted_roles_see_only_their_assessment_count` |
| 11 | Low | Least privilege | Every analyst could list all users and emails | Directory limited to org-wide roles and analysts who lead an assessment | `test_only_lead_analysts_get_the_directory` |
| 12 | Low | Audit | Failed/blocked sign-ins named the targeted user as the *actor*; logout wasn't audited | Actor empty (target in entity); `auth.logout` recorded | `test_failed_login_audit_has_no_actor`, logout test |
| 13 | Low | Data | CLI user creation skipped email/name validation | Validation in the service | `test_service_validates_identity_for_cli_paths` |
| 14 | Low | UX / integration | Sessions page listed idle-expired sessions; create page showed a form to users who can't create; failed logout request left an unhandled promise; dialogs focused the close button; malformed CSRF cookie threw; sorting by start date put empty dates first on PostgreSQL | Fixed each | UI tests in `review2.test.tsx`, `test_sessions_list_hides_idle_expired` |

### Verification after fixes

| Check | Result |
|---|---|
| Backend pytest — SQLite / PostgreSQL 16 | **182 / 182 passed** |
| Migrations 0001→0003 on SQLite and populated PostgreSQL: upgrade, `alembic check`, duplicate-case insert refused, downgrade, re-upgrade | ✅ |
| `ruff check`, `pip-audit` | clean, 0 known vulnerabilities |
| Frontend vitest | **48 passed** |
| `tsc -b`, ESLint, `vite build`, `npm audit` | clean, 0 vulnerabilities |
| Browser E2E on live stack — Phase 1 dashboard journey (now signed in), Phase 2 admin + analyst journey, CSRF-loss recovery, logout after CSRF loss, 12 sign-ins from one IP | all passed; 0 server tracebacks |

## Phase 1 — what was implemented

**Architecture & planning:** `docs/ARCHITECTURE.md` (requirements, assumptions, system design, schema, API, frontend structure, dependencies, Kompromap reuse map, risks) and `docs/ROADMAP.md` (12 phases with acceptance criteria).

**Backend (FastAPI, SQLAlchemy 2, Alembic)**
- App factory, versioned `/api/v1`, one JSON error shape, request IDs, security headers on every response **including 500s**, explicit CORS allowlist.
- Startup guard: refuses `ENVIRONMENT=production` and wildcard CORS until auth exists.
- 22-table normalized schema in migration `0001_core_schema`, verified on SQLite and PostgreSQL 16 (upgrade, zero drift, downgrade).
- **Database-enforced assessment isolation:** `assessment_id` on every assessment-owned table (including the three link tables) and composite `(id, assessment_id)` foreign keys on every in-assessment reference.
- DB CHECKs: CVSS 0–10, contextual score 0–100, date order, no graph self-loops, AI-origin relationships capped at `ai_suggested` until a human validates them.
- Dashboard API: totals, severity, active findings, official CVSS distribution, trend, most vulnerable assets, applications, categories, status, activity, potential attack paths. Filters: assessment, severity, status, search, date range.
- Attack-path summarizer: weakest-hop status, false positives excluded, pruned and work-bounded enumeration.
- Demo workspace (deterministic, `is_demo` only, `source=demo`, never future-dated); CLI `bootstrap` / `seed-demo`.

**Frontend (React 18, TypeScript, Vite 8, Tailwind, React Router 7, Recharts 3, Lucide)**
- App shell with 11-module navigation, workspace switcher, demo labelling, responsive layout.
- Live Overview dashboard with URL-held filters, loading/error/empty states.
- Modules for later phases show an honest "Arrives in Phase N" page with no buttons.

## Phase 1 review (2026-12-01)

### Issues found and fixed

| # | Severity | Area | Issue | Fix | Regression test |
|---|---|---|---|---|---|
| 1 | **High** | Dependencies | Frontend pinned old majors: React Router 6 (2 advisories, shipped to browsers), Vite 5 (high), Vitest 2 (critical, dev) | React Router 7.18, Vite 8, Vitest 5, Recharts 3, ESLint 10; `npm audit` → 0 | audit in verification run |
| 2 | **High** | DoS | Dense attack graph with no route to a target hung the dashboard indefinitely (path cap only counted found paths) | Reachability pruning + work budget; `capped` flag | `test_dense_graph_without_route_is_fast`, `…hits_budget…` |
| 3 | **High** | Isolation | DB accepted cross-assessment links (e.g. a finding pointing at another assessment's asset); 3 link tables had no `assessment_id` | Composite `(id, assessment_id)` FKs everywhere; `assessment_id` added to link tables | 7 tests in `test_models.py` |
| 4 | **Medium** | DB | Deleting a user who validated an AI relationship violated the AI CHECK | CHECK keyed on `validated_at` | `test_deleting_validator_keeps_ai_relationship_valid` |
| 5 | **Medium** | DB (PostgreSQL only) | Paired SET NULL + composite FK made deletes fail depending on trigger order (SQLite hid it) | Composite FK is the only FK; deletes of referenced rows are explicit | `test_referenced_asset_must_be_unlinked_before_delete` (both DBs) |
| 6 | **Medium** | Security headers | Unhandled 500s were rendered outside the header middleware: no `nosniff`/CSP/`no-store`/request ID | Middleware renders 500s itself | `test_unhandled_error_keeps_security_headers_and_hides_details` |
| 7 | **Medium** | UI integrity | After switching workspace, the previous workspace's numbers could remain visible (e.g. under an error) | Data shown only if it belongs to the current workspace; hook derives state per key | `switching workspace … never shows the old workspace's data`, `useApi` tests |
| 8 | **Medium** | Integration | Assessment filter carried across workspaces (→ 404); stale assessment links queried the API | Filter dropped on switch; unknown IDs not queried, with a "Show all assessments" action | 2 UI tests |
| 9 | Low | UX bug | "Clear" didn't clear a search typed within the last 300 ms; URL echo could overwrite keystrokes | Debounce tracks the last pushed value; Clear cancels pending push | 2 UI tests |
| 10 | Low | Ops safety | `TEST_DATABASE_URL` drops all tables — could be pointed at a real DB | Refuses DB names not ending in `_test` | verified manually |
| 11 | Low | Data | Demo data could be dated up to ~17 h in the future; attack-graph timestamps ignored `now` | Clamped to `now` | `test_seed_never_dates_anything_in_the_future` |
| 12 | Low | Performance | Workspace list ran one count query per workspace | Single grouped query | covered by existing tests |
| 13 | Low | Build | Vendor chunk split silently not applied under Vite 8 (React DOM merged into charts) | Rolldown `advancedChunks` groups; verified chunk contents | build output |
| 14 | Low | Lint | React-hooks 7 flagged state-in-effect and ref writes during render | Hook rewritten to derive state; no effect-driven sync | ESLint clean |

### Verification (all on 2026-12-01)

| Check | Result |
|---|---|
| Backend pytest — SQLite | **70 passed** (was 56) |
| Backend pytest — PostgreSQL 16 | **70 passed** |
| Migration on SQLite + PostgreSQL: upgrade, `alembic check`, seed twice, downgrade | ✅ |
| `ruff check`, `pip-audit` | clean, 0 known vulnerabilities |
| Frontend vitest | **29 passed** (was 22) |
| `tsc -b`, ESLint 10, `vite build`, `npm audit` | clean, 0 vulnerabilities |
| Browser E2E (live API + Vite + headless Chrome): workspace switch, filters, search/clear, invalid range, stale link, all module routes | no console errors, no failed API calls |

## How to run

See README.md → Quick start (bootstrap → create-user → optional seed-demo).

## Pending / known limitations (honest list)

**Phase 12 scope**
- **The container images were not built or run here** (Docker Hub isn't reachable from this environment). The compose files are validated. Everything they run was tested outside containers: nginx with the same template and TLS, the API in production mode with two workers on PostgreSQL, and the backup scripts in direct mode. CI builds both images and checks nginx inside the web image. **The CI workflow itself has not run on GitHub yet** (checked with actionlint only). Do one staging run before going live.
- **The template needs nginx 1.25+** (`http2 on`); the image uses 1.27. It was tested here on 1.24 with that line converted.
- **The API rate limit counts per worker** (in memory), so with N workers a session can make up to N × 600 requests a minute. nginx's `limit_req` is the shared ceiling in front. The sign-in throttle is the one that must be exact, and it is shared through the database.
- **Two-step sign-in is TOTP only**: no passkeys/WebAuthn, no "remember this device", no SMS or e-mail codes. A person who loses both the phone and the recovery codes needs an administrator (or the CLI). Administrators can't see or re-show anyone's recovery codes.
- **Lockout can still be triggered on purpose** by someone who knows an e-mail address, now also with wrong codes. The per-address throttle slows it; there is no CAPTCHA.
- **Backups are not encrypted by the script** (private permissions only). Keep them on encrypted storage. A backup is a point in time (`pg_dump`), not continuous archiving: work since the last backup is lost on restore. The encryption key is deliberately not in the backup.
- **IPv4 only** in the nginx template (one line each to add IPv6, documented).
- **No container image vulnerability scanning** in CI (dependency audits only: `pip-audit`, `npm audit`); rebuilding with `--pull` picks up base-image fixes.
- **No metrics endpoint or log shipping**: health URLs, container logs and the audit log are what exist. Monitoring is the operator's setup (DEPLOYMENT.md §7).
- The Overview dashboard still computes its statistics per request (4–6 s at 400,000 findings); pre-computed statistics were not needed for the target sizes and were left out.

**Phase 11 scope**
- **No e-mail.** Notifications are in-app only (the bell); there is no e-mail, Slack or webhook delivery, no digest and no per-person notification settings. Temporary passwords are handed over by the administrator; there is still no self-service "forgot password".
- **Polling, not push**: the bell checks every 60 seconds and when the window regains focus. The check doesn't count as activity, so the idle timeout still applies; a session that ran out is noticed at the next check.
- **Notify is a picker, not @-mentions**: names typed in a comment aren't parsed. Comments are plain text (no Markdown, attachments or threads) and can't be reacted to; editing keeps no earlier versions (the audit log records that it was edited, not the old text).
- **Risk-acceptance expiry and overdue findings send no reminder**; they are flagged and listed (remediation card, *Overdue* filter, risk page). No scheduled jobs exist yet.
- **Notification retention** is manual: `prune-notifications --days 180` (no scheduler).
- **Audit export** holds at most the newest 50,000 entries of a filter, built in memory (about 11 MB at the cap); narrow the filter or export by date range for more. Audit entries are never edited or deleted by VULNEX; retention is a database decision.
- **Bulk assignment** changes owners only (at most 200 findings at a time); bulk status changes stay one at a time, because each needs its own note and rules. Due dates are set per finding.
- **No live integrations.** Every entry is *File import*; turning a format off only blocks new imports (existing findings and import records stay). There is no Jira, ServiceNow, SIEM or scanner API connection, and no API tokens for other tools.
- **Team management is per workspace**: one organisation per account; no SSO/SAML, SCIM, groups or custom roles (the five fixed roles and five assessment roles). Users are deactivated, never deleted.
- **Temporary passwords** follow the normal password policy and stop working once changed, or after `TEMPORARY_PASSWORD_DAYS` (7) unused; nothing tells the administrator when one expires except the team screens.
- Notifications and the team list re-check rights on every read, so a notice about an assessment you lost access to disappears rather than being deleted.

**Phase 10 scope**
- **Rendering runs inside the request.** A 1,000-finding report takes about 20 s as PDF, 17 s as Word and 1 s as Excel on the load database; at most two renders per worker. No background queue, progress bar or e-mail delivery.
- **Word page numbers** in the contents need a field update in Word (select all, F9); the contents list itself is filled in. LibreOffice shows the same. The DRAFT mark in Word is a header line, not a diagonal watermark.
- **Fonts**: DejaVu covers Latin, Greek and Cyrillic; scripts it lacks (for example CJK or Devanagari) print as boxes in PDFs. Without DejaVu (outside Docker) PDFs fall back to Vera, which is Latin only. Word and Excel use the reader's fonts.
- **Images**: at most 100 per report, scaled to 1,600 px; images over 20 megapixels are noted, not embedded; PDF evidence is listed, not embedded. Images can't be masked, as in the library: choose screenshots that show no secrets, or restrict them.
- **Excerpts**: text evidence is cut to the chosen length (500–20,000 characters, 3,000 by default), noting the full size.
- **One template**: layout, colours and fonts are fixed (VULNEX's own); there is no logo upload or custom template yet. Section texts, titles and order are fully editable.
- **Retest results** show each finding's latest status change from the audit log; there is no separate retest record (evidence of the retest is chosen like any other).
- **AI drafts are copies**: a later analysis doesn't update them, and editing a draft doesn't change the analysis (it stays the audit record). Analyses can't be edited in place (`analyst_edited_output` stays unused).
- **No comparison between report versions** and no history of section texts beyond the audit log entries (which say what kind of change was made, not the old text). Issued files are the record of what was delivered.
- **Report-only wording is lost when a finding is removed** from the report (the editor asks first).
- **Download now** and the preview read the report as it is at that moment; only issued files are fixed records.
- **Changes after approval are detected, not prevented.** Findings and evidence stay editable in VulnIQ and the Evidence Library; a final report then warns and marks new files *changed since approval*, but the approved content itself is kept only in issued files — issue one when approving. Opening a final report builds its document to check (about 1 s for 1,000 findings).
- The demo report's downloads aren't audited (sample data; see above).

**Phase 9 scope**
- **Masking is a display layer and pattern-based** (the Phase 4 masker). A secret under an unremarkable name is shown as written. **Images and PDFs can't be masked**: anyone who can read the assessment can open an unrestricted one, so mark them *restricted* when they show secrets. The `is_sensitive` flag covers text only.
- **No in-browser PDF preview** (PDFs download; rendering untrusted PDFs in the app was left out on purpose). No preview for other document formats, which are refused (DOCX, XLSX, archives, video). HAR and JSON files are previewed as text.
- **Reveal shows at most 2,000,000 characters** (the text limit); larger texts can't be uploaded.
- **Uploads run inside the request** and are read into memory (up to 10 MB each). There is no per-user upload limit beyond the general API rate limit (Phase 12); the per-assessment quota bounds storage.
- **Local disk storage only.** No object storage, encryption at rest by VULNEX (use an encrypted volume) or antivirus scanning; files are never executed or rendered by the server. Backups must include the evidence folder with the database. `prune-evidence-files` is manual and leaves files younger than an hour alone.
- **Files are kept as uploaded**: image metadata (EXIF, e.g. a phone photo's location) isn't stripped, and a downloaded PDF or original file is the target's or the tester's own content; open it with the care any untrusted file needs. Masked downloads are plain `.txt` for that reason.
- **Restriction isn't retroactive**: AI analyses run before an item was restricted keep what they said (their text was masked, and only titles of cited evidence are shown); restricting doesn't change finding text copied from a scanner record at import (masked since Phase 4).
- **Restricted evidence is still counted**: its title, type, file name and size are visible to observers, and so are the number of comments and versions; it is counted in statistics, and a relationship it supports still counts as evidence-confirmed. The AI is told the relationship's status but not the restricted content.
- Deleting is refused for evidence linked to **any** relationship (stricter than the roadmap's "confirmed"), so an unverified relationship's evidence can't vanish from under it either. Unlinking keeps the Phase 6 rule (the last evidence of a confirmed relationship can't be unlinked).
- Imported evidence can't be deleted, moved to another finding or given new content; undo the import, or add a new uploaded version instead.
- The relationship picker searches node labels and shows ten per page; the library shows 25 per page. The library's search covers title, file name, description and finding ID, not the evidence text.
- Evidence comments can't be edited (delete and post again). They are separate from finding comments (Phase 11), which can.
- Evidence is uploaded from the library or a finding; the attack graph's *Link evidence* dialog picks existing evidence (upload first, then link from the evidence page or the graph).
- The masked-text download masks the whole text on each request (about 1 s for a 2,000,000-character worst case), without a per-user limit.
- Reports (Phase 10) use masked evidence and leave restricted evidence out unless someone who may reveal it includes it — done in Phase 10.

**Phase 8 scope**
- **The weights are a judgement, not a standard.** They are documented, shown with every score and versioned (`vulnex-risk-1`), but not configurable per workspace. Changing a weight means a new model version, after which saved scores count as stale until recalculated.
- **Scores are floors when inputs are missing.** Imported assets start as medium criticality and unknown exposure, and data sensitivity, business impact and exploit maturity start unrecorded. Rate assets and record context to get meaningful scores; the summary lists what is missing.
- **No threat-intelligence feed** (EPSS, CISA KEV, exploit databases). Exploit maturity is the analyst's entry. A feed could fill it in a later phase, labelled as such.
- **Saved scores are not refreshed automatically** when a finding, asset or the graph changes (only risk-context edits refresh the finding's own score). Lists computed live are always current; the dashboard and, later, reports read saved scores, so recalculate after changes. The summary says how many saved scores are out of date.
- **Expiry needs a person.** An expired acceptance is flagged and listed, but VULNEX sends no reminder (Phase 11 notifications cover assignments, comments and reports, not expiry) and never reopens the finding itself.
- **Attack-path factor**: a finding counts as on a path only among the paths the engine enumerates (at most 1,000 per assessment, depth 8). A finding on the 1,001st path is not credited (the path page says when the count was capped).
- **Cache**: per worker, up to four assessments for up to five minutes, refreshed whenever the data version changes. Every request runs one small version query. With several workers each computes once; a shared cache is a Phase 12 option.
- **Recalculation runs inside the request**: about 2 s for 20,000 changed scores on PostgreSQL. It is serialised per assessment and writes only the scores that changed.
- **Uncached finding view**: when no current assessment view is cached, a finding's risk runs its own potential-path search (about 0.3 s on a 6,000-relationship graph), within the per-worker cap.
- A finding's acceptance history lists the newest 100 (the total is shown).
- **Partly recorded exploitability**: evidence and confirmation add points to exploitability even when the exploit maturity isn't recorded. Such a row is shown in full, with "Evidence, status" as its source, and the factor still counts as not recorded.
- The risk page's explanation of the weights mirrors the backend model; a backend test fails if they diverge.
- AI prioritisation (Phase 7) does not yet use the contextual score as an input; both are shown separately.

**Phase 7 scope**
- **Not run against the live Claude API here.** This environment has no API key and no access to api.anthropic.com. The integration was verified with the official SDK against a local stand-in for the Messages API (live probe, browser E2E) and an HTTP mock in the tests. Set a key and run one analysis to confirm; if the configured model name isn't available to your account, the analysis fails with "The AI provider rejected the request (check the configured model name)".
- **Analyses run inside the request** (no queue, no streaming): up to `AI_TIMEOUT_SECONDS × (AI_MAX_RETRIES + 1)` plus back-off, about two minutes with the defaults. A reverse proxy must allow that.
- **The validator checks form, not truth.** It guarantees citations point at supplied records, facts cite something, no HTTP traffic is invented and no exploitation is claimed (by phrase, with negation handling). It can't tell whether a correctly cited fact describes its finding accurately, and a cleverly worded claim could pass. Hypotheses are labelled unverified; nothing reaches the graph or a final report without a person.
- **Masking is pattern-based** (the Phase 4 masker): a secret under an unremarkable name could be sent. `AI_INCLUDE_EVIDENCE=false` sends findings without evidence. Data does go to Anthropic when AI is on; that is the operator's decision (README).
- **Token budget**: the reservation estimates input tokens as characters ÷ 3 (plus the whole output limit); the actual usage replaces it. The budget counts tokens; money is only an estimate, and only when `AI_PRICE_*` are set. The four-call concurrency cap is per worker; the rate limit and budget are shared.
- The rate limit counts **attempts**, including rejected and failed ones (they may cost).
- Reuse needs identical inputs: any change to a finding, its evidence, the model or the prompt version means a new call.
- A call interrupted by a server stop shows as running for up to about 4 minutes (with the defaults), then as interrupted; its reservation keeps counting for the day.
- **No editing or deleting** of analyses: AI output is kept as the audit trail. Since Phase 10 an analysis can be copied into a report as an AI draft, edited and reviewed there; the analysis itself stays unchanged.
- Suggestions connect findings only (not assets, entry points or impact nodes). AI is not used for duplicate detection (Phase 5 stays rule-based).
- Context limits: three evidence items per finding (4,000 characters each); the executive summary uses totals and the most severe findings without evidence; attack-path explanations cover at most three paths.
- AI can be turned off only for the whole server (no per-assessment or per-workspace switch).
- The finding picker shows the 50 most severe matches; search narrows it.

**Phase 6 scope**
- **AI suggestions come from Phase 7 analyses** (correlation and attack-path), added to the graph by a person. The rule-based builder's output is labelled "VULNEX rule" and unverified.
- **Builder rules are a deliberate small set**: asset topology and weakness classes from about 60 CWEs (else the OWASP category). Findings without a mapped CWE or OWASP category only get "reported on this asset". Findings rated low or informational, and findings without an asset, are not drawn (counted in the result); at most 1,000 findings per build.
- The builder treats **critical** assets as what an attacker is after and **internet-facing** assets as entry points. Imported assets start as medium / unknown, so a graph built straight after an import has no paths until assets are rated (or nodes are flagged by hand).
- Layout is automatic; dragged positions are not saved, and in busy graphs an edge can pass behind a node. Exports are drawn at the positions on screen and shorten long labels; PNG exports of very large graphs are scaled down to fit browser canvas limits.
- Graphs over 400 nodes open showing only nodes on potential paths (the 200 listed paths). Showing everything on a maximum-size graph takes a few seconds per change, and above 600 relationships their labels appear only when selected or highlighted.
- The graph endpoint returns every node and relationship with shortened texts (up to about 6 MB for a maximum-size graph); the supplied nginx compresses it (Phase 12). The dashboard counts paths across the workspace on each request (about 0.25 s for 7,000 nodes and 15,000 relationships).
- The PNG export draws the SVG through a `blob:` image; the SPA's Content-Security-Policy (Phase 12) allows `img-src blob:` for it.
- ✅ Phase 9: evidence that supports any relationship can't be deleted from the Evidence Library.
- The assessment picker lists the first 100 assessments by name (as on the duplicates page).
- Paths: depth 8, at most 1,000 counted and 200 listed; no "from X to Y" query; no path risk score (Phase 8).
- Evidence for confirmation can now also be uploaded (Phase 9) and linked from the evidence's own page. The graph's picker lists titles; content shows once linked.
- Rewording a relationship keeps its validation (only a type change resets it); deleted nodes and relationships are kept only in the audit history (no undo). Text edits are last-write-wins; validation and evidence links are serialised.

**Phase 5 scope**
- **Rule-based matching.** Suggestions use asset/host, endpoint path, parameter, method, CWE (with curated families), category and title word overlap with a small abbreviation list. There is no semantic or AI similarity (the Phase 7 correlation analysis suggests relationships for the graph, not duplicates), so two write-ups of one issue with no CWE, different categories and different wording are not suggested; "Mark as duplicate" covers those.
- Suggestions are **computed on request**, not stored. On very large, dense assessments the 300,000-pair budget can stop the search early (the page says so; a finding's own page checks only that finding's pairs, which is far cheaper). Only the best 2,000 pairs can be paged through; the total counts all of them.
- Each API worker reuses a result for up to 5 minutes while the assessment's findings, assets and decisions are unchanged, and runs at most two full analyses at once; a request that waits more than 20 s gets "busy, try again" (429). With several workers, each computes once. A shared cache (Redis) would be a Phase 12 option.
- **Merging never changes the kept finding** (severity, CVSS, status, dates, text). Merging a more severe finding into a less severe one needs a stated reason, and the kept finding then shows a warning; raising its severity is left to the analyst.
- A merged duplicate stays editable from its own page (it is hidden from lists, counts and groups, not frozen).
- No bulk-merge screen: the UI decides one pair at a time (the API accepts up to 50 duplicates per merge).
- No chains: a finding that has merged duplicates can't itself be merged into another; keep it, or unmerge its duplicates first.
- Correlation groups cover active findings in one assessment only, and are groupings, not attack paths (Phase 6) or root-cause analysis.
- Reports (Phase 10) use kept findings and list the merged duplicates and their sources — done in Phase 10.

**Phase 4 scope**
- **Exact matching at import.** A record matches an existing finding (or a finding merged into it) only when the fingerprint is identical; everything else becomes a new finding and is then suggested by Phase 5 when it looks like the same issue.
- A matched finding is **not updated** from the newer scan (severity, CVSS and text stay as they were); the new scan shows up as a source with its evidence. Findings seen again after being fixed/closed are listed on the import report but **not reopened automatically**.
- **The uploaded file itself is not stored**, so it can't be downloaded again. Each record's raw data and the extracted evidence are kept. Since Phase 9 the raw record opens from the finding's sources, masked, with an audited reveal.
- **Imports run inside the request** (no background queue or progress bar). The 25 MB / 20,000-finding limits keep this bounded: a maximum-size import takes about 15 s here and a few hundred MB of memory. While an import runs, other imports and new manual findings in the same assessment wait for it. At most two imports run at once per API worker; a third waits up to 60 s, then gets 429. A reverse proxy in front of the API must allow 25 MB bodies and a response time of a few minutes on `/api/v1/imports`.
- **Masked display by default**: since Phase 9, testers, reviewers, leads and managers can reveal the original (audited). Masking is pattern-based (credential names, known token formats); a secret under an unremarkable name in an unusual place, or a Nuclei extracted value that doesn't look like a token from a template not about secrets, is shown as imported. Masking errs towards hiding: a value under a name like `session_timeout` is masked too.
- Text copied into findings is masked **at import**; the scanner's original record still holds the values and is shown masked (Phase 9). Reports (Phase 10) use masked finding text and evidence; Phase 7 (AI) masks finding text and evidence before sending them.
- **Undo** is all-or-nothing and refused once any imported finding was worked on, or (409, try again) while one is being changed at that moment. It does not restore `last_seen_at` on existing findings the import matched, nor the technology or URL an import added to an existing asset.
- OpenAPI endpoints imported before the Phase 4 review are named by path only; importing the same specification again creates URL-identified endpoints next to them (delete the old ones by hand).
- Nmap: open ports become informational findings and NSE "VULNERABLE" output becomes findings; VULNEX does not match service versions to CVEs. OpenAPI creates assets only — it does not analyse the specification.
- Burp: XML and the JSON shapes above only (no HTML reports). Burp JSON exported by third-party extensions with other field names is refused with a clear message.
- Format detection in the browser reads the first 16 KB; when it can't tell, the user picks the format. The server always validates the file against the chosen format.
- Imported text that starts with `=`, `+`, `-` or `@` is stored as text. Excel reports (Phase 10) write every cell as a string with a quote prefix, never a formula (tested).
- The imports list has pagination but no filters (status, format, uploader).

**Phase 3 scope**
- Risk acceptance expiry, review and renewal arrived in Phase 8 (see above).
- A finding with a risk decision on record (even revoked) cannot be deleted; triage it instead. Imported findings (Phase 4) will follow the same rule.
- The contextual risk score arrived in Phase 8 (see above); the official CVSS is still shown as recorded.
- ✅ Evidence uploads arrived in Phase 9 (the Evidence Library and *Add evidence* on each finding).
- Bulk owner assignment arrived in Phase 11; there is no bulk status change. Findings can be exported through ReportForge (an Excel report has one row per finding).
- The asset picker on the finding form loads the first 100 assets by name, with a filter box when there are more. The owner list shows assessment members (lead/tester/reviewer, or org-wide roles) plus "me" for org-wide users. Org-wide users who are not members are not listed.
- The relationship map uses an automatic layered layout. Node positions are not saved, and it stops at 500 assets (notice shown).
- `first_seen_at` can be sent through the API (1990 or later) but is not on the form (defaults to creation time).
- Without a date range, the dashboard trend shows at most 731 buckets (about 2 years by day, 14 by week, 61 by month), ending today.
- PATCH is last-write-wins: two people editing the same finding's fields at once do not get a conflict warning (status changes are serialised). Optimistic concurrency is a Phase 11 candidate.
- Existing URL assets with non-ASCII hosts or unescaped spaces (created before the review) keep their old identity keys; new and edited assets use the normalised form.
- Finding IDs are unique **per assessment**, so `VX-0001` exists once in each assessment. Lists always show the assessment name next to the ID.

**Carried over**
- ✅ User management arrived in Phase 11 (*Team*). Still no self-service password reset (needs e-mail delivery): administrators reset passwords from a user's page (a temporary password) or with `python -m app.cli set-password --email … [--temporary]` (clears lockout, ends all sessions, audited).
- ✅ The per-address sign-in limiter is shared by all workers through the database (Phase 12).
- Account lockout can be triggered deliberately by someone who knows a user's email (standard trade-off; per-IP limiting slows it). Phase 12 made the per-address throttle shared; no CAPTCHA.
- A small timing difference remains between unknown and known emails on failed sign-in, because known accounts write an audit row. Password verification time is equalised; the DB write is not.
- SPA and API must be served from the **same origin** (dev proxy or reverse proxy). A separately hosted API is not supported (SameSite=Strict cookies, readable CSRF cookie).
- Global body cap is 1 MB. `/api/v1/imports` has its own limit (25 MB + form overhead), and the two evidence upload routes theirs (10 MB + 64 KB, matched by pattern so other `/evidence` routes keep 1 MB).
- ✅ Two-step sign-in (TOTP, recovery codes, workspace policy) arrived in Phase 12.
- ✅ The app's Content-Security-Policy is set by the supplied nginx configuration (Phase 12); the API sends its own deny-all CSP. Behind another web server, copy the headers from `deploy/nginx/snippets/security-headers.conf`.
- Polymorphic references (`comments`, `ai_analyses.subject_id`, `notifications.entity_id`) are scoped in services only, and re-checked on every read.
- Date presets on the dashboard use the browser's local date; the API treats dates as UTC days.
- The Overview dashboard computes its statistics on each request: about 4–6 s for a workspace with 400,000 findings (the Phase 4 load-test database). Pre-computed statistics were not built (see Phase 12 scope).
- Docker files are written but **not built or run** here (see Phase 12 scope); CI builds them.
- ✅ Playwright suite in Phase 12 (`npm run e2e`, in CI). The per-phase headless-Chrome scripts used during development are not part of the repository.

## Decisions log

- Phase 1: fresh `vulnex/` tree instead of renaming Kompromap; Kompromap's global "active engagement" dropped; React Flow replaces Cytoscape (P6); Low = green, Informational = blue; composite `(id, assessment_id)` FKs for isolation; sensitive resources are terminal in path enumeration.
- Phase 2: opaque DB-backed sessions instead of JWT (revocation); in-house CSRF/limiter instead of extra libraries; analysts edit only as assessment **leads**; unreadable resources are 404, readable-but-forbidden are 403; demo workspace read-only for all; audit trail survives deletions; users are deactivated rather than deleted.
- Phase 2 review: logout exempt from CSRF token (Origin still checked); only failed sign-ins count toward IP limits; Viewers are observers only; user directory limited to people who assign teams; control characters rejected at the API boundary.
- Phase 3:
  - CVSS v3.x scores are computed server-side; a mismatching supplied score is rejected rather than silently corrected.
  - Severity overrides are allowed but flagged.
  - Deleting a referenced asset/finding needs an explicit detach, or is refused; there are no paired `SET NULL` FKs, because of PostgreSQL trigger order with composite FKs.
  - Reviewers may triage but not edit; deletes are reserved for leads and org-wide roles.
  - React Flow is lazy-loaded.
  - The local `alembic/` folder is pinned as third-party for isort.
- Phase 3 review:
  - Status changes, edits and deletes lock the finding row; one active risk acceptance per finding is enforced by the database.
  - Risk decisions and report inclusions block finding deletion.
  - Derived severities follow score changes; overrides stay.
  - Host-like assets are identified by host name.
  - References allow only http(s) links or plain identifiers.
  - List endpoints infer the workspace from a filtered assessment/asset.
- Phase 4:
  - One upload endpoint, `POST /imports`, with the assessment in the form (not `/assessments/{id}/imports`), so the route's dependencies check Origin and CSRF before any multipart parsing.
  - Importing needs both write-findings and manage-assets rights, because imports create assets.
  - Re-importing the same file is a no-op keyed by SHA-256 per assessment; failed imports don't count.
  - Matching never overwrites the existing finding; it adds a source and evidence.
  - Evidence is stored intact and masked on every read, rather than masked at import (original evidence must be preserved).
  - The uploaded file is not kept; per-record raw data is.
  - Nmap open ports are informational findings (exposure facts, not vulnerabilities); version-based CVE lists are evidence only.
  - Undo exists for mistakes (wrong file or assessment) and is refused once analysts have worked on the results.
- Phase 4 review:
  - Masking covers credential names and known token formats wherever imported data is shown; evidence is masked before it is shortened.
  - Text copied from a scanner record into a finding is masked on import (the raw record keeps the original), because finding text feeds AI and reports.
  - Imports are written in bulk batches and limited to two at a time per worker (429 beyond a 60 s wait).
  - Undo never waits for a finding or graph node that is being changed (409, try again); PostgreSQL lock conflicts are 409, not 500.
  - OpenAPI endpoints belong to their API (URL when the server is known).
- Phase 5:
  - Duplicates are suggested and explained, never merged automatically; every rule shows its points.
  - A different endpoint or parameter keeps a pair below the threshold; titles alone can't make a match.
  - A merge is a link (`duplicate_of_id`) with read-time aggregation of sources and evidence, not a move of rows, so unmerge restores exactly; the kept finding's values are never changed by a merge.
  - No chains and no self-merges (database CHECK); both findings are locked in id order.
  - Suggestions are computed on request; only "not a duplicate" decisions are stored.
  - Reviewers may merge and dismiss (the same right as status changes).
  - Re-scans of a merged duplicate attach to the kept finding.
- Phase 5 review:
  - Suggestion work is bounded: matching columns only, best 2,000 pairs kept, results reused until the data changes, at most two analyses per worker (429 beyond a 20 s wait).
  - Merging a more severe finding away needs a reason; the more severe finding is the suggested keep.
  - Decisions write history only when they change something (one entry per finding, even under concurrent requests).
- Phase 6:
  - Edges point the way an attacker could move; a path is only as strong as its weakest relationship, and must pass through a weakness.
  - Evidence-confirmed needs linked evidence, enforced on every write path (create, validate, unlink, import undo) and defended on the read side.
  - "AI-suggested" is reserved for AI output by a database CHECK; AI suggestions are read-only apart from validation (with a reason) and deletion.
  - The builder is rule-based, explained and always unverified; it identifies its items by key, remembers analysts' deletions and never overrides analyst work. Critical assets become impact nodes (targets) and internet-facing assets entry points.
  - Reviewers may validate and link evidence (a judgement, like status changes) but not draw.
  - Layout and image export are in-house and deterministic (no ELK/dagre, no DOM screenshot library).
- Phase 6 review:
  - The graph listing carries shortened texts; full texts come with the node or relationship detail.
  - Large graphs open on the nodes of potential paths; drawing everything is an explicit choice.
  - Rows that vanish under a concurrent delete are 404s; the builder and the derived-node cleanup lock what they read.
- Phase 7:
  - Claude is called from the backend only, through the official SDK, with one forced tool whose schema is the answer; the model and limits are server settings.
  - The context is built from one assessment's rows, masked, with references the answer must cite; the client name and team members' names are not sent (names inside free text can't be detected).
  - The validator, not the prompt, decides what is stored; rejected answers are kept for audit and never shown; every attempt is stored and audited.
  - AI relationships connect findings, are added to the graph by a person and start as AI-suggested.
  - Reviewers may run analyses (reading and judging, like triage) but not add suggestions to the graph (drawing).
  - The rate limit and budget are counted in the database with a reservation per call under an organization lock, so they hold across workers; identical analyses are reused.
  - No AI key → AI off, everything else unaffected.
- Phase 8:
  - The contextual score is a transparent sum of eight documented factors (0–100) with a version; every score lists its factors, sources and reasons, and unrecorded inputs add nothing (no guessed defaults).
  - Official CVSS and severity are inputs only; no risk code writes them, and the UI always shows them apart from the contextual score.
  - Analyst knowledge VULNEX can't derive (data sensitivity, exploit maturity, business impact, login required) is stored per finding in its own table, optional and audited; no threat feed is implied.
  - Scores are computed on request; saved snapshots (with model version and time) serve the dashboard and reports and are refreshed explicitly; a snapshot is not an edit of the finding.
  - Attack-path risk = worst finding score × the validation weight of the path's weakest step; AI-suggested steps weigh least.
  - Risk acceptances can expire; expiry flags and lists, renewal keeps history, and nothing changes a finding's status automatically.
  - Reviewers may record risk context, recalculate and renew acceptances (a judgement, like status changes).
  - Assessment-wide risk views are cached per worker by data version, like Phase 5's duplicate suggestions.
- Phase 8 review:
  - Locks that only serialise writers on an assessment or organisation row are `FOR NO KEY UPDATE`, so foreign-key share locks taken by inserts (audit entries) never wait on them (this fixed deadlocks in recalculation and, already present, in imports and similar paths).
  - A recalculation writes only the scores that changed; a saved score's time is when it was written.
  - A factor counts as recorded only when the analyst-supplied part is known (exploit maturity); "not in the attack graph" is unknown, "in the graph, on no path" is a fact.
  - The finding page shows the saved contextual score in one place, the Risk card.
- Phase 9:
  - Evidence is stored as captured; masking is applied on every read. Seeing the original is a separate, permissioned and audited action (reveal), allowed for the roles that judge evidence (testers, reviewers, leads, managers) and never for observers or in the demo; it stays possible on archived assessments because it is a read.
  - Two separate protections: `is_sensitive` (detected credentials, masked) and `restricted` (an analyst's decision: content hidden from people who can't reveal, and never sent to AI).
  - Files are accepted by allowlist and content signature, never by the browser's MIME type; SVG and HTML are refused outright; only images are ever served inline, sandboxed.
  - Storage names are random and validated; the storage layer is the only code that touches files, behind four calls, so object storage can replace it.
  - Every change keeps the previous state as a revision (fields and content), so history is complete without diffing.
  - Imported evidence is the scanner's record: its content and finding don't change and it is deleted only by import undo.
  - Deleting evidence linked to any relationship is refused, not only confirmed ones.
  - Pasted text is a first-class way to add evidence (requests copied from a proxy, notes), stored without a file.
  - One upload per request, inside the request, with a per-assessment quota rather than a background queue.
- Phase 9 review:
  - The free text written about restricted evidence (description, change notes, comments) is hidden and unsearchable with its content; for everyone else it is masked like the content.
  - A scanner record follows the restriction of the evidence imported with it.
  - Storage use counts each stored file once; field edits share the file in the history.
  - The clean-up command never touches recent files; assessment deletion waits for uploads in progress.
- Phase 10:
  - A report is a draft of its own: it never changes findings, evidence or AI analyses. Report-only wording lives in `report_findings.overrides`; AI drafts are copied into the report and reviewed there, so the analysis stays the audit record (instead of the planned `analyst_edited_output`).
  - The whole section tree is stored in every report, so turning a section on or off or reordering never loses its text; empty text means the template wording, filled in at export.
  - Only chosen findings are exported, and the choice is re-checked at export: a finding that became a false positive or a merged duplicate is left out with a warning and blocks *final*.
  - Restricted evidence is never chosen automatically; choosing it needs the reveal right, and a report holding it can be opened as a file only by people with that right. Everything in a report is masked, whoever reads it.
  - Optimistic concurrency (`base_version`) rather than locking a report for one editor; the editor offers a reload on conflict.
  - Status flow with a separate approval right (reviewers can approve but not write; testers write but can't approve), a locked final state, and a reopen that needs a reason.
  - One document model, three renderers; the preview is the same model, so what is previewed is what is exported. Golden files cover the model and each format's text.
  - All untrusted text is escaped for ReportLab markup (including contents entries), written as plain runs in Word, and as quoted strings in Excel; images are re-encoded by Pillow from an allowlist of formats.
  - Download now (not kept, audited) and issued files (kept, checksummed, immutable, the record of a version); rendering outside locks with a version re-check before recording.
  - Exporting is a read: allowed on archived assessments; in the demo workspace everyone may download the sample report, unaudited, and nobody issues files.
  - Review: template sections store no text (the wording is generated at export, so it follows the settings); approval stores a fingerprint of the document rather than freezing findings or copying the report — a report stays a view of live findings, a change after approval is detected and marked, and issued files are the fixed record; images over 20 megapixels aren't embedded and the preview only reads image headers; editing tabs keep unsaved edits and status changes wait for them.
- Phase 11:
  - Accounts created or reset by an administrator always carry a temporary password, enforced by the API (every route but `/auth/me`, change-password and logout answers 403 `password_change_required`), not only by the UI. The server generates one when none is given and returns it once; it is never logged or audited.
  - Team and audit screens are for org-wide roles (administrators and security managers); changes to accounts and integrations are for administrators. Everything else stays assessment-scoped as before.
  - Finding comments reuse the `comments` table and the evidence rules: masked for readers who can't reveal evidence, authors edit and delete their own, leads and org-wide roles delete any.
  - Notifications are rows per recipient, written in the same transaction as the change, never for the actor or in the demo, with masked short titles; visibility is re-checked on read rather than cleaning up on access changes.
  - "Notify someone" is an explicit picker of people who can see the assessment, rather than parsing @names out of text.
  - Overdue is computed (due date, open status, UTC today), not stored, so it never goes stale.
  - Bulk assignment locks the rows, audits each change separately and sends one notice per new owner.
  - The audit viewer is read-only and masks details; its CSV export escapes formula characters and is itself audited.
  - Integrations are a code registry with `mode = file_import` and `live = false` by type; the only per-workspace state is an on/off switch, enforced where imports run. A live connector would be a new mode in the registry, not a change to the importers.
  - Dialogs render into `<body>` so a card's stacking context can never cover them.
- Phase 11 review:
  - Requests the browser makes on its own (the bell's poll) don't count as session activity; only what the person does keeps a session alive.
  - Temporary passwords expire unused after a configurable number of days (7); an expired one is refused with its own error code, not counted as a guess, because the password itself was right.
  - Every API route is gated by default, enforced by a structural test rather than by remembering to add the dependency.
  - Rows are locked only after access is checked, for comments as for merges.
- Phase 12:
  - Rate limits that must be exact (sign-in, password-checked actions) are shared through the database. The general API limit stays in memory per worker, with nginx in front as the shared ceiling, because a database write per request would cost more than the limit protects.
  - Only failures are counted, so normal sign-ins write nothing; a sliding-window estimate from two fixed windows keeps one row per key and window.
  - TOTP is implemented in-house (about 40 lines, checked against the RFC vectors) instead of adding a library. The QR code is drawn on the server as SVG, so the key never goes to a third-party service and the CSP stays strict.
  - Two-step secrets are encrypted with a key kept outside the database and outside backups. Recovery codes are stored like passwords (hashes, one use).
  - The second step is a separate public endpoint with a short-lived, hashed challenge, so no session exists until both steps pass. Wrong codes share the password lockout.
  - A workspace can require two-step sign-in only once the administrator turning it on has it, so the policy can't lock everyone out.
  - Production refuses to start with unsafe settings rather than warning.
  - The SPA's security headers belong to the web server that serves it (nginx), not the API.
  - The production network gives the database and API no internet by default; AI egress is an explicit, documented opt-in.
  - Backups carry a checksum manifest, and restore verifies it before touching anything.
- Phase 12 review:
  - Requests are limited by what can be checked without the database: a session cookie can be made up, so cookie-bearing requests also share a per-address ceiling.
  - Key problems are an operator's problem to fix, never a 500: they surface as 503 `mfa_unavailable`, and a malformed key stops production at start-up.
  - Changes that issue secrets (recovery codes) lock the account row, so one request wins.
  - Account gates that start mid-session are noticed by the client from the API's error code, not only at page load.
  - Errors nginx itself produces keep the API's JSON shape.
- Release 1.0.0: MIT licence as the default (the owner can change it); the app shows its version, not build phases; detailed usage lives in `docs/USER_GUIDE.md`, and the README is the project's front page.
