# VULNEX — Security review and controls

_Phase 12 · 2026-12-06_

VULNEX stores a map of clients' weaknesses: findings, requests with live tokens, screenshots and attack paths. This document describes how each security requirement of the brief (Module L and the constraints throughout) is met, where the code is, and which tests prove it. It ends with the threat model, what was reviewed in Phase 12, and the residual risks.

To report a vulnerability in VULNEX itself, contact the maintainers privately; do not open a public issue.

## 1. Controls (Module L and the brief's constraints)

| Requirement | How it is met | Code | Evidence |
|---|---|---|---|
| **Secure authentication** | Argon2id password hashes (rehash on login); opaque 256-bit session tokens, only their SHA-256 stored; `HttpOnly`, `SameSite=Strict`, `Secure` cookies; 2 h idle / 12 h absolute lifetime; sessions revoked on logout, password change, role change, deactivation, password reset; at most 10 live sessions per person | `core/security.py`, `services/auth.py` | `test_auth.py`, `test_review_phase2.py`; browser: cookie flags checked over HTTPS (`e2e/security.spec.ts`) |
| **Two-step sign-in** (Phase 12) | RFC 6238 time codes (in-house, checked against the RFC's reference values); seeds encrypted at rest (Fernet, `DATA_ENCRYPTION_KEY`); one-step drift; replay refused by a conditional update; ten 80-bit recovery codes stored as SHA-256; a single-use 5-minute challenge with 5 tries between the password and the code; wrong codes feed the account lockout and the shared throttle; workspace policy "require two-step sign-in" enforced by the API; administrator reset for a lost phone; CLI reset for a locked-out administrator | `services/mfa.py`, `core/crypto.py`, `api/deps.py` (`account_ready`) | `test_mfa.py` (12 tests); live probe: a code and a recovery code each raced six times on two workers → exactly one sign-in; browser journey: set up, sign in with a code and with a recovery code |
| **Temporary passwords** (Phase 11) | Accounts created or reset by an administrator must change their password before anything else, enforced on every route; an unused temporary password expires after 7 days | `api/deps.py` (`password_current`), `services/team.py` | `test_collaboration.py`, `test_collaboration_review.py`; structural test: every route but sign-in is behind the gates |
| **Brute-force protection** | Per-account lockout (5 failures → 15 min, atomic DB counter); per-address failure throttle **shared by all workers** through the database (10 failures / 5 min, sliding window; only failures are written); one generic error; nginx limits sign-in requests per address in front | `services/throttle.py`, `api/v1/auth.py`, `deploy/nginx` | `test_hardening.py`; live probe: 12 failures over two workers → 10 × 401 then 429 |
| **RBAC** | Five workspace roles × four assessment roles; capabilities computed server-side and returned to the UI, which only renders usable controls; viewers are observers only; last administrator and last lead protected | `services/access.py` | access-matrix tests in every phase; `docs/ARCHITECTURE.md` §3 |
| **Assessment-level data isolation** | Composite `(id, assessment_id)` foreign keys on every in-assessment reference (the database refuses cross-assessment links); every query scoped by the caller's visible assessments; another workspace's IDs answer 404 | `models/*`, `services/access.py` | `test_models.py`; per-endpoint 404 tests in every phase; live probes |
| **CSRF protection** | Per-session synchronizer token (`X-CSRF-Token` compared with a stored digest), Origin allowlist on every write including sign-in, JSON-only bodies (415 otherwise), `SameSite=Strict` cookies | `api/deps.py` (`origin_guard`, `require_csrf`) | `test_auth.py`; browser: no token / foreign Origin → 403 |
| **XSS prevention** | React escapes all rendered text; no `dangerouslySetInnerHTML`; the production CSP allows only VULNEX's own scripts and styles (`script-src 'self'; style-src 'self'`, no `unsafe-inline`), no framing, no plugins; the API sends `default-src 'none'`; uploaded files are served `nosniff` with a sandboxing CSP and only images inline; report renderers escape markup (ReportLab), write plain runs (Word) and quoted strings (Excel) | `deploy/nginx/snippets/security-headers.conf`, `core/middleware.py`, `services/evidence`, `services/reportforge` | browser journeys over HTTPS: **0 CSP violations** across every page, the graph, charts and the QR code; markup-safety tests in Phases 9–10 |
| **SQL injection prevention** | SQLAlchemy Core/ORM with bound parameters throughout; no string-built SQL from input; `LIKE` searches escape wildcards | all services | ruff `S` (bandit) rules in CI; live probes send SQL-like search text |
| **API rate limiting** (Phase 12) | Every API request counts against its session or, without one, its address (600 / 120 per minute per worker, 429 + `Retry-After`, constant memory per key); requests with a session cookie also count against a per-address ceiling of ten sessions' worth, so made-up cookies can't dodge the limit (Phase 12 review); nginx adds shared per-address limits; AI calls have a database-backed rate limit and token budget; imports, reports and duplicate analysis have per-worker concurrency caps | `core/apilimit.py`, `deploy/nginx/vulnex.conf.template`, `services/ai/analyst.py` | `test_hardening.py`; Phase 7 live probe (AI limits across workers) |
| **File type validation** | Imports: extension per format, content parsed with hardened loaders (defusedxml with entities refused, alias-free YAML, strict JSON, UTF-8/16 only). Evidence: extension allowlist **and** content signature must agree; SVG, HTML and everything else refused; image dimensions read from headers (decompression bombs) | `services/vulniq/importers`, `services/evidence/files.py` | hostile-file tests (XXE, billion laughs, YAML tags, NUL, oversized headers) in Phases 4 and 9 |
| **File size limits** | 1 MB JSON bodies (streamed bytes counted, chunked too); scanner imports streamed to disk with no size limit by default (`IMPORT_MAX_BYTES` sets one; parsing memory stays flat because XML is read element by element); 100 MB evidence; per-assessment evidence quota under a lock; nginx mirrors the limits per route | `core/bodylimit.py`, `core/config.py`, `deploy/nginx` | Phase 2, 4 and 9 tests; live probes (413) |
| **Path traversal prevention** | Stored files get random names `ab/<32 hex>`, never user input; keys checked against a strict pattern and resolved inside the storage root; original file names kept only as display metadata, stripped of paths | `services/evidence/storage.py` | `test_evidence.py` (storage keys, path checks) |
| **Safe file storage** | Outside the web root, mode 0600 in 0700 folders, atomic writes (temp file, fsync, rename), files removed after the commit that deletes their row, orphan clean-up command, integrity check against stored SHA-256 (`check-storage`) | `services/evidence/storage.py`, `cli.py` | Phase 9 tests; `test_hardening.py` (check-storage); backup round trip |
| **Audit logging** | Every write audited in the same transaction (actor, address, summary, masked details); failed sign-ins without an actor; reveals of evidence, report downloads and audit exports audited; the viewer is read-only, masks details and exports formula-safe CSV | `services/audit.py`, `services/audit_view.py` | per-phase audit assertions; Phase 11 probe |
| **Secrets management** | The Anthropic key and `DATA_ENCRYPTION_KEY` are read from the server environment (`SecretStr`, never logged or returned); deliverables contain only `.env.example` templates; `.dockerignore` keeps `.env` out of images; production refuses to start without an encryption key; key rotation command (`rotate-key`) with old keys accepted for reading; backups deliberately exclude the key | `core/config.py`, `core/crypto.py`, `cli.py` | `test_hardening.py`, `test_mfa.py` (rotation); packaging secret scan |
| **Secure error handling** | One JSON error shape with a request ID; unhandled errors logged server-side and answered with a generic message (security headers kept on 500s); database integrity/data errors mapped to 409/422; interactive API docs (`/api/docs`) off in production | `core/errors.py`, `core/middleware.py` | Phase 1 and 2 tests |
| **Sensitive evidence protection** (Module H) | Credentials masked on every read (pattern-based); unmasked view only through an audited reveal for testers, reviewers, leads and managers; analyst-set *restricted* flag hides content from observers and the AI | `services/vulniq/redact.py`, `services/evidence` | Phases 4, 9 tests and probes |
| **Transport security** (Phase 12) | TLS 1.2/1.3 only (Mozilla intermediate ciphers), HSTS (2 years), HTTP → HTTPS redirect, unknown host names refused at the handshake, forged `Host` headers refused by the API (`ALLOWED_HOSTS`); production refuses to start without secure cookies, PostgreSQL, allowed hosts, https origins and a valid encryption key | `deploy/nginx`, `main.py` | curl checks against nginx (TLS 1.1 refused, headers present); `test_hardening.py` |
| **Authorized testing only** | VULNEX imports files and never scans, connects to targets or exploits; integrations are labelled *File import* (none is live); AI never claims exploitation (validator) and AI relationships stay *AI-suggested* until a person validates them | `services/integrations.py`, `services/ai/validate.py`, `services/attackgraph` | Phases 4, 6, 7, 11 tests |
| **Official vs contextual scores** | Official CVSS never written by risk code (tested by running every risk operation and comparing); the contextual score is labelled, explained and versioned | `services/risk` | `test_risk.py` |

## 2. Threat model (summary)

| Actor | Goal | Main defences |
|---|---|---|
| Outsider on the internet | Sign in, read data | TLS, generic errors, shared throttles, lockout, two-step sign-in, no public sign-up, no default site for unknown hosts |
| Malicious web page visited by a user | Act as the user (CSRF), read data | `SameSite=Strict` cookies, CSRF token + Origin check, JSON-only bodies, `frame-ancestors 'none'` |
| Hostile scan file or evidence (from the target) | Code execution, XXE, XSS, storage abuse | Hardened parsers, allowlists with signatures, random storage names, sandboxed serving, escaping in reports, strict CSP |
| Prompt injection via evidence | Make the AI fabricate or leak | DB-only fenced context, forced tool schema, validator decides, AI output never changes data without a person, restricted evidence never sent |
| Member of one assessment or workspace | Read another assessment or workspace | Database-enforced composite keys, scoped queries, 404s, notifications re-checked on read |
| Observer / viewer | Change data, see secrets | Capability checks server-side, masked display, reveal restricted to judging roles |
| Someone with a copy of the database | Sign in as users, read MFA seeds | Argon2id hashes, hashed session tokens and recovery codes, encrypted seeds (key not in the database or backups) |
| Stolen password | Sign in | Two-step sign-in (requirable per workspace), session revocation, audit trail |

## 3. Phase 12: what was checked

- **Dependencies**: `pip-audit` and `npm audit` clean. The review found and fixed advisories in `cryptography` (moved to 51.x).
- **Static checks**: ruff with bandit (`S`) rules, ESLint, `shellcheck` on deployment scripts, `actionlint` on CI.
- **Headers** against the real nginx configuration over HTTPS:
  - CSP, HSTS, `nosniff`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, COOP and CORP on the app;
  - the API's own deny-all CSP and `no-store`;
  - TLS 1.1 refused; unknown host names refused.
- **CSP compatibility**: the browser journeys over HTTPS found 0 violations with `style-src 'self'`, no `unsafe-inline`.
- **Rate limits**: tested per worker (unit) and across two workers (live probe).
- **Production guards**: unsafe production settings stop startup (unit tests and the CI image check).
- **Backups**: a backup was restored into a fresh database and folders, and every file's SHA-256 was verified. Tampering and corruption are detected.

The Phase 12 review then fixed, each with a regression test:
- **Made-up session cookies dodged the API rate limit**: the cookie is checked after the limiter, so a new random cookie per request was a new bucket. Cookie-bearing requests now also count against a per-address ceiling.
- **A missing, changed or malformed encryption key answered 500** at the second sign-in step and at setup; it is now 503 `mfa_unavailable` with a message an administrator can act on, and production refuses malformed old keys at start-up.
- **Double submission of two-step setup** (or new recovery codes) could issue two sets of codes and show the one that was immediately deleted; the account row is now locked for these changes.
- **Mid-session account checks** (an administrator starting to require two-step sign-in) showed errors on every page until a reload; the app now re-reads the account and shows the setup screen.
- **nginx's own errors** (413, 429, 502–504) were HTML; they are now JSON with security headers, and unknown host names on plain HTTP are refused.

## 4. Residual risks and limits

- **Masking is pattern-based.** A secret under an unremarkable name may be shown. Images and PDFs can't be masked; restrict them.
- **The per-worker API limit multiplies with workers.** nginx's per-address limit is the shared one. Sign-in failures are shared through the database.
- **No SSO, SCIM or WebAuthn/passkeys.** TOTP is the only second factor; SMS and e-mail codes are deliberately not offered.
- **Recovery codes are SHA-256 hashed.** Their 80 bits of entropy make offline guessing impractical. Passwords use Argon2id.
- **Encryption at rest is limited.** It covers the two-step seeds only. The database and evidence volume should sit on encrypted storage (operator's responsibility).
- **No antivirus scanning of uploads.** Files are never executed or rendered server-side. PDFs and originals download for the analyst's own handling.
- **The container images were not built in this environment.** Docker Hub isn't reachable here; the Dockerfiles are validated by CI (`deploy-config` job). The nginx configuration and the production settings were tested on this machine with the same files.
- **Audit entries can be read but not tampered with through VULNEX.** They aren't cryptographically chained. A database administrator can change them; ship logs elsewhere if that matters.
