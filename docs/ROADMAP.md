# VULNEX — Development Roadmap

A phase is done only when its acceptance criteria pass, tests are green, and `DEVELOPMENT_STATUS.md` is updated. No phase starts on a broken predecessor.

| Phase | Scope | Acceptance criteria |
|---|---|---|
| **1** ✅ | Architecture, folder structure, frontend setup, dashboard | Full schema migrated on SQLite + Postgres; migration matches models; dashboard API computes every metric from DB rows with filters (assessment, severity, status, search, date range); demo data only in an `is_demo` workspace; 11-item navigation with no dead buttons; backend + frontend tests pass; production start blocked until auth exists |
| **2** ✅ | Auth, users, assessment management | Login/logout with hashed passwords and httpOnly cookie sessions; CSRF on writes; rate-limited login; RBAC on every route; assessment CRUD + members; cross-org access returns 404 (tested per endpoint); audit entries for every write |
| **3** ✅ | Asset intelligence, vulnerability management | Asset CRUD with relationship graph view; vulnerability CRUD with full common schema; status workflow; paginated/filterable tables; same-assessment FK validation |
| **4** ✅ | Scanner importers + normalization | Importers: Burp XML, Burp JSON, Nmap XML, Nuclei JSON/JSONL, OpenAPI JSON/YAML, CSV; each validates, collects per-record errors, preserves raw records, auto-creates assets; XXE/oversize/malformed fixtures rejected cleanly; idempotent re-import by hash |
| **5** ✅ | Correlation + deduplication | Fingerprint-based dedup (not title); duplicates merged into one finding with multiple sources; reviewable/reversible merge suggestions; correlation groups by asset/CWE/endpoint |
| **6** ✅ | AttackGraph AI + visualization | React Flow canvas: zoom, pan, search, select, inspect, severity/asset filters, path highlight, evidence panel, PNG/SVG export; four validation statuses visually distinct; evidence-confirmed requires linked evidence (enforced + tested). Delivered with a rule-based graph builder (all output unverified); AI suggestions themselves arrive with Phase 7 |
| **7** ✅ | Claude AI Security Analyst | Backend-only Claude calls; 10 analysis types; DB-only context with finding/evidence IDs; citation validator; facts vs hypotheses; injection test suite; token budgets and cost tracking; graceful no-key mode. Delivered with reuse of identical analyses, a database-backed rate limit and budget (reservation per call, safe across workers), and AI relationship suggestions that a person adds to the graph as AI-suggested. Verified against a local stub of the Messages API with the official SDK; not yet against the live Claude API |
| **8** ✅ | Risk intelligence engine | Contextual risk score with per-factor breakdown; official CVSS untouched (tested); attack-path risk; risk acceptance with justification, expiry and audit history. Delivered with a versioned eight-factor model (0–100, business priority P1–P4) whose unrecorded inputs add nothing, analyst-recorded risk context, saved score snapshots for the dashboard and reports, acceptance renewal with history, and a per-worker cache of assessment-wide views. No threat-intelligence feed: exploit maturity is what the analyst records |
| **9** ✅ | Evidence management | Upload with type/size/signature checks; random storage names; preview (text/image); attach to findings and graph relationships; revisions; sensitive flag + redaction (the same masking as imported evidence, also for raw scanner records); permissioned reveal; deleting evidence that supports a confirmed graph relationship refused; membership-checked download. Delivered with pasted text as well as files, an analyst-set **restricted** flag (content hidden from observers and never sent to AI), audited reveal and original-file access, every change kept as a version (fields and content) with old versions viewable and downloadable, comments, a per-assessment storage quota, and refusal to delete **any** evidence that supports a relationship (confirmed or not) |
| **10** ✅ | ReportForge | 9 report types; editable section tree including AI drafts; only selected findings; PDF (ReportLab), DOCX (python-docx), XLSX (openpyxl); golden-file tests. Delivered with: report-only wording per finding, evidence chosen per finding (restricted only by explicit choice, always masked), AI drafts copied from succeeded analyses of the same assessment and reviewed before *final* (the stored analysis stays unchanged, replacing the `analyst_edited_output` plan), a draft → in review → final workflow with versioned edits, a preview, one-off downloads and issued files kept with their checksum. Golden files cover the document model and the text of all three formats. The review added an approval fingerprint (a final report whose findings change afterwards is marked *changed since approval*), template text generated from the current settings, and image limits for rendering
| **11** ✅ | Collaboration, integrations, audit | User management UI; assignments; comments; finding ownership; audit-log viewer; integrations page with honest "file import" labels and per-format instructions; importer registry for future live integrations. Delivered with: generated temporary passwords that the API enforces (403 until changed), password reset and sign-out everywhere from a user's page; assessment assignments with roles; finding comments with an explicit *notify* picker, masked like evidence; remediation due dates, computed overdue, bulk owner assignment and a remediation card per assessment; in-app notifications (assignments, comments, mentions, membership, report review and approval) with visibility re-checked on read; the audit log viewer with filters, masked details and a formula-safe, audited CSV export (≤ 50,000); per-workspace on/off switches for each file format, enforced at import. The review made the bell's background poll stop counting as session activity (the idle timeout applies again), made unused temporary passwords expire (7 days), and added a structural test that gates every route by default |
| **12** ✅ | Testing, hardening, deployment | Playwright E2E for core journeys; CI on Postgres; security review (headers, CSP, rate limits, dependency audit); backups; deployment guide with TLS. Delivered with: a Playwright suite of ten journeys that fails on any console error or CSP violation (passing on the development stack and over HTTPS in production mode); GitHub Actions CI (SQLite and PostgreSQL 16 suites with migrations up/check/down/up, frontend checks, Playwright, `pip-audit` and `npm audit`, shellcheck, compose and image builds, `nginx -t`, refusal of unsafe production settings); sign-in throttles shared by all workers through the database and a general API rate limit; **two-step sign-in** (TOTP with encrypted secrets, single-use codes, recovery codes, a workspace policy, admin reset); production start refused unless cookies, database, host names, origins and the encryption key are safe; an nginx TLS template with the app's CSP, security headers, compression, request limits and per-route body sizes and timeouts; production Docker Compose (read-only API, no egress by default); backup and restore scripts with checksum manifests; `docs/DEPLOYMENT.md` and `docs/SECURITY.md`. The container images were not built in the development environment (Docker Hub unreachable); CI builds them. The review closed a rate-limit bypass through made-up session cookies, turned key problems into clear 503s instead of 500s, serialised recovery-code issuing, made mid-session account checks show their screen, gave nginx's own errors the API's JSON shape and indexed findings by owner (migration 0014). Released as version 1.0.0 |

## Repository layout

```
vulnex/
├── README.md
├── DEVELOPMENT_STATUS.md
├── docker-compose.yml          # local Docker
├── docker-compose.prod.yml     # P12: PostgreSQL + API + nginx with TLS
├── .env.example
├── .github/workflows/ci.yml    # P12
├── deploy/                     # P12: nginx template and snippets, backup/restore scripts, .env.production.example
├── docs/
│   ├── ARCHITECTURE.md
│   ├── ROADMAP.md
│   ├── DEPLOYMENT.md           # P12
│   └── SECURITY.md             # P12
├── backend/
│   ├── requirements.txt / requirements-dev.txt
│   ├── alembic.ini, alembic/versions/
│   ├── app/
│   │   ├── main.py                 # create_app() factory
│   │   ├── cli.py                  # bootstrap, users, demo, keys, two-step reset, storage checks
│   │   ├── core/                   # config, db, errors, middleware, startup guards, API rate limit, encryption
│   │   ├── models/                 # one module per domain area
│   │   ├── schemas/                # Pydantic API contracts
│   │   ├── services/               # business logic (no FastAPI imports)
│   │   │   ├── dashboard.py
│   │   │   ├── team.py, collaboration.py, notifications.py, audit_view.py, integrations.py   # P11
│   │   │   ├── attack_paths.py
│   │   │   ├── demo_seed.py
│   │   │   ├── throttle.py, mfa.py # P12
│   │   │   ├── vulniq/             # P4–P5: importers, normalization, dedup
│   │   │   ├── attackgraph/        # P6: paths (engine), graph (edits), builder (rules)
│   │   │   ├── ai/                 # P7: provider, prompts, context, validate, analyst
│   │   │   ├── risk/               # P8: model (pure scoring), engine, acceptance
│   │   │   ├── evidence/           # P9
│   │   │   └── reportforge/        # P10
│   │   └── api/v1/                 # routers
│   └── tests/
└── frontend/
    ├── package.json, vite.config.ts, tailwind.config.js, playwright.config.ts
    ├── Dockerfile.prod             # P12: build + nginx
    ├── e2e/                        # P12: Playwright journeys, start-stack.sh
    └── src/ (see ARCHITECTURE.md §5)
```
