<div align="center">

<img src="docs/images/logo.svg" alt="VULNEX logo" width="84" height="84">

# VULNEX

**Vulnerability intelligence, attack-path mapping and VAPT reporting — on one database.**

Import your scanner results, deduplicate and prioritise them, map how an attacker could chain them, keep the evidence, and ship a client-ready report. Every number is computed from real records, every attack path says how well it has been verified, and AI output is cited, checked and never mistaken for proof.

<p>
  <img alt="Version 1.0.1" src="https://img.shields.io/badge/version-1.0.1-38bdf8?style=flat-square">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-22c55e?style=flat-square">
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-3776ab?style=flat-square&logo=python&logoColor=white">
  <img alt="FastAPI" src="https://img.shields.io/badge/FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white">
  <img alt="React 18 + TypeScript" src="https://img.shields.io/badge/React%2018-TypeScript-3178c6?style=flat-square&logo=react&logoColor=white">
  <img alt="PostgreSQL 16" src="https://img.shields.io/badge/PostgreSQL-16-4169e1?style=flat-square&logo=postgresql&logoColor=white">
  <img alt="Docker Compose" src="https://img.shields.io/badge/deploy-Docker%20Compose-2496ed?style=flat-square&logo=docker&logoColor=white">
</p>

<p>
  <a href="#-quick-start">Quick start</a> ·
  <a href="#-features">Features</a> ·
  <a href="#%EF%B8%8F-architecture">Architecture</a> ·
  <a href="#-security">Security</a> ·
  <a href="docs/USER_GUIDE.md">User guide</a> ·
  <a href="docs/DEPLOYMENT.md">Deployment</a>
</p>

<img src="docs/images/dashboard.png" alt="VULNEX security overview dashboard (demo workspace)" width="100%">

</div>

> [!IMPORTANT]
> VULNEX works only with data you import from **authorized** assessments. It performs no scanning, discovery or exploitation of its own.

---

## ✨ Features

VULNEX is one platform with three engines that share one database.

| 🛡️ VulnIQ | 🕸️ AttackGraph AI | 📄 ReportForge |
|---|---|---|
| Import, normalise, deduplicate and prioritise vulnerabilities | Map evidence-backed **potential** attack paths | Turn chosen findings into editable, client-ready reports |

### 🛡️ VulnIQ — vulnerability intelligence

- **Scanner file imports**: Burp Suite (XML, JSON), Nmap XML, Nuclei JSON/JSONL, OpenAPI JSON/YAML and CSV, with format detection, per-record error reports, idempotent re-imports and one-click undo. The parsers are hardened against XXE, entity expansion, YAML aliases and oversized input.
- **Asset intelligence**: nine asset types with normalised identities (canonical URLs, punycode hosts, IPs) and a relationship map.
- **Findings** with the full common schema, server-side **CVSS v3.x** calculation (v2 and v4.0 validated), a status workflow and risk acceptance with expiry and renewal.
- **Explainable deduplication**: each suggested duplicate shows every rule and its points. Merges are reversible and never change the finding you keep. Correlation groups by weakness, endpoint and asset.
- **Contextual risk score** (0–100) from eight documented factors, shown **next to** the official CVSS, which VULNEX never modifies.
- **Evidence Library**: uploads checked by content signature, masked previews of tokens and passwords, an audited *reveal*, restricted evidence, full version history.

### 🕸️ AttackGraph AI

- Potential attack paths from entry points to sensitive resources, rated by their **weakest** relationship.
- Four validation levels — evidence-confirmed, analyst-validated, AI-suggested and unverified — that look different on screen and in exports. *Evidence-confirmed* requires linked evidence, and the database enforces it.
- A rule-based graph builder whose output is always *unverified* and says which rule drew each relationship.
- **Claude AI Security Analyst** (optional): ten analysis types grounded in the assessment's own records. Every answer is validated: facts must cite findings and evidence, invented HTTP traffic and claims of exploitation are rejected, and hypotheses stay labelled *not verified*.

### 📄 ReportForge

- Nine report types (Executive, Technical VAPT, Web, API, Network, Mobile, Retest, Summary, Custom) with an editable section tree.
- Report-only wording per finding, evidence chosen per finding, and AI drafts that must be reviewed before *final*.
- Draft → review → final workflow, with an approval fingerprint that flags changes made after approval.
- **PDF, Word and Excel** export from one document model; issued files are kept with their SHA-256.

### 👥 Collaboration and operations

- Team management with one-time temporary passwords, per-assessment roles, finding ownership, due dates and bulk assignment.
- Comments with *notify*, in-app notifications, and an audit-log viewer with a formula-safe CSV export.
- **Two-step sign-in** (authenticator apps) with recovery codes and an optional workspace-wide policy.
- A demo workspace with clearly labelled sample data, read-only for everyone.

## 📸 Screenshots

<table>
  <tr>
    <td width="50%"><img src="docs/images/attack-graph.png" alt="Attack graph with potential attack paths"><br><sub><b>Attack graph</b> — potential paths ranked by their weakest step</sub></td>
    <td width="50%"><img src="docs/images/finding-risk.png" alt="Finding with official CVSS and contextual risk"><br><sub><b>Finding</b> — official CVSS next to VULNEX's contextual risk</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/images/ai-analyst.png" alt="AI analysis with cited facts and unverified hypotheses"><br><sub><b>AI Security Analyst</b> — cited facts, hypotheses marked unverified</sub></td>
    <td width="50%"><img src="docs/images/reportforge.png" alt="Report editor"><br><sub><b>ReportForge</b> — editable sections, review workflow, three formats</sub></td>
  </tr>
  <tr>
    <td colspan="2"><img src="docs/images/risk-intelligence.png" alt="Risk intelligence page"><br><sub><b>Risk intelligence</b> — business priority from explained factors; every missing input is listed</sub></td>
  </tr>
</table>

<sub>All screenshots show the built-in demo workspace (generated sample data).</sub>

## 🧭 Built to be honest

| Principle | What it means in VULNEX |
|---|---|
| Real numbers only | Dashboards and reports are computed from database rows. Sample data exists only in the labelled demo workspace. |
| Potential, not proven | Attack paths are *potential* and rated by their weakest step. Nothing claims an attack was carried out. |
| Official CVSS is kept | The official CVSS is stored as recorded and never changed. Contextual risk is a separate, explained number. |
| AI is advisory | AI cites the records it rests on, separates facts from hypotheses and never reaches the graph or a report without a person. |
| Evidence is preserved | Evidence is kept as captured. Masking is a display layer, and seeing the original is a permissioned, audited action. |
| Honest integrations | Every integration is labelled *File import*. Nothing is called live until it is. |
| Isolation | Assessment data is isolated per assessment and per workspace, down to composite foreign keys in the database. |

## 🚀 Quick start

### With Docker (local)

```bash
git clone <your-repository-url> vulnex && cd vulnex
cp .env.example .env                      # set POSTGRES_PASSWORD
docker compose up -d --build
docker compose exec backend python -m app.cli create-user \
  --email you@example.com --name "Your Name" --role administrator   # prompts for a password
docker compose exec backend python -m app.cli seed-demo             # optional sample data
```

Open <http://127.0.0.1:5173> and sign in. Ports bind to `127.0.0.1` only.

To use two-step sign-in, also run `docker compose run --rm --no-deps backend python -m app.cli generate-key`, put the output in `.env` as `DATA_ENCRYPTION_KEY`, and run `docker compose up -d` again.

### Without Docker

Requirements: Python 3.11+, Node.js 20.19+ or 22.12+.

```bash
# Backend
cd backend
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                                   # SQLite by default
alembic upgrade head
python -m app.cli bootstrap --name "Your Organization"
python -m app.cli create-user --email you@example.com --name "Your Name" --role administrator
python -m app.cli seed-demo                            # optional
uvicorn app.main:app --host 127.0.0.1 --port 8000

# Frontend (second terminal)
cd frontend
npm install
npm run dev                                            # http://127.0.0.1:5173
```

API documentation (development only): <http://127.0.0.1:8000/api/docs>.

There is no public sign-up. Administrators create accounts in **Team Management**; the first administrator is created with the CLI.

### In production

`docker-compose.prod.yml` runs PostgreSQL, the API (several workers in a read-only container without internet access) and nginx with TLS. The step-by-step guide — certificates, encryption key, first administrator, backups, upgrades and a hardening checklist — is in **[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)**.

```bash
cp deploy/.env.production.example .env && chmod 600 .env   # fill it in
# put fullchain.pem and privkey.pem in deploy/certs/
docker compose -f docker-compose.prod.yml up -d --build
```

The API refuses to start in production unless cookies are secure, the database is PostgreSQL, host names and the encryption key are set, and every allowed origin is https.

## 🏗️ Architecture

```mermaid
flowchart LR
    U([Browser]) -->|HTTPS| N[nginx<br/>TLS · CSP · rate limits]
    N -->|static files| SPA[React app]
    N -->|/api| API[FastAPI<br/>several workers]
    API --> DB[(PostgreSQL)]
    API --> FS[(Evidence and<br/>report files)]
    API -. optional .-> AI[Anthropic<br/>Claude API]
    API --- V[VulnIQ<br/>imports · dedup · risk · evidence]
    API --- G[AttackGraph AI<br/>paths · validation · AI analyst]
    API --- R[ReportForge<br/>PDF · DOCX · XLSX]
```

| Layer | Technology |
|---|---|
| Backend | FastAPI, SQLAlchemy 2, Alembic, Pydantic v2, PostgreSQL 16 (SQLite for development) |
| Graph and risk | NetworkX path engine with pruning and work budgets; versioned risk model |
| Reports | ReportLab, python-docx, openpyxl, Pillow |
| AI | Official Anthropic SDK, server-side only, forced structured output |
| Frontend | React 18, TypeScript, Vite, React Router 7, Tailwind CSS, Recharts, React Flow |
| Quality | pytest (SQLite and PostgreSQL), Vitest, Playwright, Ruff, ESLint, GitHub Actions |
| Deployment | Docker Compose, nginx (TLS 1.2/1.3), backup and restore scripts |

More in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): requirements, assumptions, schema, API, access model and design decisions.

## 🔐 Security

| Area | Controls |
|---|---|
| Accounts | Argon2id passwords, opaque server-side sessions (httpOnly, `SameSite=Strict`), idle and absolute timeouts, account lockout, one-time temporary passwords |
| Two-step sign-in | RFC 6238 codes, secrets encrypted at rest, single-use codes, hashed recovery codes, optional workspace policy |
| Abuse | Failed sign-ins throttled across all workers through the database; API and nginx rate limits |
| Web | CSRF tokens plus Origin checks, strict Content Security Policy, HSTS, trusted host names, body limits per route |
| Data | Assessment isolation in the database, credential masking, audited reveal, restricted evidence, formula-safe exports |
| Files | Upload allowlist checked by content, random storage names outside the web root, checksummed report files |
| Audit | Every change recorded with actor, address and masked details; the trail is read-only |
| Operations | Start-up guard against unsafe production settings, backups with checksum manifests, dependency audits in CI |

The full control matrix, threat model and residual risks are in [docs/SECURITY.md](docs/SECURITY.md). To report a vulnerability, see [SECURITY.md](SECURITY.md).

## ⚙️ Configuration

Settings come from environment variables (`backend/.env` locally, `.env` for Docker). The most important ones:

| Variable | Default | Purpose |
|---|---|---|
| `DATABASE_URL` | SQLite file | PostgreSQL in production |
| `ENVIRONMENT` | `development` | `production` turns on the start-up guard and turns off the API docs |
| `ALLOWED_HOSTS` | — | Public host names (required in production) |
| `CORS_ORIGINS` | local dev URLs | The exact https origin of the app in production |
| `SESSION_COOKIE_SECURE` | `false` | Must be `true` behind HTTPS |
| `DATA_ENCRYPTION_KEY` | — | Encrypts two-step secrets; create it with `python -m app.cli generate-key` |
| `ANTHROPIC_API_KEY` | — | Turns on the AI Security Analyst (server-side only) |
| `AI_INCLUDE_EVIDENCE` | `true` | `false` sends findings without evidence to the AI |
| `API_RATE_LIMIT_PER_MINUTE` | `600` | Requests per session per minute, per worker |
| `IMPORT_MAX_BYTES` | `0` (no limit) | Scanner files are streamed from disk, so a 150 MB+ Burp export imports in under a minute; set a cap only to bound disk use |
| `EVIDENCE_MAX_BYTES` | 100 MB | Largest evidence file (screenshots, PDFs, logs) |

Every setting, with its default and an explanation, is listed in [`backend/.env.example`](backend/.env.example).

### Command-line tools

```text
python -m app.cli bootstrap            create the workspace
python -m app.cli create-user          add a user (the first administrator)
python -m app.cli set-password         reset a password (--temporary)
python -m app.cli reset-mfa            turn off someone's two-step sign-in (lost phone)
python -m app.cli generate-key         make a DATA_ENCRYPTION_KEY
python -m app.cli rotate-key           re-encrypt secrets after a key change
python -m app.cli seed-demo            rebuild the demo workspace
python -m app.cli check-storage        verify evidence and report files (--verify-hashes)
python -m app.cli prune-files          remove unreferenced files (--dry-run)
python -m app.cli prune-notifications  delete old notifications (--days 180)
```

## 🧪 Testing

```bash
# Backend: lint, format, tests (SQLite)
cd backend && pip install -r requirements-dev.txt
ruff check . && ruff format --check . && pytest

# Backend against PostgreSQL (the database name must end in _test; its tables are dropped)
TEST_DATABASE_URL=postgresql+psycopg://user:pass@127.0.0.1:5432/vulnex_test pytest

# Frontend: lint, types, unit tests, build
cd frontend && npm run lint && npm run typecheck && npm test && npm run build

# Browser journeys (Playwright) on a fresh local stack
cd frontend
PYTHON=../backend/.venv/bin/python e2e/start-stack.sh
npx playwright install chromium
npm run e2e
```

CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs all of this on every push: both databases with migrations up, down and up again, dependency audits, the Playwright journeys, and checks of the production images and nginx configuration.

## 📁 Project structure

```text
vulnex/
├── backend/                 FastAPI application
│   ├── app/
│   │   ├── api/v1/          HTTP routes
│   │   ├── core/            settings, security, middleware, encryption
│   │   ├── models/          SQLAlchemy models
│   │   ├── schemas/         Pydantic contracts
│   │   └── services/        business logic: vulniq/, attackgraph/, risk/, ai/, evidence/, reportforge/
│   ├── alembic/             database migrations
│   └── tests/               pytest suite and sample import files
├── frontend/                React + TypeScript single-page app
│   ├── src/features/        one folder per module
│   └── e2e/                 Playwright journeys
├── deploy/                  nginx template, backup and restore scripts
├── docs/                    architecture, deployment, security, user guide
├── docker-compose.yml       local stack
└── docker-compose.prod.yml  production stack
```

## 📚 Documentation

| Document | Contents |
|---|---|
| [User guide](docs/USER_GUIDE.md) | Imports, deduplication, attack graph, AI, risk, evidence, reports, team, two-step sign-in |
| [Deployment](docs/DEPLOYMENT.md) | Production with TLS, backups and restore, upgrades, operations |
| [Security](docs/SECURITY.md) | Controls, threat model, residual risks |
| [Architecture](docs/ARCHITECTURE.md) | Design, schema, API, access model, decisions |
| [Roadmap](docs/ROADMAP.md) | The twelve build phases and their acceptance criteria |
| [Development status](DEVELOPMENT_STATUS.md) | What was built and verified in each phase, known limitations |
| [Changelog](CHANGELOG.md) | Release notes |

## 🗺️ Known limitations

VULNEX 1.0 deliberately leaves a few things out; the full list is in [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md).

- Integrations are **file imports** only: there are no live scanner, Jira or SIEM connections.
- Notifications are in-app only (no e-mail), so there is no self-service password reset.
- Two-step sign-in uses authenticator apps only (no passkeys or SSO yet).
- Reports and AI analyses run inside the request (no background queue).

## 🤝 Contributing

Contributions are welcome — read [CONTRIBUTING.md](CONTRIBUTING.md) first. Please never attach real client data to issues or pull requests.

## 📜 License

[MIT](LICENSE) © 2026 Atharva

<div align="center"><sub>Built for VAPT teams whose findings, attack paths and reports need to stand up to scrutiny.</sub></div>
