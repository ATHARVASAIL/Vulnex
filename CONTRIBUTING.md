# Contributing to VULNEX

Thanks for helping. VULNEX is used with real client data, so changes are held to a few firm rules.

## Ground rules

- **Authorized testing only.** VULNEX imports results; it never scans, discovers or exploits. Contributions that add live scanning, exploitation or unauthorized discovery won't be accepted.
- **No fake data or claims.** Numbers come from database rows; sample data lives only in the demo workspace. An integration is called *live* only if it really is.
- **Honesty about attack paths and AI.** Paths are *potential* and rated by their weakest step; AI output is advisory, cites its sources and never becomes a confirmed fact without a person.
- **Official CVSS is never modified.** Contextual risk is a separate, explained score.
- **Isolation.** Every query touching assessment data is scoped to what the caller may see; cross-workspace access returns 404.

## Development setup

```bash
# Backend (Python 3.11+)
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env
alembic upgrade head
python -m app.cli bootstrap --name "Dev"
python -m app.cli create-user --email you@example.com --name "You" --role administrator
python -m app.cli seed-demo
uvicorn app.main:app --reload

# Frontend (Node 20.19+ / 22.12+)
cd frontend
npm install
npm run dev
```

## Before you open a pull request

```bash
cd backend && ruff check . && ruff format --check . && pytest
cd frontend && npm run lint && npm run typecheck && npm test && npm run build
```

- Add tests: a bug fix comes with a regression test that fails without it; a new API route comes with rights and cross-workspace tests.
- Schema changes need an Alembic migration with a working downgrade; `alembic check` must stay clean.
- Run the PostgreSQL suite for anything touching locks or concurrency: `TEST_DATABASE_URL=postgresql+psycopg://…/vulnex_test pytest` (the database name must end in `_test`; the suite drops its tables).
- Browser journeys: `PYTHON=… e2e/start-stack.sh && npm run e2e` in `frontend/`.
- Update `README.md` or `docs/` when behaviour, settings or the API change.

## Reporting bugs and ideas

Use the issue templates. Security problems go through private reporting, see [SECURITY.md](SECURITY.md). Never attach real client data, evidence or reports to an issue.
