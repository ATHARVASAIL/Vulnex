## What and why

<!-- What does this change, and what problem does it solve? -->

## Checklist

- [ ] Tests added or updated (a bug fix has a regression test that fails without it)
- [ ] `ruff check`, `ruff format --check` and `pytest` pass in `backend/`
- [ ] `npm run lint`, `npm run typecheck`, `npm test` and `npm run build` pass in `frontend/`
- [ ] Schema changes come with a migration (with a downgrade) and `alembic check` is clean
- [ ] Rights and cross-workspace isolation covered for new routes
- [ ] Docs updated (`README.md`, `docs/`) where behaviour or settings changed
- [ ] No real client data, secrets or `.env` files included
