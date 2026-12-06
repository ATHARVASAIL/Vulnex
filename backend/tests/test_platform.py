"""App wiring: health, errors, headers, startup guards, migrations, workspaces, seeding."""

from __future__ import annotations

from pathlib import Path

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, func, inspect, select

from app.core.config import Settings
from app.core.db import Base
from app.core.errors import ValidationFailed
from app.main import UnsafeConfiguration, check_startup_safety
from app.models import Organization, Vulnerability
from app.models.enums import FindingSource, UserRole
from app.services.bootstrap import ensure_default_workspace
from app.services.dashboard import DashboardFilters, build_dashboard
from app.services.demo_seed import seed_demo_workspace
from tests.conftest import NOW

BACKEND = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------- health / http
def test_health(client):
    r = client.get("/api/v1/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"
    assert client.get("/api/v1/health/ready").json() == {"status": "ready"}


def test_security_headers_and_request_id(client):
    r = client.get("/api/v1/health", headers={"X-Request-ID": "abc12345-req"})
    assert r.headers["x-request-id"] == "abc12345-req"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["cache-control"] == "no-store"
    assert "default-src 'none'" in r.headers["content-security-policy"]


def test_malicious_request_id_is_replaced(client):
    r = client.get("/api/v1/health", headers={"X-Request-ID": "<script>x</script>"})
    assert "<" not in r.headers["x-request-id"]


def test_unhandled_error_keeps_security_headers_and_hides_details(db):
    """Regression: 500s were rendered outside the header middleware."""
    from fastapi.testclient import TestClient

    from app.core.db import get_db
    from app.main import create_app

    app = create_app()
    app.dependency_overrides[get_db] = lambda: db

    @app.get("/api/v1/_boom")
    def boom():
        raise RuntimeError("secret internal detail")

    with TestClient(app, raise_server_exceptions=False) as c:
        r = c.get("/api/v1/_boom")
    assert r.status_code == 500
    assert r.json()["error"]["code"] == "internal_error"
    assert "secret" not in r.text
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["cache-control"] == "no-store"
    assert r.json()["error"]["request_id"] == r.headers["x-request-id"]


def test_unknown_route_uses_error_shape(client):
    r = client.get("/api/v1/does-not-exist")
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "not_found"


def test_cors_allows_only_configured_origin(client):
    ok = client.options(
        "/api/v1/health",
        headers={"Origin": "http://localhost:5173", "Access-Control-Request-Method": "GET"},
    )
    assert ok.headers.get("access-control-allow-origin") == "http://localhost:5173"
    bad = client.options(
        "/api/v1/health",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET"},
    )
    assert "access-control-allow-origin" not in bad.headers


# -------------------------------------------------------------- startup guards
def test_production_requires_secure_cookies():
    with pytest.raises(UnsafeConfiguration, match="SESSION_COOKIE_SECURE"):
        check_startup_safety(Settings(environment="production"))
    # Since Phase 12 secure cookies alone aren't enough (PostgreSQL, ALLOWED_HOSTS,
    # https origins and DATA_ENCRYPTION_KEY too): see test_hardening.py.
    with pytest.raises(UnsafeConfiguration, match="PostgreSQL"):
        check_startup_safety(Settings(environment="production", session_cookie_secure=True))


def test_wildcard_cors_refused():
    with pytest.raises(UnsafeConfiguration):
        check_startup_safety(Settings(cors_origins="*"))


def test_cors_parsing():
    assert Settings(cors_origins="https://a.test, https://b.test").cors_origin_list == [
        "https://a.test",
        "https://b.test",
    ]
    assert Settings(cors_origins='["https://a.test"]').cors_origin_list == ["https://a.test"]


# ------------------------------------------------------------------ migrations
@pytest.mark.filterwarnings("ignore:Skipped unsupported reflection of expression-based index")
@pytest.mark.filterwarnings(
    "ignore:autogenerate skipping metadata-specified expression-based index"
)
def test_migrations_upgrade_match_models_and_downgrade(tmp_path):
    url = f"sqlite:///{tmp_path / 'm.db'}"
    cfg = Config(str(BACKEND / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND / "alembic"))
    cfg.set_main_option("sqlalchemy.url", url)
    cfg.attributes["skip_logging"] = True
    command.upgrade(cfg, "head")
    engine = create_engine(url)
    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
    assert diff == [], diff
    assert set(inspect(engine).get_table_names()) >= set(Base.metadata.tables)
    # Expression indexes are invisible to compare_metadata; check this one directly.
    with engine.connect() as conn:
        ddl = conn.exec_driver_sql(
            "SELECT sql FROM sqlite_master WHERE name = 'uq_assessments_org_lower_name'"
        ).scalar()
    assert ddl and "lower(name)" in ddl and "UNIQUE" in ddl.upper()
    command.downgrade(cfg, "base")
    assert set(inspect(engine).get_table_names()) <= {"alembic_version"}
    engine.dispose()


# ---------------------------------------------------------- workspaces & seed
def test_workspaces_endpoint_lists_own_and_demo_only(as_user, db, f):
    f.org("Zulu", is_demo=True)
    real = f.org("Acme")
    f.org("Someone Else")
    f.assessment(real)
    client = as_user(f.user(real, role=UserRole.ADMINISTRATOR))
    body = client.get("/api/v1/workspaces").json()
    assert [(w["name"], w["is_demo"]) for w in body] == [("Acme", False), ("Zulu", True)]
    assert body[0]["assessment_count"] == 1


def test_assessment_options_endpoint(as_user, f):
    org = f.org()
    f.assessment(org, "B second")
    f.assessment(org, "A first")
    other = f.org()
    f.assessment(other, "Other workspace")
    client = as_user(f.user(org, role=UserRole.SECURITY_MANAGER))
    names = [a["name"] for a in client.get(f"/api/v1/workspaces/{org.id}/assessments").json()]
    assert names == ["A first", "B second"]
    assert client.get(f"/api/v1/workspaces/{other.id}/assessments").status_code == 404
    assert (
        client.get(
            "/api/v1/workspaces/00000000-0000-0000-0000-000000000000/assessments"
        ).status_code
        == 404
    )


def test_seed_refuses_non_demo_workspace(db, f):
    real = f.org("Real Client")
    with pytest.raises(ValidationFailed):
        seed_demo_workspace(db, target=real, now=NOW)
    assert db.scalar(select(func.count()).select_from(Vulnerability)) == 0


def test_seed_is_flagged_idempotent_and_drives_dashboard(db):
    org = seed_demo_workspace(db, now=NOW)
    first = db.scalar(select(func.count()).select_from(Vulnerability))
    seed_demo_workspace(db, now=NOW)
    assert db.scalar(select(func.count()).select_from(Vulnerability)) == first > 0
    sources = set(db.scalars(select(Vulnerability.source)))
    assert sources == {FindingSource.DEMO}
    out = build_dashboard(db, org.id, DashboardFilters(), now=NOW)
    assert out.workspace.is_demo is True
    assert out.totals.vulnerabilities == first
    assert out.attack_paths.total == 3
    assert out.attack_paths.by_status["ai_suggested"] == 1
    assert out.recent_activity


def test_seed_never_dates_anything_in_the_future(db):
    from app.models import AuditLog

    seed_demo_workspace(db, now=NOW)
    latest_seen = db.scalar(select(func.max(Vulnerability.first_seen_at)))
    latest_log = db.scalar(select(func.max(AuditLog.created_at)))
    for ts in (latest_seen, latest_log):
        assert ts.replace(tzinfo=None) <= NOW.replace(tzinfo=None)


def test_seed_leaves_real_workspace_untouched(db, f):
    real = f.org("Client")
    a = f.assessment(real)
    f.vuln(a)
    seed_demo_workspace(db, now=NOW)
    out = build_dashboard(db, real.id, DashboardFilters(), now=NOW)
    assert out.totals.vulnerabilities == 1


def test_bootstrap_creates_one_real_workspace(db):
    a = ensure_default_workspace(db, "Acme Security")
    b = ensure_default_workspace(db, "Something Else")
    assert a.id == b.id and a.is_demo is False and a.slug == "acme-security"
    assert db.scalar(select(func.count()).select_from(Organization)) == 1
