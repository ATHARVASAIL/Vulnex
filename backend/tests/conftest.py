"""Shared fixtures: an isolated in-memory SQLite DB per test and small factories."""

from __future__ import annotations

import os
import tempfile
import uuid
from collections.abc import Iterator
from datetime import UTC, date, datetime

os.environ.setdefault("ENVIRONMENT", "test")
os.environ.setdefault("DATABASE_URL", "sqlite://")
# Evidence files go to a throw-away folder, never into the source tree.
os.environ.setdefault("EVIDENCE_STORAGE_DIR", tempfile.mkdtemp(prefix="vulnex-evidence-tests-"))
os.environ.setdefault("REPORT_STORAGE_DIR", tempfile.mkdtemp(prefix="vulnex-report-tests-"))

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401
from app.core.db import Base, get_db
from app.core.security import hash_password
from app.main import create_app
from app.models import (
    Assessment,
    AssessmentMember,
    Asset,
    AttackGraphNode,
    AttackGraphRelationship,
    AuditLog,
    Evidence,
    Organization,
    RelationshipEvidence,
    User,
    Vulnerability,
)
from app.models.enums import (
    AssessmentType,
    AssetType,
    EvidenceType,
    FindingStatus,
    GraphNodeType,
    GraphRelationshipType,
    MemberRole,
    RelationshipOrigin,
    Severity,
    UserRole,
    ValidationStatus,
)

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
PASSWORD = "correct-horse-battery-staple"
_PASSWORD_HASH = hash_password(PASSWORD)  # hash once; Argon2 is slow on purpose


@pytest.fixture()
def db() -> Iterator[Session]:
    """SQLite in memory by default. Set TEST_DATABASE_URL to a disposable
    PostgreSQL database to run the same suite against Postgres."""
    from sqlalchemy import create_engine

    pg_url = os.environ.get("TEST_DATABASE_URL")
    if pg_url:
        # This fixture DROPS ALL TABLES. Refuse anything that isn't
        # unmistakably a throwaway test database.
        from sqlalchemy.engine import make_url

        db_name = make_url(pg_url).database or ""
        if not db_name.endswith("_test"):
            raise RuntimeError(
                f"TEST_DATABASE_URL database '{db_name}' must end with '_test' "
                "(the test suite drops every table)."
            )
        engine = create_engine(pg_url)
        Base.metadata.drop_all(engine)
    else:
        engine = create_engine(
            "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
        )

        @event.listens_for(engine, "connect")
        def _fk(dbapi_conn, _):
            dbapi_conn.execute("PRAGMA foreign_keys=ON")

    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)()
    try:
        yield session
    finally:
        session.rollback()
        session.close()
        if pg_url:
            Base.metadata.drop_all(engine)
        engine.dispose()


@pytest.fixture()
def app(db: Session):
    application = create_app()
    application.dependency_overrides[get_db] = lambda: db
    return application


@pytest.fixture()
def own_sessions(app, db: Session):
    """Each request gets its own database session, as in production. Needed by
    tests that send requests from several threads at once: SQLAlchemy sessions
    must not be shared between threads (the shared `db` session is fine for
    everything sequential)."""

    def _per_request() -> Iterator[Session]:
        s = Session(bind=db.get_bind(), autoflush=False, expire_on_commit=False)
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = _per_request
    yield
    app.dependency_overrides[get_db] = lambda: db


@pytest.fixture()
def client(app) -> Iterator[TestClient]:
    with TestClient(app) as c:
        yield c


@pytest.fixture()
def make_client(app):
    """Factory for independent clients (separate cookie jars) on one app."""
    clients: list[TestClient] = []

    def _make() -> TestClient:
        c = TestClient(app)
        clients.append(c)
        return c

    yield _make
    for c in clients:
        c.close()


def login_as(client: TestClient, user: User, password: str = PASSWORD) -> TestClient:
    r = client.post("/api/v1/auth/login", json={"email": user.email, "password": password})
    assert r.status_code == 200, r.text
    client.headers["X-CSRF-Token"] = client.cookies["vulnex_csrf"]
    return client


@pytest.fixture()
def as_user(make_client):
    """as_user(user) -> a logged-in client for that user."""
    return lambda user, password=PASSWORD: login_as(make_client(), user, password)


# --------------------------------------------------------------------------- factories
class F:
    """Tiny factory helpers; every call flushes so IDs are available."""

    def __init__(self, db: Session) -> None:
        self.db = db
        self._n = 0

    def _next(self) -> int:
        self._n += 1
        return self._n

    def org(self, name: str = "Acme", is_demo: bool = False) -> Organization:
        o = Organization(name=name, slug=f"{name.lower()}-{self._next()}", is_demo=is_demo)
        self.db.add(o)
        self.db.flush()
        return o

    def user(
        self,
        org: Organization,
        name: str = "Tess Tester",
        role: UserRole = UserRole.SECURITY_ANALYST,
        *,
        password: bool = True,
        active: bool = True,
    ) -> User:
        u = User(
            organization_id=org.id,
            email=f"u{self._next()}@example.test",
            full_name=name,
            role=role,
            password_hash=_PASSWORD_HASH if password else None,
            is_active=active,
        )
        self.db.add(u)
        self.db.flush()
        return u

    def member(self, a: Assessment, u: User, role: MemberRole = MemberRole.TESTER):
        m = AssessmentMember(assessment_id=a.id, user_id=u.id, role=role)
        self.db.add(m)
        self.db.flush()
        return m

    def assessment(self, org: Organization, name: str | None = None, **kw) -> Assessment:
        a = Assessment(
            organization_id=org.id,
            name=name or f"Assessment {self._next()}",
            client_name=kw.pop("client_name", "Client"),
            assessment_type=kw.pop("assessment_type", AssessmentType.WEB_APPLICATION),
            **kw,
        )
        self.db.add(a)
        self.db.flush()
        return a

    def asset(self, a: Assessment, name: str = "app.example.test", **kw) -> Asset:
        x = Asset(
            assessment_id=a.id,
            name=name,
            asset_type=kw.pop("asset_type", AssetType.WEB_APPLICATION),
            natural_key=kw.pop("natural_key", f"{name}-{self._next()}"),
            **kw,
        )
        self.db.add(x)
        self.db.flush()
        return x

    def vuln(
        self,
        a: Assessment,
        severity: Severity = Severity.HIGH,
        *,
        seen: datetime = NOW,
        **kw,
    ) -> Vulnerability:
        n = self._next()
        v = Vulnerability(
            assessment_id=a.id,
            finding_ref=kw.pop("finding_ref", f"VX-{n:04d}"),
            title=kw.pop("title", f"Finding {n}"),
            severity=severity,
            status=kw.pop("status", FindingStatus.OPEN),
            first_seen_at=seen,
            last_seen_at=seen,
            **kw,
        )
        self.db.add(v)
        self.db.flush()
        return v

    def evidence(self, a: Assessment, title: str = "Request and response", **kw) -> Evidence:
        e = Evidence(
            assessment_id=a.id,
            evidence_type=kw.pop("evidence_type", EvidenceType.HTTP_REQUEST),
            title=title,
            content_text=kw.pop("content_text", "GET / HTTP/1.1\nHost: app.example.test"),
            **kw,
        )
        self.db.add(e)
        self.db.flush()
        return e

    def link(self, rel, evidence) -> RelationshipEvidence:
        x = RelationshipEvidence(
            assessment_id=rel.assessment_id, relationship_id=rel.id, evidence_id=evidence.id
        )
        self.db.add(x)
        self.db.flush()
        return x

    def node(self, a: Assessment, label: str, node_type=GraphNodeType.ASSET, **kw):
        n = AttackGraphNode(assessment_id=a.id, node_type=node_type, label=label, **kw)
        self.db.add(n)
        self.db.flush()
        return n

    def rel(self, a: Assessment, s, t, status=ValidationStatus.ANALYST_VALIDATED, **kw):
        origin = kw.pop("origin", RelationshipOrigin.ANALYST)
        if status in (ValidationStatus.ANALYST_VALIDATED, ValidationStatus.EVIDENCE_CONFIRMED):
            kw.setdefault("validated_at", datetime.now(UTC))
        r = AttackGraphRelationship(
            assessment_id=a.id,
            source_node_id=s.id,
            target_node_id=t.id,
            relationship_type=kw.pop("relationship_type", GraphRelationshipType.LEADS_TO),
            explanation=kw.pop("explanation", "test"),
            validation_status=status,
            origin=origin,
            **kw,
        )
        self.db.add(r)
        self.db.flush()
        return r

    def log(self, org: Organization, a: Assessment | None, summary: str, at: datetime = NOW):
        entry = AuditLog(
            organization_id=org.id,
            assessment_id=a.id if a else None,
            action="test.event",
            entity_type="test",
            summary=summary,
            created_at=at,
        )
        self.db.add(entry)
        self.db.flush()
        return entry


@pytest.fixture()
def f(db: Session) -> F:
    return F(db)


def d(s: str) -> date:
    return date.fromisoformat(s)


def uid() -> uuid.UUID:
    return uuid.uuid4()
