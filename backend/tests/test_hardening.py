"""Phase 12: rate limits (shared sign-in throttle, general API limit) and
production configuration guards."""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.api.deps import get_db
from app.core.apilimit import WindowCounter
from app.core.config import Settings
from app.main import UnsafeConfiguration, check_startup_safety, create_app
from app.models import RateCounter
from app.models.enums import UserRole
from app.services.throttle import DbThrottle
from tests.conftest import PASSWORD, login_as

API = "/api/v1"


# ----------------------------------------------------------- window counter
def test_window_counter_allows_the_limit_then_says_how_long_to_wait():
    c = WindowCounter(3, 60)
    assert [c.hit("k", now=10.0) for _ in range(3)] == [0, 0, 0]
    wait = c.hit("k", now=10.0)
    assert 1 <= wait <= 50  # until the next window starts at 60
    assert c.hit("other", now=10.0) == 0  # keys are independent


def test_window_counter_weighs_the_previous_window():
    c = WindowCounter(10, 60)
    for _ in range(10):
        assert c.hit("k", now=59.0) == 0
    # One second into the next window the previous 10 weigh 9.8: one more fits.
    assert c.hit("k", now=61.0) == 0
    assert c.hit("k", now=61.0) > 0
    # Half-way through, they weigh 5 (plus the 1 counted): four more fit.
    assert [c.hit("k", now=90.0) for _ in range(4)] == [0] * 4
    assert c.hit("k", now=90.0) > 0
    # Two windows later the old hits are gone.
    assert c.hit("k", now=200.0) == 0


def test_window_counter_memory_is_bounded():
    c = WindowCounter(5, 60, max_keys=1000)
    for i in range(5000):
        c.hit(f"ip:{i}", now=1.0)
    assert len(c._data) <= 1000


# ------------------------------------------------------------- API middleware
@pytest.fixture()
def limited(db, monkeypatch):
    monkeypatch.setenv("API_RATE_LIMIT_PER_MINUTE", "5")
    monkeypatch.setenv("API_RATE_LIMIT_ANONYMOUS_PER_MINUTE", "3")
    from app.core.config import get_settings

    get_settings.cache_clear()
    application = create_app()
    application.dependency_overrides[get_db] = lambda: db
    yield application
    get_settings.cache_clear()


def test_api_requests_over_the_limit_get_429_with_retry_after(limited, f, db):
    org = f.org("Acme")
    tom = f.user(org, "Tom Tester", UserRole.SECURITY_ANALYST)
    eve = f.user(org, "Eve Else", UserRole.SECURITY_ANALYST)
    db.commit()
    # Anonymous: per IP (signing in itself counts as an anonymous request).
    anon = TestClient(limited)
    codes = [anon.get(f"{API}/auth/me").status_code for _ in range(4)]
    assert codes == [401, 401, 401, 429]
    r = anon.get(f"{API}/auth/me")
    assert r.status_code == 429 and int(r.headers["retry-after"]) >= 1
    assert r.json()["error"]["code"] == "rate_limited"
    assert r.headers["x-request-id"] and r.headers["x-content-type-options"] == "nosniff"
    # Health checks are never limited (load balancers poll them).
    assert all(anon.get(f"{API}/health").status_code == 200 for _ in range(10))
    # Per session: Tom's five requests, then 429; Eve has her own budget.
    limited_tom = TestClient(limited, client=("10.0.0.7", 5000))
    login_as(limited_tom, tom, PASSWORD)  # an anonymous request from another IP
    tom_codes = [limited_tom.get(f"{API}/auth/me").status_code for _ in range(6)]
    assert tom_codes == [200] * 5 + [429]
    other = TestClient(limited, client=("10.0.0.8", 5000))
    login_as(other, eve, PASSWORD)
    assert other.get(f"{API}/auth/me").status_code == 200


def test_the_api_limit_can_be_turned_off(db, monkeypatch):
    monkeypatch.setenv("API_RATE_LIMIT_ANONYMOUS_PER_MINUTE", "0")
    from app.core.config import get_settings

    get_settings.cache_clear()
    try:
        application = create_app()
        application.dependency_overrides[get_db] = lambda: db
        c = TestClient(application)
        assert {c.get(f"{API}/auth/me").status_code for _ in range(200)} == {401}
    finally:
        get_settings.cache_clear()


# ------------------------------------------------------- shared sign-in limit
def test_the_sign_in_throttle_is_shared_between_workers(db):
    """Two throttles (two worker processes) on one database count together."""
    worker_a, worker_b = DbThrottle(4, 300), DbThrottle(4, 300)
    t = 1_000_000.0
    for i in range(4):
        (worker_a if i % 2 else worker_b).hit(db, "login:ip:10.1.1.1", now=t)
    db.commit()
    assert worker_a.blocked(db, "login:ip:10.1.1.1", now=t + 1)
    assert worker_b.blocked(db, "login:ip:10.1.1.1", now=t + 1)
    assert 1 <= worker_b.retry_after(db, "login:ip:10.1.1.1", now=t + 1) <= 600
    assert not worker_a.blocked(db, "login:ip:10.9.9.9", now=t + 1)
    # The failures fade with the sliding window and are gone after two windows.
    assert not worker_a.blocked(db, "login:ip:10.1.1.1", now=t + 900)
    rows = db.scalars(select(RateCounter)).all()
    assert len(rows) == 1 and rows[0].count == 4


def test_sign_in_failures_from_one_ip_are_limited_across_app_instances(f, db):
    """End to end: failures sent to two app instances (two workers) add up."""
    org = f.org("Acme")
    f.user(org, "Tom Tester", UserRole.SECURITY_ANALYST)
    db.commit()
    apps = []
    for _ in range(2):
        a = create_app()
        a.dependency_overrides[get_db] = lambda: db
        a.state.login_limiter.limit = 4
        apps.append(TestClient(a))
    codes = [
        apps[i % 2]
        .post(f"{API}/auth/login", json={"email": "nobody@x.test", "password": "wrong guess"})
        .status_code
        for i in range(5)
    ]
    assert codes == [401, 401, 401, 401, 429]


# ------------------------------------------------------- production guards
def _prod(**over) -> Settings:
    base = dict(
        environment="production",
        session_cookie_secure=True,
        database_url="postgresql+psycopg://u:p@db:5432/vulnex",
        cors_origins="https://vulnex.example.com",
        allowed_hosts="vulnex.example.com",
        data_encryption_key="9zbH7yTqk3Jx0f8m5n2vQeW4rT6uY1iO3pA5sD7fG9h=",
    )
    base.update(over)
    return Settings(_env_file=None, **base)


def test_production_refuses_unsafe_settings():
    check_startup_safety(_prod())  # the safe baseline starts
    with pytest.raises(UnsafeConfiguration, match="SESSION_COOKIE_SECURE"):
        check_startup_safety(_prod(session_cookie_secure=False))
    with pytest.raises(UnsafeConfiguration, match="PostgreSQL"):
        check_startup_safety(_prod(database_url="sqlite:///./data/vulnex.db"))
    with pytest.raises(UnsafeConfiguration, match="ALLOWED_HOSTS"):
        check_startup_safety(_prod(allowed_hosts=""))
    with pytest.raises(UnsafeConfiguration, match="ALLOWED_HOSTS"):
        check_startup_safety(_prod(allowed_hosts="*"))
    with pytest.raises(UnsafeConfiguration, match="https"):
        check_startup_safety(_prod(cors_origins="http://vulnex.example.com"))
    with pytest.raises(UnsafeConfiguration, match="DATA_ENCRYPTION_KEY"):
        check_startup_safety(_prod(data_encryption_key=""))
    with pytest.raises(UnsafeConfiguration, match="not a valid key"):
        check_startup_safety(_prod(data_encryption_key="not-a-key"))
    with pytest.raises(UnsafeConfiguration, match="\\*"):
        check_startup_safety(_prod(environment="development", cors_origins="*"))


def test_unknown_host_headers_are_refused_when_hosts_are_set(db, monkeypatch):
    monkeypatch.setenv("ALLOWED_HOSTS", "vulnex.example.com")
    from app.core.config import get_settings

    get_settings.cache_clear()
    try:
        application = create_app()
        application.dependency_overrides[get_db] = lambda: db
        good = TestClient(application, base_url="https://vulnex.example.com")
        assert good.get(f"{API}/health").status_code == 200
        bad = TestClient(application, base_url="https://evil.example.net")
        assert bad.get(f"{API}/health").status_code == 400
    finally:
        get_settings.cache_clear()


# ------------------------------------------------------------- storage check
def test_check_storage_finds_missing_and_altered_files(as_user, f, db, capsys):
    """After a restore, `check-storage` proves every referenced file is there and
    unchanged (exit 1 otherwise)."""
    from app.cli import _check_storage
    from app.models import Evidence
    from app.models.enums import MemberRole
    from app.services.evidence.storage import get_storage
    from tests.test_evidence import upload

    org = f.org("Acme")
    tom = f.user(org, "Tom Tester", UserRole.SECURITY_ANALYST)
    a = f.assessment(org, "Portal")
    f.member(a, tom, MemberRole.TESTER)
    db.commit()
    c = as_user(tom)
    ids = [
        upload(c, a, title=f"Request {i}", data=f"GET /{i} HTTP/1.1\n".encode()).json()["id"]
        for i in range(2)
    ]
    assert _check_storage(db, verify=True) == 0
    storage = get_storage()
    first, second = (db.get(Evidence, uuid.UUID(i)) for i in ids)
    path = storage._path(first.storage_key)
    path.write_bytes(path.read_bytes() + b"tampered")
    storage.delete(second.storage_key)
    assert _check_storage(db, verify=False) == 1  # the missing file, without reading any
    assert _check_storage(db, verify=True) == 1
    out = capsys.readouterr().out
    assert f"MISSING evidence file {second.storage_key}" in out
    assert f"CHANGED evidence file {first.storage_key}" in out
