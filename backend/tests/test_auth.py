"""Authentication, sessions, CSRF and request hygiene."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select

from app.core.security import token_digest
from app.models import AuditLog, User, UserSession
from app.models.enums import UserRole
from tests.conftest import PASSWORD, login_as

LOGIN = "/api/v1/auth/login"
GENERIC = "Invalid email or password, or the account is temporarily locked."


@pytest.fixture()
def org(f):
    return f.org("Acme")


@pytest.fixture()
def admin(f, org):
    return f.user(org, "Ana Admin", UserRole.ADMINISTRATOR)


def _audit(db, action):
    return db.scalar(select(func.count()).select_from(AuditLog).where(AuditLog.action == action))


# ------------------------------------------------------------------- login
def test_login_sets_hardened_cookies_and_returns_identity(client, admin, db):
    r = client.post(LOGIN, json={"email": admin.email.upper(), "password": PASSWORD})
    assert r.status_code == 200
    body = r.json()
    assert body["user"]["email"] == admin.email
    assert body["permissions"]["manage_users"] is True
    cookies = {c.split("=")[0]: c.lower() for c in r.headers.get_list("set-cookie")}
    assert "httponly" in cookies["vulnex_session"]
    assert "samesite=strict" in cookies["vulnex_session"]
    assert "httponly" not in cookies["vulnex_csrf"]  # SPA must read it
    # Only a digest is stored server-side.
    raw = client.cookies["vulnex_session"]
    stored = db.scalar(select(UserSession.token_hash))
    assert stored == token_digest(raw) and stored != raw
    assert _audit(db, "auth.login") == 1


def test_wrong_password_and_unknown_email_look_identical(client, admin):
    a = client.post(LOGIN, json={"email": admin.email, "password": "wrong-password-123"})
    b = client.post(LOGIN, json={"email": "nobody@example.test", "password": "wrong-password-123"})
    assert a.status_code == b.status_code == 401
    assert a.json()["error"]["message"] == b.json()["error"]["message"] == GENERIC


def test_lockout_after_repeated_failures(client, admin, db):
    for _ in range(5):
        client.post(LOGIN, json={"email": admin.email, "password": "wrong-password-123"})
    db.refresh(admin)
    assert admin.locked_until is not None
    r = client.post(LOGIN, json={"email": admin.email, "password": PASSWORD})
    assert r.status_code == 401  # correct password is refused while locked
    assert _audit(db, "auth.login_failed") == 5
    assert _audit(db, "auth.login_blocked") == 1
    admin.locked_until = datetime.now(UTC) - timedelta(seconds=1)
    db.flush()
    assert client.post(LOGIN, json={"email": admin.email, "password": PASSWORD}).status_code == 200


def test_inactive_and_passwordless_users_cannot_sign_in(client, f, org):
    inactive = f.user(org, active=False)
    no_pw = f.user(org, password=False)
    for u in (inactive, no_pw):
        assert client.post(LOGIN, json={"email": u.email, "password": PASSWORD}).status_code == 401


def test_ip_rate_limit(client, app, admin):
    app.state.login_limiter.limit = 3
    for _ in range(3):
        client.post(LOGIN, json={"email": admin.email, "password": "wrong-password-123"})
    r = client.post(LOGIN, json={"email": admin.email, "password": PASSWORD})
    assert r.status_code == 429
    assert int(r.headers["retry-after"]) > 0


@pytest.mark.parametrize(
    "body",
    [
        {"email": "not-an-email", "password": "x"},
        {"email": "a@b.co", "password": "x" * 129},
        {"email": "a@b.co", "password": "x", "role": "administrator"},
        {},
    ],
)
def test_login_input_validation(client, body):
    assert client.post(LOGIN, json=body).status_code == 422


# ---------------------------------------------------------------- sessions
def test_logout_revokes_server_side(make_client, admin):
    c = login_as(make_client(), admin)
    stolen = c.cookies["vulnex_session"]
    assert c.post("/api/v1/auth/logout").status_code == 204
    replay = make_client()
    replay.cookies.set("vulnex_session", stolen)
    assert replay.get("/api/v1/auth/me").status_code == 401


@pytest.mark.parametrize("field", ["idle", "absolute", "revoked"])
def test_expired_or_revoked_sessions_are_rejected(make_client, admin, db, field):
    c = login_as(make_client(), admin)
    s = db.scalar(select(UserSession))
    past = datetime.now(UTC) - timedelta(days=1)
    if field == "idle":
        s.last_seen_at = past
    elif field == "absolute":
        s.expires_at = past
    else:
        s.revoked_at = past
    db.flush()
    assert c.get("/api/v1/auth/me").status_code == 401


def test_deactivating_user_ends_their_sessions(make_client, f, org, admin, db):
    victim = f.user(org)
    vc = login_as(make_client(), victim)
    ac = login_as(make_client(), admin)
    assert ac.patch(f"/api/v1/users/{victim.id}", json={"is_active": False}).status_code == 200
    assert vc.get("/api/v1/auth/me").status_code == 401


def test_sessions_list_and_revoke_others(make_client, admin):
    first = login_as(make_client(), admin)
    second = login_as(make_client(), admin)
    listed = second.get("/api/v1/auth/sessions").json()
    assert len(listed) == 2 and sum(s["current"] for s in listed) == 1
    assert second.post("/api/v1/auth/sessions/revoke-others").status_code == 204
    assert first.get("/api/v1/auth/me").status_code == 401
    assert second.get("/api/v1/auth/me").status_code == 200


# --------------------------------------------------------------- passwords
def test_change_password_flow(make_client, admin, db):
    other = login_as(make_client(), admin)
    c = login_as(make_client(), admin)
    url = "/api/v1/auth/change-password"
    bad = c.post(url, json={"current_password": "nope-nope-nope", "new_password": "x" * 20})
    assert (
        bad.status_code == 422
        and bad.json()["error"]["details"][0]["loc"][-1] == "current_password"
    )
    weak = c.post(url, json={"current_password": PASSWORD, "new_password": "short"})
    assert weak.status_code == 422
    new = "a much better passphrase 42"
    assert c.post(url, json={"current_password": PASSWORD, "new_password": new}).status_code == 204
    assert c.get("/api/v1/auth/me").status_code == 200  # current session kept
    assert other.get("/api/v1/auth/me").status_code == 401  # others revoked
    db.refresh(admin)
    assert admin.password_hash.startswith("$argon2id$")
    assert _audit(db, "auth.password_changed") == 1


def test_password_policy_rejects_email_and_repetition(as_user, admin):
    c = as_user(admin)
    for pw in ["newperson-is-my-password", "aaaaaaaaaaaaaaaa", " leading space pw"]:
        r = c.post(
            "/api/v1/users",
            json={
                "email": "newperson@example.test",
                "full_name": "N",
                "role": "viewer",
                "password": pw,
            },
        )
        assert r.status_code == 422, pw


# -------------------------------------------------------------- CSRF/hygiene
def test_writes_require_matching_csrf_token(make_client, admin, f, org):
    c = login_as(make_client(), admin)
    body = {"name": "X", "client_name": "Y", "assessment_type": "api"}
    good = c.headers.pop("X-CSRF-Token")
    assert c.post("/api/v1/assessments", json=body).json()["error"]["code"] == "csrf_failed"
    other = login_as(make_client(), f.user(org, role=UserRole.ADMINISTRATOR))
    c.headers["X-CSRF-Token"] = other.headers["X-CSRF-Token"]  # another session's token
    assert c.post("/api/v1/assessments", json=body).status_code == 403
    c.headers["X-CSRF-Token"] = good
    assert c.post("/api/v1/assessments", json=body).status_code == 201
    assert c.get("/api/v1/assessments").status_code == 200  # reads need no token


def test_cross_origin_writes_rejected_even_for_login(client, admin):
    r = client.post(
        LOGIN,
        json={"email": admin.email, "password": PASSWORD},
        headers={"Origin": "https://evil.example"},
    )
    assert r.status_code == 403
    ok = client.post(
        LOGIN,
        json={"email": admin.email, "password": PASSWORD},
        headers={"Origin": "http://localhost:5173"},
    )
    assert ok.status_code == 200
    same = client.post(
        "/api/v1/auth/logout",
        headers={"Origin": "http://testserver", "X-CSRF-Token": client.cookies["vulnex_csrf"]},
    )
    assert same.status_code == 204


def test_non_json_bodies_rejected(client, admin):
    r = client.post(
        LOGIN,
        content=f"email={admin.email}&password={PASSWORD}",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert r.status_code == 415


def test_oversized_body_rejected(client):
    r = client.post(LOGIN, content="x" * 1_000_001, headers={"Content-Type": "application/json"})
    assert r.status_code == 413


# ------------------------------------------------- every route needs a session
# The second sign-in step is public too: it carries its own single-use challenge.
PUBLIC = {
    ("GET", "/api/v1/health"),
    ("GET", "/api/v1/health/ready"),
    ("POST", LOGIN),
    ("POST", "/api/v1/auth/login/mfa"),
}


def _routes(app):
    # The OpenAPI document is the published API surface; walk all of it.
    for path, ops in app.openapi()["paths"].items():
        for method in ops:
            yield method.upper(), path


def test_every_non_public_route_requires_authentication(app, db, monkeypatch):
    # Over 120 anonymous requests from one address: the general API limit
    # (Phase 12) would answer 429, so this walk runs without it.
    from fastapi.testclient import TestClient

    from app.api.deps import get_db
    from app.core.config import get_settings
    from app.main import create_app

    monkeypatch.setenv("API_RATE_LIMIT_ANONYMOUS_PER_MINUTE", "0")
    get_settings.cache_clear()
    unlimited = create_app()
    unlimited.dependency_overrides[get_db] = lambda: db
    get_settings.cache_clear()
    client = TestClient(unlimited)
    zero = "00000000-0000-0000-0000-000000000000"
    checked = 0
    for method, path in _routes(app):
        if (method, path) in PUBLIC:
            continue
        url = re.sub(r"\{[a-z_]+_id\}", zero, path)
        r = client.request(method, url, json={} if method in ("POST", "PATCH") else None)
        assert r.status_code == 401, (method, path, r.status_code)
        checked += 1
    assert checked >= 30


def test_user_model_never_serializes_password_hash(as_user, admin):
    body = as_user(admin).get("/api/v1/users").text
    assert "argon2" not in body and "password" not in body
    assert isinstance(admin, User)


def test_cli_set_password_resets_and_unlocks(make_client, admin, db, monkeypatch, capsys):
    import io

    from app import cli

    old = login_as(make_client(), admin)
    admin.locked_until = datetime.now(UTC) + timedelta(hours=1)
    db.flush()
    monkeypatch.setattr(cli, "SessionLocal", lambda: _NoClose(db))
    monkeypatch.setattr("sys.stdin", io.StringIO("too short\n"))
    assert cli.main(["set-password", "--email", admin.email.upper(), "--password-stdin"]) == 1
    monkeypatch.setattr("sys.stdin", io.StringIO("a brand new passphrase\n"))
    assert cli.main(["set-password", "--email", admin.email, "--password-stdin"]) == 0
    assert old.get("/api/v1/auth/me").status_code == 401
    login_as(make_client(), admin, "a brand new passphrase")
    assert _audit(db, "auth.password_reset") == 1


class _NoClose:
    """Lets the CLI use the test session without closing it."""

    def __init__(self, db):
        self.db = db

    def __enter__(self):
        return self.db

    def __exit__(self, *exc):
        return False
