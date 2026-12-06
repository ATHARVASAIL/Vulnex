"""Regression tests for defects found in the Phase 2 review."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select
from sqlalchemy.exc import DataError, IntegrityError
from sqlalchemy.orm import Session

from app.models import AuditLog, UserSession
from app.models.enums import MemberRole, UserRole
from tests.conftest import PASSWORD, login_as

LOGIN = "/api/v1/auth/login"


@pytest.fixture()
def org(f):
    return f.org("Acme")


@pytest.fixture()
def admin(f, org):
    return f.user(org, "Ada Admin", UserRole.ADMINISTRATOR)


# ------------------------------------------------------ control characters / NUL
@pytest.mark.parametrize("email", ["a\x00@b.co", "a@b\x00.co", "a\n@b.co"])
def test_control_chars_in_login_are_422_not_500(client, email):
    assert client.post(LOGIN, json={"email": email, "password": "x"}).status_code == 422


@pytest.mark.parametrize(
    "patch",
    [
        {"name": "bad\x00name"},
        {"name": "line1\nline2"},
        {"client_name": "c\x07"},
        {"scope": "x\x00y"},
        {"description": "form\x0cfeed"},
    ],
)
def test_control_chars_in_assessment_fields_rejected(as_user, admin, patch):
    body = {"name": "Ok", "client_name": "c", "assessment_type": "api", **patch}
    assert as_user(admin).post("/api/v1/assessments", json=body).status_code == 422


def test_multiline_text_keeps_newlines_and_tabs(as_user, admin):
    body = {
        "name": "Ok",
        "client_name": "c",
        "assessment_type": "api",
        "scope": "host-a\n\thost-b\r\n",
    }
    r = as_user(admin).post("/api/v1/assessments", json=body)
    assert r.status_code == 201 and r.json()["scope"] == "host-a\n\thost-b\r\n"


def test_control_chars_in_search_rejected(as_user, admin, org):
    c = as_user(admin)
    assert c.get("/api/v1/assessments", params={"q": "a\x00"}).status_code == 422
    assert c.get(f"/api/v1/workspaces/{org.id}/dashboard", params={"q": "a\x00"}).status_code == 422


def test_database_errors_are_mapped_not_500(app, client):
    @app.get("/api/v1/_integrity")
    def _i():
        raise IntegrityError("stmt", {}, Exception("dup"))

    @app.get("/api/v1/_data")
    def _d():
        raise DataError("stmt", {}, Exception("nul"))

    assert client.get("/api/v1/_integrity").json()["error"]["code"] == "conflict"
    assert client.get("/api/v1/_data").status_code == 422


def test_case_insensitive_name_unique_at_db_level(as_user, admin, monkeypatch):
    """Even if two creates race past the service check, the DB rejects the second."""
    from app.services import assessments as svc

    monkeypatch.setattr(svc, "_name_taken", lambda *a, **k: False)
    c = as_user(admin)
    body = {"name": "Portal", "client_name": "c", "assessment_type": "api"}
    assert c.post("/api/v1/assessments", json=body).status_code == 201
    r = c.post("/api/v1/assessments", json={**body, "name": "PORTAL"})
    assert r.status_code == 409


# ----------------------------------------------------------------- body size
def _chunks(total: int):
    sent = 0
    while sent < total:
        yield b" " * 65536
        sent += 65536


def test_chunked_body_over_limit_rejected(client):
    r = client.post(LOGIN, content=_chunks(2_000_000), headers={"Content-Type": "application/json"})
    assert r.status_code == 413
    assert r.headers["x-content-type-options"] == "nosniff"  # still wrapped by header middleware


def test_small_chunked_body_still_works(client, admin):
    payload = f'{{"email": "{admin.email}", "password": "{PASSWORD}"}}'.encode()
    r = client.post(
        LOGIN,
        content=iter([payload[:10], payload[10:]]),
        headers={"Content-Type": "application/json"},
    )
    assert r.status_code == 200


# ------------------------------------------------------------- rate limiting
def test_successful_logins_do_not_consume_the_ip_limit(app, client, admin):
    app.state.login_limiter.limit = 3
    for _ in range(8):
        assert (
            client.post(LOGIN, json={"email": admin.email, "password": PASSWORD}).status_code == 200
        )
    for _ in range(3):
        client.post(LOGIN, json={"email": admin.email, "password": "wrong-password-x"})
    assert client.post(LOGIN, json={"email": admin.email, "password": PASSWORD}).status_code == 429


def test_password_change_limit_counts_wrong_current_passwords_only(app, as_user, admin):
    app.state.login_limiter.limit = 2
    c = as_user(admin)
    url = "/api/v1/auth/change-password"
    for _ in range(3):  # policy failures are not guesses
        assert (
            c.post(url, json={"current_password": PASSWORD, "new_password": "short"}).status_code
            == 422
        )
    for _ in range(2):
        c.post(url, json={"current_password": "wrong-one-xx", "new_password": "x" * 20})
    assert (
        c.post(url, json={"current_password": "wrong-one-xx", "new_password": "x" * 20}).status_code
        == 429
    )


def test_lockout_counter_is_atomic_across_sessions(db, admin):
    """Two requests that loaded the user before either failed must both count."""
    from app.core.errors import UnauthorizedError
    from app.services import auth

    db.commit()  # make the user visible to a second connection (PostgreSQL)
    other = Session(bind=db.get_bind(), autoflush=False)
    try:
        stale = other.get(type(admin), admin.id)
        assert stale.failed_login_count == 0
        with pytest.raises(UnauthorizedError):
            auth.login(db, admin.email, "wrong-pass-1", ip=None, user_agent=None)
        with pytest.raises(UnauthorizedError):
            auth.login(other, admin.email, "wrong-pass-2", ip=None, user_agent=None)
    finally:
        other.rollback()
        other.close()
    db.expire_all()
    assert db.get(type(admin), admin.id).failed_login_count == 2


def test_failed_login_audit_has_no_actor(client, admin, db):
    client.post(LOGIN, json={"email": admin.email, "password": "wrong-password-x"})
    entry = db.scalar(select(AuditLog).where(AuditLog.action == "auth.login_failed"))
    assert entry.actor_id is None and entry.entity_id == admin.id


# ------------------------------------------------------------------ sessions
def test_login_replaces_a_presented_session(make_client, admin):
    c = login_as(make_client(), admin)
    old = c.cookies["vulnex_session"]
    login_as(c, admin)
    replay = make_client()
    replay.cookies.set("vulnex_session", old)
    assert replay.get("/api/v1/auth/me").status_code == 401


def test_logout_works_without_csrf_and_is_audited(make_client, admin, db):
    c = login_as(make_client(), admin)
    c.headers.pop("X-CSRF-Token")
    c.cookies.delete("vulnex_csrf")
    assert c.post("/api/v1/auth/logout").status_code == 204
    assert c.get("/api/v1/auth/me").status_code == 401
    assert db.scalar(select(func.count()).where(AuditLog.action == "auth.logout")) == 1


def test_logout_still_checks_origin(make_client, admin):
    c = login_as(make_client(), admin)
    r = c.post("/api/v1/auth/logout", headers={"Origin": "https://evil.example"})
    assert r.status_code == 403
    assert c.get("/api/v1/auth/me").status_code == 200


def test_me_reissues_lost_csrf_cookie(make_client, admin, f, org):
    c = login_as(make_client(), admin)
    c.headers.pop("X-CSRF-Token")
    c.cookies.delete("vulnex_csrf")
    body = {"name": "A", "client_name": "c", "assessment_type": "api"}
    assert c.post("/api/v1/assessments", json=body).json()["error"]["code"] == "csrf_failed"
    r = c.get("/api/v1/auth/me")
    assert "vulnex_csrf" in r.cookies
    c.headers["X-CSRF-Token"] = c.cookies["vulnex_csrf"]
    assert c.post("/api/v1/assessments", json=body).status_code == 201
    # A matching cookie is left alone (no needless rotation).
    assert "vulnex_csrf" not in c.get("/api/v1/auth/me").cookies


def test_sessions_are_pruned_and_capped(make_client, admin, db, monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "max_sessions_per_user", 3)
    dead = login_as(make_client(), admin)
    s = db.scalar(select(UserSession))
    s.expires_at = datetime.now(UTC) - timedelta(minutes=1)
    db.flush()
    clients = [login_as(make_client(), admin) for _ in range(4)]
    live = db.scalars(select(UserSession).where(UserSession.revoked_at.is_(None))).all()
    assert len(live) == 3
    assert db.get(UserSession, s.id) is None  # expired one deleted
    assert clients[0].get("/api/v1/auth/me").status_code == 401  # oldest live one revoked
    assert clients[-1].get("/api/v1/auth/me").status_code == 200
    assert dead.get("/api/v1/auth/me").status_code == 401


def test_sessions_list_hides_idle_expired(make_client, admin, db):
    login_as(make_client(), admin)
    c = login_as(make_client(), admin)
    idle = db.scalars(select(UserSession).order_by(UserSession.created_at)).first()
    idle.last_seen_at = datetime.now(UTC) - timedelta(days=1)
    db.flush()
    assert len(c.get("/api/v1/auth/sessions").json()) == 1


# ------------------------------------------------------------ authorization
def test_viewers_can_only_be_observers(as_user, admin, f, org):
    viewer = f.user(org, role=UserRole.VIEWER)
    a = f.assessment(org)
    c = as_user(admin)
    url = f"/api/v1/assessments/{a.id}/members"
    for role in ("lead", "tester", "reviewer"):
        assert c.post(url, json={"user_id": str(viewer.id), "role": role}).status_code == 422
    assert c.post(url, json={"user_id": str(viewer.id), "role": "observer"}).status_code == 201
    assert c.patch(f"{url}/{viewer.id}", json={"role": "lead"}).status_code == 422


def test_restricted_roles_see_only_their_assessment_count(as_user, f, org):
    analyst = f.user(org, role=UserRole.SECURITY_ANALYST)
    mine = f.assessment(org, "Mine")
    f.assessment(org, "Hidden 1")
    f.assessment(org, "Hidden 2")
    f.member(mine, analyst, MemberRole.TESTER)
    c = as_user(analyst)
    ws = [w for w in c.get("/api/v1/workspaces").json() if not w["is_demo"]]
    assert ws[0]["assessment_count"] == 1
    dash = c.get(f"/api/v1/workspaces/{org.id}/dashboard").json()
    assert dash["workspace"]["assessment_count"] == 1
