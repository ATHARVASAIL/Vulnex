"""Phase 11 review: regression tests for the defects it found (R1–R4) and a
structural check that every route sits behind the temporary-password gate."""

from __future__ import annotations

import threading
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.routing import APIRoute
from sqlalchemy import select, text

from app.api.deps import account_ready, password_current
from app.main import create_app
from app.models import AuditLog, Comment, User, UserSession
from app.models.enums import MemberRole, UserRole
from app.services.auth import as_utc
from tests.conftest import login_as

API = "/api/v1"


@pytest.fixture()
def team(f, db):
    org = f.org("Acme")
    people = {
        "admin": f.user(org, "Ada Admin", UserRole.ADMINISTRATOR),
        "tester": f.user(org, "Tom Tester"),
    }
    a = f.assessment(org, "Portal")
    f.member(a, people["tester"], MemberRole.TESTER)
    v = f.vuln(a, title="Finding")
    other = f.org("Globex")
    stranger = f.user(other, "Sam Stranger", UserRole.ADMINISTRATOR)
    db.commit()
    return {"org": org, "a": a, "v": v, "stranger": stranger, **people}


def _session(db, user) -> UserSession:
    db.expire_all()
    return db.scalars(
        select(UserSession)
        .where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None))
        .order_by(UserSession.created_at.desc())
    ).first()


# ---------------------------------------------------------------- R1
def test_the_notification_poll_does_not_keep_an_idle_session_alive(as_user, team, db):
    """The bell asks for the unread count every minute. That must not count as
    activity, or an unattended tab would never reach the idle timeout."""
    c = as_user(team["tester"])
    s = _session(db, team["tester"])
    earlier = datetime.now(UTC) - timedelta(minutes=30)
    s.last_seen_at = earlier
    db.commit()
    assert c.get(f"{API}/notifications/unread-count").status_code == 200
    assert as_utc(_session(db, team["tester"]).last_seen_at) == earlier
    # Anything the person does still counts.
    assert c.get(f"{API}/notifications").status_code == 200
    assert as_utc(_session(db, team["tester"]).last_seen_at) > earlier
    # Idle past the timeout: the poll is refused, so the app returns to sign-in.
    s = _session(db, team["tester"])
    s.last_seen_at = datetime.now(UTC) - timedelta(hours=3)
    db.commit()
    assert c.get(f"{API}/notifications/unread-count").status_code == 401


# ---------------------------------------------------------------- R2
def test_an_unused_temporary_password_expires(as_user, team, make_client, db):
    admin = as_user(team["admin"])
    r = admin.post(f"{API}/users", json={"email": "late@example.test", "full_name": "Late Larry",
                                         "role": "security_analyst"})  # fmt: skip
    temp, uid = r.json()["temporary_password"], r.json()["id"]
    user = db.get(User, uuid.UUID(uid))
    user.password_changed_at = datetime.now(UTC) - timedelta(days=7, minutes=1)
    db.commit()
    r = make_client().post(
        f"{API}/auth/login", json={"email": "late@example.test", "password": temp}
    )
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "temporary_password_expired"
    db.expire_all()
    assert db.get(User, user.id).failed_login_count == 0  # it was the right password
    entry = db.scalars(
        select(AuditLog).where(
            AuditLog.entity_id == user.id, AuditLog.action == "auth.login_failed"
        )
    ).one()
    assert entry.details["reason"] == "temporary_password_expired" and temp not in str(
        entry.details
    )
    # The team page says so; a reset issues a new one that works.
    row = next(u for u in admin.get(f"{API}/team/users").json()["items"] if u["id"] == uid)
    assert row["temporary_password_expired"] is True
    assert admin.get(f"{API}/team/users/{uid}").json()["temporary_password_expired"] is True
    fresh = admin.post(f"{API}/team/users/{uid}/reset-password").json()["temporary_password"]
    assert (
        login_as(make_client(), db.get(User, user.id), fresh).get(f"{API}/auth/me").status_code
        == 200
    )


def test_a_temporary_password_inside_its_window_and_an_old_own_password_still_work(
    as_user, team, make_client, db
):
    admin = as_user(team["admin"])
    r = admin.post(f"{API}/users", json={"email": "soon@example.test", "full_name": "Soon Sue",
                                         "role": "viewer"})  # fmt: skip
    user = db.scalar(select(User).where(User.email == "soon@example.test"))
    user.password_changed_at = datetime.now(UTC) - timedelta(days=6, hours=23)
    db.commit()
    assert (
        login_as(make_client(), user, r.json()["temporary_password"])
        .get(f"{API}/auth/me")
        .json()["must_change_password"]
    )
    # Someone's own password never expires.
    tom = db.get(User, team["tester"].id)
    tom.password_changed_at = datetime.now(UTC) - timedelta(days=400)
    db.commit()
    assert as_user(team["tester"]).get(f"{API}/auth/me").status_code == 200


# ---------------------------------------------------------------- R3
def test_a_comment_the_caller_cannot_see_is_never_locked(as_user, team, db):
    """Deleting another workspace's comment answers 404 at once, even while its
    row is locked: access is checked before any lock is taken."""
    if db.bind.dialect.name != "postgresql":
        pytest.skip("row locks need PostgreSQL")
    c = as_user(team["tester"])
    cid = c.post(f"{API}/vulnerabilities/{team['v'].id}/comments", json={"body": "Mine"}).json()[
        "id"
    ]
    stranger = as_user(team["stranger"])
    holder = db.bind.connect()
    tx = holder.begin()
    holder.execute(text("SELECT id FROM comments WHERE id = :i FOR UPDATE"), {"i": cid})
    result = {}
    t = threading.Thread(
        target=lambda: result.update(
            code=stranger.delete(f"{API}/finding-comments/{cid}").status_code
        )
    )
    t.start()
    t.join(5)
    finished = not t.is_alive()
    tx.rollback()
    holder.close()
    t.join(10)
    assert finished, "the request waited for a lock on a comment it can't see"
    assert result["code"] == 404
    assert db.get(Comment, uuid.UUID(cid)) is not None


def test_comment_edits_and_deletes_still_work_after_the_reorder(as_user, team, db):
    c = as_user(team["tester"])
    url = f"{API}/vulnerabilities/{team['v'].id}/comments"
    cid = c.post(url, json={"body": "First"}).json()["id"]
    assert (
        c.patch(f"{API}/finding-comments/{cid}", json={"body": "Second"}).json()["body"] == "Second"
    )
    assert (
        as_user(team["stranger"])
        .patch(f"{API}/finding-comments/{cid}", json={"body": "x"})
        .status_code
        == 404
    )
    assert c.delete(f"{API}/finding-comments/{cid}").status_code == 204
    assert c.delete(f"{API}/finding-comments/{cid}").status_code == 404


# ------------------------------------------------------------- the gate
ALLOWED_WITHOUT_OWN_PASSWORD = {
    ("POST", "/api/v1/auth/login"),
    ("POST", "/api/v1/auth/login/mfa"),
    ("POST", "/api/v1/auth/logout"),
    ("GET", "/api/v1/auth/me"),
    ("POST", "/api/v1/auth/change-password"),
}
# Two-step sign-in setup (Phase 12): own password required, two-step not yet.
ENROLLING = {
    ("GET", "/api/v1/auth/mfa"),
    ("POST", "/api/v1/auth/mfa/setup"),
    ("POST", "/api/v1/auth/mfa/enable"),
}


def _calls(dependant) -> set:
    out = {dependant.call}
    for d in dependant.dependencies:
        out |= _calls(d)
    return out


def test_every_route_sits_behind_the_account_gates():
    """Structural: any route added later is gated by default, or this fails:
    the temporary-password gate everywhere but sign-in, and the two-step
    requirement everywhere but sign-in and the setup routes."""
    ungated = []
    for route in create_app().routes:
        if not isinstance(route, APIRoute) or not route.path.startswith("/api/v1"):
            continue
        if route.path.startswith("/api/v1/health"):
            continue
        for method in route.methods:
            key = (method, route.path)
            if key in ALLOWED_WITHOUT_OWN_PASSWORD:
                continue
            calls = _calls(route.dependant)
            if key in ENROLLING:
                if password_current not in calls or account_ready in calls:
                    ungated.append(f"{method} {route.path} (setup route)")
            elif account_ready not in calls:
                ungated.append(f"{method} {route.path}")
    assert not ungated, ungated
