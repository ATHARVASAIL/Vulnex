"""Phase 12: two-step sign-in (TOTP), recovery codes, the sign-in challenge,
the workspace policy, administrator reset and secrets at rest."""

from __future__ import annotations

import base64
import re
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app.core import crypto
from app.core.config import get_settings
from app.models import AuditLog, LoginChallenge, MfaRecoveryCode, User
from app.models.enums import MemberRole, UserRole
from app.services import mfa
from tests.conftest import PASSWORD, login_as

API = "/api/v1"
KEY = "9zbH7yTqk3Jx0f8m5n2vQeW4rT6uY1iO3pA5sD7fG9h="
OTHER_KEY = "Q5mT0a1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S8="
RC = re.compile(r"^[A-Z2-9]{4}(-[A-Z2-9]{4}){3}$")


@pytest.fixture(autouse=True)
def encryption_key(monkeypatch):
    monkeypatch.setenv("DATA_ENCRYPTION_KEY", KEY)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture()
def clock(monkeypatch):
    """Controls the TOTP time step (30 s each)."""
    state = {"step": 60_000_000}
    monkeypatch.setattr(mfa, "current_step", lambda now=None: state["step"])
    return state


@pytest.fixture()
def team(f, db):
    org = f.org("Acme")
    people = {
        "admin": f.user(org, "Ada Admin", UserRole.ADMINISTRATOR),
        "tester": f.user(org, "Tom Tester"),
        "manager": f.user(org, "Max Manager", UserRole.SECURITY_MANAGER),
    }
    a = f.assessment(org, "Portal")
    f.member(a, people["tester"], MemberRole.TESTER)
    other = f.org("Globex")
    stranger = f.user(other, "Sam Stranger", UserRole.ADMINISTRATOR)
    db.commit()
    return {"org": org, "a": a, "other": other, "stranger": stranger, **people}


def _enable(client, clock) -> tuple[str, list[str]]:
    """Set up two-step sign-in for the signed-in client: (secret, recovery codes)."""
    r = client.post(f"{API}/auth/mfa/setup", json={"password": PASSWORD})
    assert r.status_code == 200, r.text
    secret = r.json()["secret"].replace(" ", "")
    code = mfa.code_at(secret, clock["step"])
    r = client.post(f"{API}/auth/mfa/enable", json={"code": code})
    assert r.status_code == 200, r.text
    clock["step"] += 1  # the code just used can't be used again
    return secret, r.json()["recovery_codes"]


def _password_step(make_client, user):
    c = make_client()
    r = c.post(f"{API}/auth/login", json={"email": user.email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return c, r


# ------------------------------------------------------------------ TOTP
def test_totp_matches_the_rfc_6238_reference_values():
    secret = base64.b32encode(b"12345678901234567890").decode()
    for t, expected in ((59, "287082"), (1111111109, "081804"), (1234567890, "005924"),
                        (2000000000, "279037")):  # fmt: skip
        assert mfa.code_at(secret, t // 30) == expected


def test_codes_allow_one_step_of_drift_and_are_never_replayed():
    secret = mfa.new_secret()
    now = 30.0 * 1000
    assert mfa.match_step(secret, mfa.code_at(secret, 1000), last_step=None, now=now) == 1000
    assert mfa.match_step(secret, mfa.code_at(secret, 999), last_step=None, now=now) == 999
    assert mfa.match_step(secret, mfa.code_at(secret, 1001), last_step=None, now=now) == 1001
    assert mfa.match_step(secret, mfa.code_at(secret, 998), last_step=None, now=now) is None
    assert mfa.match_step(secret, mfa.code_at(secret, 1000), last_step=1000, now=now) is None
    for junk in ("", "12345", "1234567", "abcdef", " 12 34 5"):
        assert mfa.match_step(secret, junk, last_step=None, now=now) is None


# ----------------------------------------------------------------- setup
def test_setting_up_two_step_sign_in(as_user, make_client, team, db, clock):
    tom = as_user(team["tester"])
    other_session = as_user(team["tester"])
    assert tom.get(f"{API}/auth/mfa").json()["enabled"] is False
    wrong = tom.post(f"{API}/auth/mfa/setup", json={"password": "not my password"})
    assert wrong.status_code == 422
    r = tom.post(f"{API}/auth/mfa/setup", json={"password": PASSWORD})
    body = r.json()
    secret = body["secret"].replace(" ", "")
    assert re.fullmatch(r"[A-Z2-7]{32}", secret)
    assert body["otpauth_uri"].startswith("otpauth://totp/VULNEX%3A")
    assert body["qr_svg_data_uri"].startswith("data:image/svg+xml")
    # The seed is stored encrypted, never as written.
    db.expire_all()
    stored = db.get(User, team["tester"].id).mfa_pending_secret
    assert stored and secret not in stored and crypto.decrypt(stored) == secret
    assert tom.post(f"{API}/auth/mfa/enable", json={"code": "000000"}).status_code == 422
    r = tom.post(f"{API}/auth/mfa/enable", json={"code": mfa.code_at(secret, clock["step"])})
    assert r.status_code == 200
    codes = r.json()["recovery_codes"]
    assert len(codes) == 10 and len(set(codes)) == 10 and all(RC.match(c) for c in codes)
    st = tom.get(f"{API}/auth/mfa").json()
    assert st["enabled"] and st["recovery_codes_left"] == 10
    assert tom.get(f"{API}/auth/me").json()["mfa_enabled"] is True
    # Turning it on signs out the person's other sessions.
    assert other_session.get(f"{API}/auth/me").status_code == 401
    assert tom.post(f"{API}/auth/mfa/setup", json={"password": PASSWORD}).status_code == 409
    actions = set(
        db.scalars(select(AuditLog.action).where(AuditLog.entity_id == team["tester"].id))
    )
    assert {"auth.mfa_setup_started", "auth.mfa_enabled"} <= actions
    assert not any(c in str(e.details) for e in db.scalars(select(AuditLog)) for c in codes)


def test_without_an_encryption_key_two_step_is_unavailable(as_user, team, monkeypatch):
    monkeypatch.delenv("DATA_ENCRYPTION_KEY")
    get_settings.cache_clear()
    tom = as_user(team["tester"])
    assert tom.get(f"{API}/auth/mfa").json()["available"] is False
    r = tom.post(f"{API}/auth/mfa/setup", json={"password": PASSWORD})
    assert r.status_code == 503 and r.json()["error"]["code"] == "mfa_unavailable"


# --------------------------------------------------------------- sign-in
def test_signing_in_needs_the_second_step(as_user, make_client, team, db, clock):
    secret, _ = _enable(as_user(team["tester"]), clock)
    c, r = _password_step(make_client, team["tester"])
    body = r.json()
    assert body["mfa_required"] is True and body["expires_in_seconds"] == 300
    assert "vulnex_session" not in c.cookies  # no session before the second step
    assert c.get(f"{API}/auth/me").status_code == 401
    wrong = c.post(f"{API}/auth/login/mfa", json={"challenge": body["challenge"], "code": "000000"})
    assert wrong.status_code == 401
    db.expire_all()
    assert db.get(User, team["tester"].id).failed_login_count == 1  # counts towards lockout
    ok = c.post(f"{API}/auth/login/mfa",
                json={"challenge": body["challenge"], "code": mfa.code_at(secret, clock["step"])})  # fmt: skip
    assert ok.status_code == 200, ok.text
    assert ok.json()["user"]["email"] == team["tester"].email
    c.headers["X-CSRF-Token"] = c.cookies["vulnex_csrf"]
    assert c.get(f"{API}/assessments").status_code == 200
    db.expire_all()
    assert db.get(User, team["tester"].id).failed_login_count == 0
    # The challenge was single-use, and the same code can't sign in again.
    again = c.post(f"{API}/auth/login/mfa",
                   json={"challenge": body["challenge"], "code": mfa.code_at(secret, clock["step"])})  # fmt: skip
    assert again.status_code == 401
    c2, r2 = _password_step(make_client, team["tester"])
    replay = c2.post(f"{API}/auth/login/mfa",
                     json={"challenge": r2.json()["challenge"],
                           "code": mfa.code_at(secret, clock["step"])})  # fmt: skip
    assert replay.status_code == 401


def test_a_recovery_code_works_once(as_user, make_client, team, db, clock):
    _, codes = _enable(as_user(team["tester"]), clock)
    c, r = _password_step(make_client, team["tester"])
    ok = c.post(f"{API}/auth/login/mfa",
                json={"challenge": r.json()["challenge"], "code": codes[0].lower()})  # fmt: skip
    assert ok.status_code == 200
    login = db.scalars(
        select(AuditLog).where(AuditLog.action == "auth.login").order_by(AuditLog.created_at.desc())
    ).first()
    assert login.details["second_factor"] == "recovery_code"
    c2, r2 = _password_step(make_client, team["tester"])
    used = c2.post(
        f"{API}/auth/login/mfa", json={"challenge": r2.json()["challenge"], "code": codes[0]}
    )
    assert used.status_code == 401
    assert (
        db.scalar(select(MfaRecoveryCode).where(MfaRecoveryCode.used_at.is_not(None))) is not None
    )


def test_challenges_expire_and_allow_five_tries(as_user, make_client, team, db, clock):
    secret, _ = _enable(as_user(team["tester"]), clock)
    c, r = _password_step(make_client, team["tester"])
    token = r.json()["challenge"]
    for _ in range(5):
        assert (
            c.post(f"{API}/auth/login/mfa", json={"challenge": token, "code": "111111"}).status_code
            == 401
        )
    right = mfa.code_at(secret, clock["step"])
    assert (
        c.post(f"{API}/auth/login/mfa", json={"challenge": token, "code": right}).status_code == 401
    )
    # Five wrong codes also reached the lockout threshold; clear it for the next part.
    db.expire_all()
    u = db.get(User, team["tester"].id)
    assert u.locked_until is not None
    u.locked_until, u.failed_login_count = None, 0
    db.commit()
    # A fresh challenge that is too old is refused too.
    c2, r2 = _password_step(make_client, team["tester"])
    ch = db.scalars(select(LoginChallenge)).one()
    ch.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    db.commit()
    expired = c2.post(
        f"{API}/auth/login/mfa", json={"challenge": r2.json()["challenge"], "code": right}
    )
    assert expired.status_code == 401 and "expired" in expired.json()["error"]["message"]


def test_wrong_codes_lock_the_account_like_wrong_passwords(as_user, make_client, team, db, clock):
    _enable(as_user(team["tester"]), clock)
    for _ in range(2):
        c, r = _password_step(make_client, team["tester"])
        for _ in range(3):
            c.post(
                f"{API}/auth/login/mfa", json={"challenge": r.json()["challenge"], "code": "222222"}
            )
    db.expire_all()
    assert db.get(User, team["tester"].id).locked_until is not None  # 5 failures (threshold)


# ------------------------------------------------------- off and new codes
def test_turning_it_off_and_new_recovery_codes_need_password_and_code(as_user, team, db, clock):
    tom = as_user(team["tester"])
    secret, old = _enable(tom, clock)
    bad = tom.post(f"{API}/auth/mfa/recovery-codes", json={"password": PASSWORD, "code": "000000"})
    assert bad.status_code == 422
    r = tom.post(f"{API}/auth/mfa/recovery-codes",
                 json={"password": PASSWORD, "code": mfa.code_at(secret, clock["step"])})  # fmt: skip
    assert r.status_code == 200 and set(r.json()["recovery_codes"]).isdisjoint(old)
    clock["step"] += 1
    assert tom.post(f"{API}/auth/mfa/disable",
                    json={"password": "wrong one", "code": mfa.code_at(secret, clock["step"])}
                    ).status_code == 422  # fmt: skip
    ok = tom.post(f"{API}/auth/mfa/disable",
                  json={"password": PASSWORD, "code": r.json()["recovery_codes"][0]})  # fmt: skip
    assert ok.status_code == 204
    db.expire_all()
    u = db.get(User, team["tester"].id)
    assert u.mfa_secret is None and u.mfa_enabled_at is None
    assert db.scalar(select(MfaRecoveryCode).where(MfaRecoveryCode.user_id == u.id)) is None


# ---------------------------------------------------------------- policy
def test_a_workspace_can_require_two_step_sign_in(as_user, make_client, team, db, clock):
    admin = as_user(team["admin"])
    # The administrator must have it first, so the policy can't lock them out.
    assert admin.patch(f"{API}/team/security", json={"require_mfa": True}).status_code == 409
    _enable(admin, clock)
    assert (
        as_user(team["manager"])
        .patch(f"{API}/team/security", json={"require_mfa": True})
        .status_code
        == 403
    )
    r = admin.patch(f"{API}/team/security", json={"require_mfa": True})
    assert r.status_code == 200 and r.json()["require_mfa"] and r.json()["people_without_mfa"] == 2
    # Tom signs in with his password only: the app shows the setup, nothing else.
    tom = login_as(make_client(), team["tester"])
    me = tom.get(f"{API}/auth/me").json()
    assert me["mfa_setup_required"] is True
    blocked = tom.get(f"{API}/assessments")
    assert blocked.status_code == 403 and blocked.json()["error"]["code"] == "mfa_setup_required"
    _enable(tom, clock)
    assert tom.get(f"{API}/assessments").status_code == 200
    # Under the policy it can't be turned off.
    r = tom.post(f"{API}/auth/mfa/disable", json={"password": PASSWORD, "code": "000000"})
    assert r.status_code == 409
    # The other workspace is unaffected.
    assert as_user(team["stranger"]).get(f"{API}/auth/me").json()["mfa_setup_required"] is False


def test_an_administrator_resets_a_lost_phone(as_user, make_client, team, db, clock):
    tom = as_user(team["tester"])
    _enable(tom, clock)
    admin = as_user(team["admin"])
    uid = team["tester"].id
    assert admin.get(f"{API}/team/users/{uid}").json()["permissions"]["reset_mfa"] is True
    assert as_user(team["manager"]).post(f"{API}/team/users/{uid}/reset-mfa").status_code == 403
    assert as_user(team["stranger"]).post(f"{API}/team/users/{uid}/reset-mfa").status_code == 404
    r = admin.post(f"{API}/team/users/{uid}/reset-mfa")
    assert r.status_code == 200 and r.json()["sessions_revoked"] >= 1
    assert tom.get(f"{API}/auth/me").status_code == 401
    assert admin.get(f"{API}/team/users/{uid}").json()["mfa_enabled"] is False
    # Signing in is a password again.
    assert login_as(make_client(), team["tester"]).get(f"{API}/auth/me").status_code == 200
    assert admin.post(f"{API}/team/users/{uid}/reset-mfa").status_code == 409
    assert admin.post(f"{API}/team/users/{team['admin'].id}/reset-mfa").status_code == 409


def test_cli_reset_and_key_rotation(as_user, team, db, clock, monkeypatch, capsys):
    from app import cli

    tom = as_user(team["tester"])
    secret, _ = _enable(tom, clock)
    monkeypatch.setattr(cli, "SessionLocal", lambda: _NoClose(db))
    # Rotate to a new key: the old one must be listed to read existing secrets.
    monkeypatch.setenv("DATA_ENCRYPTION_KEY", OTHER_KEY)
    get_settings.cache_clear()
    assert cli.main(["rotate-key"]) == 1  # can't read the secrets without the old key
    monkeypatch.setenv("DATA_ENCRYPTION_OLD_KEYS", KEY)
    get_settings.cache_clear()
    assert cli.main(["rotate-key"]) == 0
    monkeypatch.delenv("DATA_ENCRYPTION_OLD_KEYS")
    get_settings.cache_clear()
    db.expire_all()
    assert crypto.decrypt(db.get(User, team["tester"].id).mfa_secret) == secret  # new key only
    assert cli.main(["reset-mfa", "--email", team["tester"].email]) == 0
    db.expire_all()
    assert db.get(User, team["tester"].id).mfa_enabled_at is None
    assert "turned off" in capsys.readouterr().out


class _NoClose:
    def __init__(self, db):
        self.db = db

    def __enter__(self):
        return self.db

    def __exit__(self, *exc):
        return False
