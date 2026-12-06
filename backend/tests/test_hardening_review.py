"""Phase 12 review: regression tests for the defects the review found."""

from __future__ import annotations

import os
import secrets
import threading

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.config import Settings, get_settings
from app.core.db import get_db
from app.main import UnsafeConfiguration, check_startup_safety, create_app
from app.models import MfaRecoveryCode
from app.services import mfa
from tests import test_mfa as m
from tests.conftest import PASSWORD
from tests.test_mfa import KEY, OTHER_KEY, _enable, _password_step

# The two-step fixtures (key, controllable clock, a team in two workspaces).
encryption_key, clock, team = m.encryption_key, m.clock, m.team

API = "/api/v1"
pg_only = pytest.mark.skipif(
    not os.environ.get("TEST_DATABASE_URL"), reason="concurrent writers need PostgreSQL"
)


# --------------------------------------------- R1: made-up session cookies
def test_made_up_session_cookies_cannot_dodge_the_rate_limit(db, monkeypatch):
    """The cookie is only checked after the limiter, so each made-up cookie used
    to be a fresh 600-a-minute bucket: no limit at all. Cookie-bearing requests
    now also count against a per-address ceiling (10 sessions' worth)."""
    monkeypatch.setenv("API_RATE_LIMIT_PER_MINUTE", "3")
    get_settings.cache_clear()
    try:
        application = create_app()
        application.dependency_overrides[get_db] = lambda: db
        c = TestClient(application, client=("203.0.113.9", 4000))
        codes = []
        for _ in range(35):
            c.cookies.set("vulnex_session", secrets.token_urlsafe(16))
            codes.append(c.get(f"{API}/auth/me").status_code)
        assert codes[:30] == [401] * 30
        assert codes[30:] == [429] * 5
        # Another address is unaffected.
        other = TestClient(application, client=("203.0.113.10", 4000))
        other.cookies.set("vulnex_session", "x")
        assert other.get(f"{API}/auth/me").status_code == 401
    finally:
        get_settings.cache_clear()


# ------------------------------------------ R2: wrong or malformed keys
def test_a_wrong_encryption_key_at_sign_in_is_503_not_500(
    as_user, make_client, team, db, clock, monkeypatch
):
    """A database restored with another key (or a lost key) used to answer 500
    at the second step; now it says what is wrong."""
    secret, _ = _enable(as_user(team["tester"]), clock)
    monkeypatch.setenv("DATA_ENCRYPTION_KEY", OTHER_KEY)
    get_settings.cache_clear()
    c, r = _password_step(make_client, team["tester"])
    out = c.post(
        f"{API}/auth/login/mfa",
        json={"challenge": r.json()["challenge"], "code": mfa.code_at(secret, clock["step"])},
    )
    assert out.status_code == 503, out.text
    assert out.json()["error"]["code"] == "mfa_unavailable"
    assert "encryption key" in out.json()["error"]["message"]


def test_a_malformed_old_key_makes_two_step_unavailable_not_500(as_user, team, monkeypatch):
    monkeypatch.setenv("DATA_ENCRYPTION_OLD_KEYS", "not-a-key")
    get_settings.cache_clear()
    c = as_user(team["tester"])
    assert c.get(f"{API}/auth/mfa").json()["available"] is False
    r = c.post(f"{API}/auth/mfa/setup", json={"password": PASSWORD})
    assert r.status_code == 503, r.text


def test_production_refuses_a_malformed_old_key():
    base = dict(
        environment="production",
        session_cookie_secure=True,
        database_url="postgresql+psycopg://u:p@db:5432/vulnex",
        cors_origins="https://vulnex.example.com",
        allowed_hosts="vulnex.example.com",
        data_encryption_key=KEY,
    )
    check_startup_safety(Settings(_env_file=None, data_encryption_old_keys=OTHER_KEY, **base))
    with pytest.raises(UnsafeConfiguration, match="DATA_ENCRYPTION_OLD_KEYS"):
        check_startup_safety(
            Settings(_env_file=None, data_encryption_old_keys=f"{OTHER_KEY},junk", **base)
        )


# ------------------------------------------------ R3: double submission
@pg_only
def test_confirming_setup_twice_at_once_keeps_one_set_of_recovery_codes(
    as_user, team, db, clock, own_sessions
):
    """A double click on *Turn on* used to run the confirmation twice: both
    answered 200 and the second deleted the codes the first had shown."""
    first = as_user(team["tester"])
    r = first.post(f"{API}/auth/mfa/setup", json={"password": PASSWORD})
    assert r.status_code == 200, r.text
    secret = r.json()["secret"].replace(" ", "")
    second = as_user(team["tester"])  # another session of the same person
    code = mfa.code_at(secret, clock["step"])
    barrier = threading.Barrier(2)
    results: list = []

    def enable(c):
        barrier.wait(10)
        results.append(c.post(f"{API}/auth/mfa/enable", json={"code": code}))

    threads = [threading.Thread(target=enable, args=(c,)) for c in (first, second)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    codes = sorted(r.status_code for r in results)
    assert codes[0] == 200 and codes[1] in (401, 409), codes
    shown = next(r for r in results if r.status_code == 200).json()["recovery_codes"]
    db.expire_all()
    stored = db.scalars(
        select(MfaRecoveryCode.code_hash).where(MfaRecoveryCode.user_id == team["tester"].id)
    ).all()
    assert len(stored) == 10
    assert {mfa._hash_code(c) for c in shown} == set(stored)


def test_a_recovery_code_made_only_of_digits_still_works(as_user, make_client, team, db, clock):
    """Recovery codes use digits 2-9 too; one typed without dashes that happened
    to be all digits was taken for an app code and refused."""
    _enable(as_user(team["tester"]), clock)
    db.add(MfaRecoveryCode(user_id=team["tester"].id, code_hash=mfa._hash_code("2345678923456789")))
    db.commit()
    c, r = _password_step(make_client, team["tester"])
    ok = c.post(
        f"{API}/auth/login/mfa",
        json={"challenge": r.json()["challenge"], "code": "2345678923456789"},
    )
    assert ok.status_code == 200, ok.text


# ------------------------------------------- R6: owned-findings counts
def test_findings_are_indexed_by_owner():
    """The team list counts each person's open findings across assessments;
    without an owner-leading index that read every finding in the database
    (7 s observed on 500,000 findings under load)."""
    from app.models import Vulnerability

    idx = {i.name: i for i in Vulnerability.__table__.indexes}["ix_vuln_owner_status"]
    assert [c.name for c in idx.columns] == ["owner_id", "status"]


def test_a_password_piped_from_windows_has_no_trailing_carriage_return(monkeypatch):
    """PowerShell pipes `"pw" | docker compose exec -T … --password-stdin` with
    CRLF; the CR used to become part of the password, so sign-in then failed."""
    import io

    from app.cli import _read_password

    monkeypatch.setattr("sys.stdin", io.StringIO("correct horse battery\r\n"))
    assert _read_password(True) == "correct horse battery"


# ------------------------------------- large files (release 1.0.0 follow-up)
def test_full_page_screenshots_taller_than_16384_px_are_accepted():
    """A full-page capture of a long page is commonly 1920 x 20,000+ px; the
    old 16,384 px side limit refused it."""
    from app.services.evidence.files import detect

    png = (
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
        + (1920).to_bytes(4, "big")
        + (30_000).to_bytes(4, "big")
        + b"\x08\x02\x00\x00\x00"
        + b"\x00" * 64
    )
    assert detect(png, "page.png", max_text_chars=1000).kind == "image"
