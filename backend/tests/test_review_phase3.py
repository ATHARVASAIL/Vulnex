"""Regression tests for the Phase 3 review (assets and vulnerability management)."""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from app.core.errors import ConflictError
from app.models import AuditLog, Report, ReportFinding, RiskAcceptance, Vulnerability
from app.models.enums import (
    AssetType,
    FindingStatus,
    MemberRole,
    ReportType,
    Severity,
    UserRole,
)
from app.schemas.vulnerability import StatusChange
from app.services import vulnerabilities as vsvc
from app.services.access import Principal
from app.services.cvss import CvssError, parse_vector
from app.services.normalize import normalize_url

VULNS = "/api/v1/vulnerabilities"
ASSETS = "/api/v1/assets"
V98 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 9.8
V78 = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"  # 7.8
BACKEND = Path(__file__).resolve().parents[1]
V4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"


@pytest.fixture()
def org(f):
    return f.org("Acme")


@pytest.fixture()
def lead(f, org):
    return f.user(org, "Lea Lead", UserRole.SECURITY_ANALYST)


@pytest.fixture()
def assessment(f, org, lead):
    a = f.assessment(org, "Portal VAPT")
    f.member(a, lead, MemberRole.LEAD)
    return a


def create(client, a, **kw):
    return client.post(VULNS, json={"assessment_id": str(a.id), "title": "SQLi", **kw})


# ------------------------------------------------------------ risk decisions
def test_database_allows_only_one_active_risk_acceptance(db, f, assessment):
    v = f.vuln(assessment, status=FindingStatus.ACCEPTED_RISK)
    db.add(RiskAcceptance(assessment_id=assessment.id, vulnerability_id=v.id, justification="a"))
    db.flush()
    db.add(RiskAcceptance(assessment_id=assessment.id, vulnerability_id=v.id, justification="b"))
    with pytest.raises(IntegrityError):
        db.flush()
    db.rollback()


def test_revoked_acceptances_do_not_count_toward_the_limit(as_user, lead, assessment, db):
    c = as_user(lead)
    vid = create(c, assessment, severity="high").json()["id"]
    note = {"note": "Compensating control documented"}
    for target in ("accepted_risk", "open", "accepted_risk", "open", "accepted_risk"):
        assert c.post(f"{VULNS}/{vid}/status", json={"status": target, **note}).status_code == 200
    rows = db.scalars(
        select(RiskAcceptance).where(RiskAcceptance.vulnerability_id == uuid.UUID(vid))
    ).all()
    assert len(rows) == 3 and sum(r.revoked_at is None for r in rows) == 1


@pytest.mark.skipif(
    not os.environ.get("TEST_DATABASE_URL"), reason="row locks are a PostgreSQL feature"
)
def test_status_changes_on_one_finding_are_serialised(db, f, assessment, lead, monkeypatch):
    """Request A has read the finding and is mid-decision; request B must wait
    for it instead of acting on the same stale state (the race that produced
    several active risk acceptances)."""
    import threading

    v = f.vuln(assessment)
    db.commit()
    a_has_read, release_a = threading.Event(), threading.Event()
    original = vsvc.resolve_vulnerability

    def pausing_resolve(*args, **kwargs):
        out = original(*args, **kwargs)
        if threading.current_thread().name == "request-a":
            a_has_read.set()
            release_a.wait(10)
        return out

    monkeypatch.setattr(vsvc, "resolve_vulnerability", pausing_resolve)
    change = StatusChange(status=FindingStatus.ACCEPTED_RISK, note="Accepted by the owner")
    other = Session(bind=db.get_bind(), autoflush=False)
    errors: list[BaseException] = []

    def request_a():
        try:
            other.execute(text("SET LOCAL lock_timeout = '5s'"))
            user = other.get(type(lead), lead.id)
            vsvc.change_status(other, Principal(user=user, session=None), v.id, change)
            other.commit()
        except Exception as exc:  # noqa: BLE001 — re-raised in the main thread below
            errors.append(exc)
            other.rollback()

    t = threading.Thread(target=request_a, name="request-a")
    t.start()
    blocked = False
    try:
        assert a_has_read.wait(10)
        db.execute(text("SET LOCAL lock_timeout = '500ms'"))
        try:
            vsvc.change_status(db, Principal(user=lead, session=None), v.id, change)
        except OperationalError:
            blocked = True  # B waited on A's row lock, as it must
    finally:
        db.rollback()
        release_a.set()
        t.join(15)
        other.close()
    assert blocked, "request B acted on the finding while request A was mid-decision"
    assert not errors, errors
    with pytest.raises(ConflictError):  # B retried: it now sees A's decision
        vsvc.change_status(db, Principal(user=lead, session=None), v.id, change)
    db.rollback()
    active = db.scalar(
        select(func.count())
        .select_from(RiskAcceptance)
        .where(RiskAcceptance.vulnerability_id == v.id, RiskAcceptance.revoked_at.is_(None))
    )
    assert active == 1


def test_finding_with_a_risk_decision_cannot_be_deleted(as_user, lead, assessment, db):
    c = as_user(lead)
    vid = create(c, assessment, severity="low").json()["id"]
    c.post(
        f"{VULNS}/{vid}/status", json={"status": "accepted_risk", "note": "Low impact, accepted"}
    )
    c.post(f"{VULNS}/{vid}/status", json={"status": "open"})  # revoked, but still on record
    r = c.delete(f"{VULNS}/{vid}")
    assert r.status_code == 409
    assert r.json()["error"]["details"]["risk_acceptances"] == 1
    assert db.scalar(select(func.count()).select_from(RiskAcceptance)) == 1


def test_finding_in_a_report_cannot_be_deleted(as_user, lead, assessment, db, f):
    v = f.vuln(assessment)
    report = Report(assessment_id=assessment.id, report_type=ReportType.TECHNICAL_VAPT, title="R")
    db.add(report)
    db.flush()
    db.add(ReportFinding(assessment_id=assessment.id, report_id=report.id, vulnerability_id=v.id))
    db.flush()
    r = as_user(lead).delete(f"{VULNS}/{v.id}")
    assert r.status_code == 409 and r.json()["error"]["details"]["reports"] == 1


# ------------------------------------------------------------------ dashboard
def test_ancient_first_seen_date_is_rejected(as_user, lead, assessment):
    r = create(as_user(lead), assessment, severity="low", first_seen_at="0001-01-01T00:00:00Z")
    assert r.status_code == 422
    assert r.json()["error"]["details"][0]["loc"] == ["body", "first_seen_at"]
    ok = create(as_user(lead), assessment, severity="low", first_seen_at="1999-06-01T00:00:00Z")
    assert ok.status_code == 201


@pytest.mark.parametrize("bucket", ["day", "week", "month"])
def test_one_very_old_finding_does_not_break_the_dashboard(as_user, f, org, assessment, bucket):
    f.vuln(assessment, seen=datetime(1, 1, 1, tzinfo=UTC))  # e.g. legacy data or an import
    f.vuln(assessment)
    admin = f.user(org, "Ada", UserRole.ADMINISTRATOR)
    r = as_user(admin).get(f"/api/v1/workspaces/{org.id}/dashboard", params={"bucket": bucket})
    assert r.status_code == 200, r.text
    trend = r.json()["trend"]
    assert 0 < len(trend) <= 731
    # An explicit range that is too wide is still refused, with a clear message.
    wide = as_user(admin).get(
        f"/api/v1/workspaces/{org.id}/dashboard",
        params={"bucket": "day", "date_from": "2000-01-01", "date_to": "2026-01-01"},
    )
    assert wide.status_code == 422


# ------------------------------------------------------------------- editing
def test_departed_owner_does_not_block_unrelated_edits(as_user, f, org, lead, assessment, db):
    owner = f.user(org, "Otto Owner", UserRole.SECURITY_ANALYST)
    m = f.member(assessment, owner, MemberRole.TESTER)
    c = as_user(lead)
    vid = create(c, assessment, severity="high", owner_id=str(owner.id)).json()["id"]
    db.delete(m)  # owner leaves the assessment …
    owner.is_active = False  # … and is deactivated
    db.flush()
    r = c.patch(f"{VULNS}/{vid}", json={"title": "Renamed"})
    assert r.status_code == 200 and r.json()["owner"]["name"] == "Otto Owner"
    # Assigning a departed user is still refused.
    other = create(c, assessment, severity="low").json()["id"]
    assert c.patch(f"{VULNS}/{other}", json={"owner_id": str(owner.id)}).status_code == 422


def test_derived_severity_follows_a_new_vector_but_overrides_stay(as_user, lead, assessment):
    c = as_user(lead)
    derived = create(c, assessment, cvss_vector=V98).json()
    assert derived["severity"] == "critical"
    r = c.patch(f"{VULNS}/{derived['id']}", json={"cvss_vector": V78}).json()
    assert (r["cvss_score"], r["severity"], r["severity_matches_cvss"]) == (7.8, "high", True)

    override = create(c, assessment, cvss_vector=V98, severity="medium").json()
    r = c.patch(f"{VULNS}/{override['id']}", json={"cvss_vector": V78}).json()
    assert (r["cvss_score"], r["severity"], r["severity_matches_cvss"]) == (7.8, "medium", False)


def test_supplied_score_is_replaced_by_the_computed_base_score(as_user, lead, assessment):
    r = create(as_user(lead), assessment, cvss_vector=V98, cvss_score=9.84)
    assert r.status_code == 201 and r.json()["cvss_score"] == 9.8


def test_first_seen_with_an_offset_is_stored_as_utc(as_user, lead, assessment, db):
    r = create(as_user(lead), assessment, severity="low", first_seen_at="2026-11-30T10:15:00+05:30")
    v = db.get(Vulnerability, uuid.UUID(r.json()["id"]))
    assert v.first_seen_at.replace(tzinfo=UTC) == datetime(2026, 11, 30, 4, 45, tzinfo=UTC)
    assert r.json()["first_seen_at"].startswith("2026-11-30T04:45:00")


def test_first_seen_moved_later_keeps_last_seen_in_order(as_user, lead, assessment, db):
    c = as_user(lead)
    vid = create(c, assessment, severity="low", first_seen_at="2026-01-01T00:00:00Z").json()["id"]
    r = c.patch(f"{VULNS}/{vid}", json={"first_seen_at": "2026-06-01T00:00:00Z"})
    assert r.status_code == 200
    v = db.get(Vulnerability, uuid.UUID(r.json()["id"]))
    assert v.last_seen_at >= v.first_seen_at


# ---------------------------------------------------------------------- CVSS
@pytest.mark.parametrize(
    ("vector", "canonical"),
    [
        (V4, V4),
        (
            "cvss:4.0/sa:n/si:n/sc:n/va:h/vi:h/vc:h/ui:n/pr:n/at:n/ac:l/av:n/u:clear/e:a",
            V4 + "/E:A/U:Clear",
        ),
        ("AV:N/AC:L/Au:N/C:P/I:P/A:P", "AV:N/AC:L/Au:N/C:P/I:P/A:P"),
        ("(AV:N/AC:L/Au:N/C:P/I:P/A:P/E:POC/RL:OF)", "AV:N/AC:L/Au:N/C:P/I:P/A:P/E:POC/RL:OF"),
        ("CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P", "AV:N/AC:L/Au:N/C:P/I:P/A:P"),
    ],
)
def test_v2_and_v4_vectors_are_canonicalised(vector, canonical):
    assert parse_vector(vector).canonical == canonical


@pytest.mark.parametrize(
    "vector",
    [
        "CVSS:4.0/XX:Y",
        "CVSS:4.0/AV:N",
        V4.replace("/SA:N", ""),  # missing base metric
        V4 + "/AV:N",  # repeated metric
        V4.replace("AT:N", "AT:Q"),  # invalid value
        V4 + "/U:Purple",
        "AV:N/AC:L/Au:N/C:P/I:P/A:Z",
        "AV:N/AC:L/Au:N/C:P/I:P/A:P/E:ZZZ",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # v3 without its prefix
    ],
)
def test_malformed_v2_and_v4_vectors_are_rejected(vector):
    with pytest.raises(CvssError):
        parse_vector(vector)


def test_garbage_v4_vector_is_rejected_by_the_api(as_user, lead, assessment):
    r = create(as_user(lead), assessment, cvss_vector="CVSS:4.0/XX:Y", cvss_score=9.3)
    assert r.status_code == 422


# ---------------------------------------------------------------- references
@pytest.mark.parametrize(
    "ref",
    [
        "mailto:security@example.test",
        "//evil.test/x",
        "jav&#x61;script:alert(1)",
        "java script:alert(1)",
        "&#106;avascript:alert(1)",
        "\\\\server\\share",
        "ftp://files.test/x",
    ],
)
def test_obfuscated_or_non_http_references_are_rejected(as_user, lead, assessment, ref):
    r = create(as_user(lead), assessment, severity="low", references=[ref])
    assert r.status_code == 422, ref


@pytest.mark.parametrize(
    "ref",
    ["CVE-2021-44228", "A03:2021-Injection", "CWE-89", "https://owasp.org/x", "RFC 6749 §4.1"],
)
def test_identifiers_and_https_references_are_kept(as_user, lead, assessment, ref):
    r = create(as_user(lead), assessment, severity="low", references=[ref])
    assert r.status_code == 201 and r.json()["references"] == [ref]


# -------------------------------------------------------------------- assets
def test_domain_identity_is_its_host_name_even_with_a_url(as_user, lead, assessment):
    c = as_user(lead)
    base = {"assessment_id": str(assessment.id), "asset_type": "domain"}
    assert c.post(ASSETS, json={**base, "name": "acme.test"}).status_code == 201
    r = c.post(ASSETS, json={**base, "name": "ACME.test.", "url": "https://acme.test/login"})
    assert r.status_code == 409


def test_urls_are_canonicalised_for_identity():
    assert normalize_url("https://exämple.test/a b?q=x y") == (
        "https://xn--exmple-cua.test/a%20b?q=x%20y"
    )
    assert normalize_url("https://a.test/a%20b") == "https://a.test/a%20b"


@pytest.mark.parametrize("url", ["https://exa mple.test/", "https://a..test/", "https://-x.test/"])
def test_urls_with_invalid_hosts_are_rejected(as_user, lead, assessment, url):
    r = as_user(lead).post(
        ASSETS,
        json={"assessment_id": str(assessment.id), "name": "x", "asset_type": "api", "url": url},
    )
    assert r.status_code == 422


def test_unicode_domain_is_stored_as_punycode(as_user, lead, assessment):
    r = as_user(lead).post(
        ASSETS,
        json={"assessment_id": str(assessment.id), "name": "Exämple.test", "asset_type": "domain"},
    )
    assert r.status_code == 201 and r.json()["name"] == "xn--exmple-cua.test"


def test_detaching_findings_refreshes_fingerprint_and_history(as_user, lead, assessment, db):
    c = as_user(lead)
    aid = c.post(
        ASSETS,
        json={"assessment_id": str(assessment.id), "name": "app.acme.test", "asset_type": "host"},
    ).json()["id"]
    v = create(c, assessment, severity="high", asset_id=aid).json()
    before = db.get(Vulnerability, uuid.UUID(v["id"])).fingerprint
    assert c.delete(f"{ASSETS}/{aid}", params={"detach": "true"}).status_code == 204
    db.expire_all()
    after = db.get(Vulnerability, uuid.UUID(v["id"]))
    assert after.asset_id is None and after.fingerprint != before
    assert after.fingerprint == vsvc.fingerprint_for(after)
    history = c.get(f"{VULNS}/{v['id']}").json()["history"]
    assert "deleted; finding kept without it" in history[0]["summary"]


def test_asset_counts_ignore_other_workspaces(as_user, f, org, lead, assessment):
    x = f.asset(assessment, "shared-name", asset_type=AssetType.API)
    f.vuln(assessment, asset_id=x.id)
    other = f.org("Other")
    oa = f.assessment(other)
    f.vuln(oa, Severity.CRITICAL)  # unrelated finding elsewhere
    items = as_user(lead).get(ASSETS, params={"sort": "findings"}).json()["items"]
    assert [(i["name"], i["findings_total"]) for i in items] == [("shared-name", 1)]


# --------------------------------------------------------- list integration
def test_lists_infer_the_workspace_from_the_filtered_assessment_or_asset(as_user, f, lead):
    demo = f.org("Demo", is_demo=True)
    da = f.assessment(demo)
    asset = f.asset(da, "demo.test", asset_type=AssetType.HOST)
    f.vuln(da, asset_id=asset.id)
    c = as_user(lead)  # belongs to Acme, can read the demo workspace
    assert c.get(VULNS, params={"asset_id": str(asset.id)}).json()["total"] == 1
    assert c.get(VULNS, params={"assessment_id": str(da.id)}).json()["total"] == 1
    assert c.get(ASSETS, params={"assessment_id": str(da.id)}).json()["total"] == 1


def test_inferred_workspace_is_still_access_checked(as_user, f, lead):
    other = f.org("Other")
    oa = f.assessment(other)
    asset = f.asset(oa, "o.test", asset_type=AssetType.HOST)
    f.vuln(oa, asset_id=asset.id)
    c = as_user(lead)
    assert c.get(VULNS, params={"asset_id": str(asset.id)}).status_code == 404
    assert c.get(VULNS, params={"assessment_id": str(oa.id)}).status_code == 404
    assert c.get(ASSETS, params={"assessment_id": str(oa.id)}).status_code == 404


# ------------------------------------------------------------------ migration
def test_migration_0004_repairs_duplicate_acceptances_and_host_keys(tmp_path):
    from app.models import Assessment, Asset
    from app.models.enums import AssessmentType

    url = f"sqlite:///{tmp_path / 'm.db'}"
    cfg = Config(str(BACKEND / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND / "alembic"))
    cfg.set_main_option("sqlalchemy.url", url)
    cfg.attributes["skip_logging"] = True
    command.upgrade(cfg, "0003")
    engine = create_engine(url)
    with Session(engine) as s:  # data as it could exist before 0004
        # Only the columns that existed then (later migrations add more).
        o = SimpleNamespace(id=uuid.uuid4())
        s.execute(
            sa.table("organizations", sa.column("id", sa.Uuid), sa.column("name"),
                     sa.column("slug"), sa.column("is_demo"), sa.column("created_at"),
                     sa.column("updated_at"))
            .insert()
            .values(id=o.id, name="O", slug="o", is_demo=False,
                    created_at=datetime.now(UTC), updated_at=datetime.now(UTC))
        )  # fmt: skip
        a = Assessment(
            organization_id=o.id,
            name="A",
            client_name="C",
            assessment_type=AssessmentType.WEB_APPLICATION,
        )
        s.add(a)
        s.flush()
        now = datetime.now(UTC)
        # Core insert: only columns that existed at 0003 (later phases add more).
        vid = s.execute(
            Vulnerability.__table__.insert()
            .values(
                assessment_id=a.id,
                finding_ref="VX-0001",
                title="T",
                severity=Severity.LOW,
                status=FindingStatus.ACCEPTED_RISK,
                first_seen_at=now,
                last_seen_at=now,
            )
            .returning(Vulnerability.__table__.c.id)
        ).scalar_one()
        # Core insert again: risk_acceptances gains columns in 0009.
        ra = RiskAcceptance.__table__
        new_id = uuid.uuid4()
        for rid, note, at in (
            (uuid.uuid4(), "old", datetime(2026, 1, 1, tzinfo=UTC)),
            (new_id, "new", datetime(2026, 2, 1, tzinfo=UTC)),
        ):
            s.execute(
                ra.insert().values(
                    id=rid,
                    assessment_id=a.id,
                    vulnerability_id=vid,
                    justification=note,
                    accepted_at=at,
                )
            )
        for name, key in (("acme.test", "https://acme.test"), ("b.test", "b.test")):
            s.add(
                Asset(assessment_id=a.id, name=name, asset_type=AssetType.DOMAIN, natural_key=key)
            )
        s.commit()
    command.upgrade(cfg, "head")
    with Session(engine) as s:
        active = s.scalars(select(RiskAcceptance).where(RiskAcceptance.revoked_at.is_(None))).all()
        keys = dict(s.execute(select(Asset.name, Asset.natural_key)).all())
    assert [r.id for r in active] == [new_id]  # newest kept, older one revoked
    assert keys == {"acme.test": "acme.test", "b.test": "b.test"}
    command.downgrade(cfg, "0003")
    engine.dispose()


def test_audit_entries_for_detached_findings_are_assessment_scoped(as_user, lead, assessment, db):
    c = as_user(lead)
    aid = c.post(
        ASSETS,
        json={"assessment_id": str(assessment.id), "name": "h.acme.test", "asset_type": "host"},
    ).json()["id"]
    create(c, assessment, severity="low", asset_id=aid)
    c.delete(f"{ASSETS}/{aid}", params={"detach": "true"})
    rows = db.scalars(
        select(AuditLog).where(AuditLog.summary.like("%finding kept without it%"))
    ).all()
    assert len(rows) == 1 and rows[0].assessment_id == assessment.id
