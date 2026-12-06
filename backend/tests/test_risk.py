"""Phase 8: risk intelligence engine — the scoring model, the API, official CVSS
left untouched, attack-path risk, risk context, acceptance expiry and renewal."""

from __future__ import annotations

import os
import threading
import time
import uuid
from datetime import UTC, date, datetime, timedelta

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import (
    AuditLog,
    FindingRiskContext,
    RiskAcceptance,
    Vulnerability,
)
from app.models.enums import (
    AssessmentStatus,
    AuthRequirement,
    BusinessImpact,
    Criticality,
    DataSensitivity,
    ExploitMaturity,
    Exposure,
    FindingStatus,
    GraphNodeType,
    GraphRelationshipType,
    MemberRole,
    Severity,
    UserRole,
    ValidationStatus,
)
from app.schemas.risk import RenewIn
from app.services.access import Principal
from app.services.risk import engine, model
from app.services.risk.acceptance import state_of
from app.services.risk.model import MODEL_VERSION, RiskInput, score

API = "/api/v1"
V3 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
pg_only = pytest.mark.skipif(
    not os.environ.get("TEST_DATABASE_URL"), reason="concurrent writers need PostgreSQL"
)


# ------------------------------------------------------------------ fixtures
@pytest.fixture()
def team(f, db):
    org = f.org("Acme")
    a = f.assessment(org, "Portal VAPT")
    people = {
        "manager": f.user(org, "Max", UserRole.SECURITY_MANAGER),
        "lead": f.user(org, "Lea", UserRole.SECURITY_ANALYST),
        "tester": f.user(org, "Tom", UserRole.SECURITY_ANALYST),
        "reviewer": f.user(org, "Rae", UserRole.SECURITY_ANALYST),
        "observer": f.user(org, "Vic", UserRole.VIEWER),
    }
    for who, role in [
        ("lead", MemberRole.LEAD),
        ("tester", MemberRole.TESTER),
        ("reviewer", MemberRole.REVIEWER),
        ("observer", MemberRole.OBSERVER),
    ]:
        f.member(a, people[who], role)
    portal = f.asset(
        a,
        "portal.example.test",
        business_criticality=Criticality.CRITICAL,
        exposure=Exposure.INTERNET,
    )
    intranet = f.asset(
        a, "intra.example.test", business_criticality=Criticality.LOW, exposure=Exposure.INTERNAL
    )
    sqli = f.vuln(
        a,
        Severity.CRITICAL,
        title="SQL injection in login",
        asset_id=portal.id,
        cvss_version="3.1",
        cvss_score=9.8,
        cvss_vector=V3,
        status=FindingStatus.CONFIRMED,
    )
    xss = f.vuln(a, Severity.MEDIUM, title="Reflected XSS", asset_id=intranet.id)
    info = f.vuln(a, Severity.LOW, title="Server banner", cvss_version="3.1", cvss_score=3.1)
    fixed = f.vuln(a, Severity.HIGH, title="Old bug", status=FindingStatus.FIXED, cvss_score=8.1)
    f.evidence(a, "Burp request", vulnerability_id=sqli.id)
    db.commit()
    return a, people, {"sqli": sqli, "xss": xss, "info": info, "fixed": fixed, "portal": portal}


def risk(c, v):
    return c.get(f"{API}/vulnerabilities/{v.id}/risk")


def put_ctx(c, v, **body):
    return c.put(f"{API}/vulnerabilities/{v.id}/risk/context", json=body)


def factor(body, key):
    return next(x for x in body["factors"] if x["key"] == key)


def official(db, v):
    db.expire_all()
    row = db.get(Vulnerability, v.id)
    return (row.cvss_score, row.cvss_version, row.cvss_vector, row.severity, row.updated_at)


# --------------------------------------------------------------- pure model
def test_weights_add_up_to_100_and_bands_are_ordered():
    assert sum(model.MAX_POINTS.values()) == 100
    floors = [b[0] for b in model.BANDS]
    assert floors == sorted(floors, reverse=True) and floors[-1] == 0


def test_every_input_recorded_gives_the_documented_sum():
    r = score(
        RiskInput(
            status=FindingStatus.CONFIRMED,
            severity=Severity.CRITICAL,
            cvss_version="3.1",
            cvss_score=9.8,
            cvss_vector=V3,
            has_asset=True,
            criticality=Criticality.CRITICAL,
            exposure=Exposure.INTERNET,
            evidence_count=2,
            exploit_maturity=ExploitMaturity.FUNCTIONAL,
            data_sensitivity=DataSensitivity.REGULATED,
            business_impact=BusinessImpact.CRITICAL,
            path_status=ValidationStatus.EVIDENCE_CONFIRMED,
            on_paths=1,
        )
    )
    pts = {x.key: x.points for x in r.factors}
    assert pts == {
        "severity": 39.2,
        "criticality": 12,
        "exposure": 10,
        "exploitability": 10,  # functional 6 + evidence 2 + confirmed 2
        "authentication": 6,
        "sensitive_data": 6,
        "business_impact": 8,
        "attack_path": 6,
    }
    assert r.score == round(sum(pts.values()), 1) == 97.2
    assert (r.band.code, r.recorded, r.note) == ("P1", 8, None)
    assert all(x.points <= x.max_points for x in r.factors)


def test_unrecorded_factors_add_nothing_and_are_named():
    r = score(RiskInput(status=FindingStatus.OPEN, severity=Severity.HIGH))
    assert r.score == 32.0  # only the severity band's midpoint (8.0 → 32 points)
    sev = next(x for x in r.factors if x.key == "severity")
    assert sev.source == "severity" and "No CVSS score" in sev.detail
    assert r.recorded == 1 and "floor" in r.note
    assert all(x.points == 0 and not x.recorded for x in r.factors if x.key != "severity")


def test_exploitability_counts_as_recorded_only_with_the_maturity():
    """Review fix: evidence alone marked the factor recorded, hiding that up to
    8 points were unknown (and dropping the "floor" note)."""
    full = dict(
        status=FindingStatus.CONFIRMED, severity=Severity.HIGH, cvss_score=8.0, cvss_vector=V3,
        has_asset=True, criticality=Criticality.HIGH, exposure=Exposure.INTERNET,
        evidence_count=1, data_sensitivity=DataSensitivity.INTERNAL,
        business_impact=BusinessImpact.LOW, in_graph=True,
    )  # fmt: skip
    r = score(RiskInput(**full))
    ex = next(x for x in r.factors if x.key == "exploitability")
    assert (ex.points, ex.recorded, ex.source) == (4, False, "evidence")
    assert r.missing == ("exploitability",) and "floor" in r.note
    r = score(RiskInput(**full, exploit_maturity=ExploitMaturity.NONE))
    assert r.missing == () and r.note is None and r.recorded == 8


def test_the_path_factor_tells_not_in_the_graph_from_on_no_path():
    """Review fix: "not on a path" was reported as a missing input even when the
    graph shows the finding and no path runs through it."""
    base = dict(status=FindingStatus.OPEN, severity=Severity.HIGH)
    outside = next(x for x in score(RiskInput(**base)).factors if x.key == "attack_path")
    inside = next(
        x for x in score(RiskInput(**base, in_graph=True)).factors if x.key == "attack_path"
    )
    assert (outside.recorded, outside.detail) == (False, "Not in the attack graph")
    assert (inside.recorded, inside.points) == (True, 0) and "no potential" in inside.detail


@pytest.mark.parametrize(
    "status", [FindingStatus.FALSE_POSITIVE, FindingStatus.FIXED, FindingStatus.CLOSED]
)
def test_findings_that_are_not_live_are_not_scored(status):
    r = score(RiskInput(status=status, severity=Severity.CRITICAL, cvss_score=10.0))
    assert (r.live, r.score, r.band, r.factors) == (False, None, None, [])


@pytest.mark.parametrize(
    ("version", "vector", "expected"),
    [
        ("3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", AuthRequirement.NONE),
        ("3.0", "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", AuthRequirement.USER),
        ("3.1", "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", AuthRequirement.ADMIN),
        (
            "4.0",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            AuthRequirement.USER,
        ),
        ("2.0", "AV:N/AC:L/Au:N/C:P/I:P/A:P", AuthRequirement.NONE),
        ("2.0", "AV:N/AC:L/Au:M/C:P/I:P/A:P", AuthRequirement.ADMIN),
        (None, None, None),
    ],
)
def test_login_requirement_is_read_from_the_vector(version, vector, expected):
    assert model.authentication_from_vector(version, vector) == expected


def test_the_analysts_login_entry_overrides_the_vector():
    base = dict(status=FindingStatus.OPEN, severity=Severity.HIGH, cvss_vector=V3)
    from_vec = next(x for x in score(RiskInput(**base)).factors if x.key == "authentication")
    own = next(
        x
        for x in score(RiskInput(**base, authentication=AuthRequirement.ADMIN)).factors
        if x.key == "authentication"
    )
    assert (from_vec.points, from_vec.source) == (6, "cvss_vector")
    assert (own.points, own.source) == (0, "analyst")


@pytest.mark.parametrize(
    ("value", "band"), [(100, "P1"), (75, "P1"), (74.9, "P2"), (55, "P2"), (35, "P3"), (34.9, "P4")]
)
def test_band_boundaries(value, band):
    assert model.band_for(value).code == band


def test_path_risk_is_the_worst_finding_weighted_by_validation():
    assert model.path_risk([], ValidationStatus.EVIDENCE_CONFIRMED) is None
    assert model.path_risk([40, 80], ValidationStatus.EVIDENCE_CONFIRMED)[0] == 80
    assert model.path_risk([40, 80], ValidationStatus.ANALYST_VALIDATED)[0] == 72
    assert model.path_risk([40, 80], ValidationStatus.UNVERIFIED)[0] == 48
    # An AI suggestion never weighs more than an unverified path.
    assert model.path_risk([80], ValidationStatus.AI_SUGGESTED)[0] == 40


def test_acceptance_states():
    now = datetime(2026, 6, 1, 12, tzinfo=UTC)
    assert state_of(None, now) == ("active", None)
    assert state_of(now - timedelta(seconds=1), now) == ("expired", 0)
    assert state_of(now + timedelta(days=10), now) == ("expiring", 10)
    assert state_of(now + timedelta(days=31), now) == ("active", 31)


# ------------------------------------------------------------- finding risk
def test_finding_risk_shows_factors_next_to_the_official_cvss(as_user, team):
    a, people, v = team
    body = risk(as_user(people["observer"]), v["sqli"]).json()
    assert body["official"] == {
        "score": 9.8,
        "version": "3.1",
        "vector": V3,
        "severity": "critical",
        "severity_matches_cvss": True,
    }
    assert factor(body, "severity")["source"] == "official_cvss"
    assert factor(body, "criticality")["points"] == 12
    assert factor(body, "exposure")["points"] == 10
    exploit = factor(body, "exploitability")
    assert exploit["points"] == 4 and "1 evidence item" in exploit["detail"]
    # Evidence and confirmation add points, but the maturity is still unknown.
    assert (exploit["recorded"], exploit["source"]) == (False, "evidence")
    assert factor(body, "authentication")["source"] == "cvss_vector"
    assert body["score"] == round(sum(x["points"] for x in body["factors"]), 1) == 71.2
    assert body["band"] == {"code": "P2", "label": "High"}
    assert body["recorded"] == 4 and body["total"] == 8  # exploit maturity not recorded
    assert body["model_version"] == MODEL_VERSION
    assert body["can_edit"] is False  # observers read only
    assert body["stored"] == {
        "score": None,
        "model_version": None,
        "calculated_at": None,
        "stale": True,
    }


def test_a_finding_that_is_not_live_has_no_score(as_user, team):
    a, people, v = team
    body = risk(as_user(people["tester"]), v["fixed"]).json()
    assert body["live"] is False and body["score"] is None and "fixed" in body["note"]


def test_context_is_recorded_scored_audited_and_snapshotted(as_user, team, db):
    a, people, v = team
    before = official(db, v["xss"])
    c = as_user(people["reviewer"])  # reviewers judge risk, like status changes
    r = put_ctx(
        c,
        v["xss"],
        data_sensitivity="regulated",
        exploit_maturity="weaponised",
        business_impact="high",
        authentication="none",
        note="Customer PII on this page.",
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert factor(body, "sensitive_data")["points"] == 6
    assert factor(body, "exploitability")["points"] == 8
    assert factor(body, "business_impact")["points"] == 6
    assert (
        factor(body, "authentication") | {}
        and factor(body, "authentication")["source"] == "analyst"
    )
    assert body["context"]["updated_by"] == "Rae"
    assert body["stored"]["score"] == body["score"] and body["stored"]["stale"] is False
    log = db.scalar(select(AuditLog).where(AuditLog.action == "risk.context_updated"))
    assert set(log.details["changes"]) == {
        "data_sensitivity",
        "exploit_maturity",
        "business_impact",
        "authentication",
        "note",
    }
    # Replacing with nulls clears them ("not recorded").
    body = put_ctx(c, v["xss"]).json()
    assert factor(body, "sensitive_data")["recorded"] is False
    assert body["context"]["data_sensitivity"] is None
    # Unchanged context: no second audit entry.
    put_ctx(c, v["xss"])
    n = db.scalar(select(func.count()).where(AuditLog.action == "risk.context_updated"))
    assert n == 2
    assert official(db, v["xss"]) == before


def test_context_input_validation(as_user, team):
    a, people, v = team
    c = as_user(people["tester"])
    assert put_ctx(c, v["xss"], data_sensitivity="top-secret").status_code == 422
    assert put_ctx(c, v["xss"], score=99).status_code == 422  # no score can be set by hand
    assert put_ctx(c, v["xss"], note="x" * 501).status_code == 422
    assert put_ctx(c, v["xss"], note="bad\x00note").status_code == 422


def test_rights_archived_demo_and_other_workspaces(as_user, team, f, db):
    a, people, v = team
    assert put_ctx(as_user(people["observer"]), v["xss"]).status_code == 403
    assert (
        as_user(people["observer"]).post(f"{API}/assessments/{a.id}/risk/recalculate").status_code
        == 403
    )
    other = f.org("Other")
    outsider = f.user(other, "Oz", UserRole.ADMINISTRATOR)
    demo = f.org("Demo", is_demo=True)
    da = f.assessment(demo, "Demo app")
    dv = f.vuln(da, title="demo finding")
    db.commit()
    c = as_user(outsider)
    for url in (
        f"/vulnerabilities/{v['sqli'].id}/risk",
        f"/vulnerabilities/{v['sqli'].id}/risk/acceptances",
        f"/assessments/{a.id}/risk/summary",
        f"/assessments/{a.id}/risk/findings",
        f"/assessments/{a.id}/risk/paths",
        f"/assessments/{a.id}/risk/acceptances",
    ):
        assert c.get(API + url).status_code == 404, url
    assert put_ctx(c, v["sqli"]).status_code == 404
    assert c.post(f"{API}/assessments/{a.id}/risk/recalculate").status_code == 404
    renew = {"justification": "ten characters at least"}
    assert c.post(f"{API}/vulnerabilities/{v['sqli'].id}/risk/acceptance/renew", json=renew).status_code == 404  # fmt: skip
    # Demo: readable, never writable.
    m = as_user(people["manager"])
    assert risk(m, dv).status_code == 200
    assert put_ctx(m, dv).status_code == 403
    assert m.post(f"{API}/assessments/{da.id}/risk/recalculate").status_code == 403
    # Archived: 409 for writes, reads still work.
    a.status = AssessmentStatus.ARCHIVED
    db.commit()
    t = as_user(people["tester"])
    assert put_ctx(t, v["xss"]).status_code == 409
    assert t.post(f"{API}/assessments/{a.id}/risk/recalculate").status_code == 409
    assert risk(t, v["xss"]).status_code == 200


def test_a_merged_duplicate_points_to_the_kept_finding(as_user, team, f, db):
    a, people, v = team
    dup = f.vuln(a, Severity.CRITICAL, title="dup", duplicate_of_id=v["sqli"].id)
    f.evidence(a, "dup evidence", vulnerability_id=dup.id)
    db.commit()
    c = as_user(people["tester"])
    body = risk(c, dup).json()
    assert body["live"] is False and v["sqli"].finding_ref in body["note"]
    assert put_ctx(c, dup).status_code == 409
    # Its evidence counts on the kept finding.
    assert "2 evidence item" in factor(risk(c, v["sqli"]).json(), "exploitability")["detail"]
    refs = [
        i["finding_ref"] for i in c.get(f"{API}/assessments/{a.id}/risk/findings").json()["items"]
    ]
    assert dup.finding_ref not in refs


# ------------------------------------------------------- official CVSS kept
def test_no_risk_operation_changes_the_official_cvss_or_severity(as_user, team, db):
    """Roadmap acceptance criterion: the official score is never modified."""
    a, people, v = team
    v["xss"].severity = Severity.CRITICAL  # an analyst's severity override
    v["xss"].cvss_version, v["xss"].cvss_score = "3.1", 4.3
    db.commit()
    c = as_user(people["lead"])
    before = {k: official(db, x) for k, x in v.items() if k != "portal"}
    put_ctx(c, v["sqli"], exploit_maturity="weaponised", business_impact="critical")
    c.post(f"{API}/assessments/{a.id}/risk/recalculate")
    c.post(
        f"{API}/vulnerabilities/{v['info'].id}/status",
        json={
            "status": "accepted_risk",
            "note": "Accepted for the pilot phase.",
            "expires_on": str(date.today() + timedelta(days=30)),
        },  # fmt: skip
    )
    after_info = official(db, v["info"])
    c.post(
        f"{API}/vulnerabilities/{v['info'].id}/risk/acceptance/renew",
        json={"justification": "Reviewed again: still acceptable."},
    )
    for k, x in v.items():
        if k == "portal":
            continue
        now = official(db, x)
        if k == "info":  # its status changed (updated_at moves); CVSS fields must not
            assert now[:4] == before[k][:4] and now == after_info
        else:
            assert now == before[k], k
    body = risk(c, v["xss"]).json()
    assert body["official"]["severity"] == "critical"
    assert body["official"]["severity_matches_cvss"] is False
    assert factor(body, "severity")["points"] == 17.2  # from the official 4.3, not the override


# -------------------------------------------------------------- assessment
def test_ranked_list_sorts_filters_and_pages(as_user, team):
    a, people, v = team
    c = as_user(people["observer"])
    url = f"{API}/assessments/{a.id}/risk/findings"
    body = c.get(url).json()
    assert [i["finding_ref"] for i in body["items"]] == [
        v["sqli"].finding_ref,
        v["xss"].finding_ref,
        v["info"].finding_ref,
    ]  # the fixed finding is left out
    scores = [i["score"] for i in body["items"]]
    assert scores == sorted(scores, reverse=True)
    assert body["items"][0]["official_cvss"] == 9.8 and body["items"][0]["asset"]
    assert c.get(url, params={"include_not_live": "true"}).json()["total"] == 4
    assert c.get(url, params={"band": "P2"}).json()["total"] == 1
    assert c.get(url, params={"q": "xss"}).json()["items"][0]["title"] == "Reflected XSS"
    page = c.get(url, params={"page_size": 2, "page": 2}).json()
    assert page["total"] == 3 and len(page["items"]) == 1
    cvss = [i["official_cvss"] for i in c.get(url, params={"sort": "cvss"}).json()["items"]]
    assert cvss[0] == 9.8
    assert c.get(url, params={"band": "P9"}).status_code == 422
    assert c.get(url, params={"page_size": 101}).status_code == 422


def test_recalculation_saves_snapshots_without_editing_findings(as_user, team, db):
    a, people, v = team
    c = as_user(people["tester"])
    summary = c.get(f"{API}/assessments/{a.id}/risk/summary").json()
    assert summary["stale"] == 3 and summary["last_calculated_at"] is None  # not the fixed one
    before = official(db, v["sqli"])
    out = c.post(f"{API}/assessments/{a.id}/risk/recalculate")
    assert out.status_code == 200
    assert out.json() | {"calculated_at": None} == {
        "model_version": MODEL_VERSION,
        "scored": 3,
        "not_live": 1,
        "changed": 3,  # the fixed finding had no saved score and still has none
        "calculated_at": None,
    }
    db.expire_all()
    row = db.get(Vulnerability, v["sqli"].id)
    assert row.contextual_risk_score == 71.2 and row.risk_model_version == MODEL_VERSION
    assert db.get(Vulnerability, v["fixed"].id).contextual_risk_score is None
    assert official(db, v["sqli"]) == before  # updated_at too: a snapshot is not an edit
    summary = c.get(f"{API}/assessments/{a.id}/risk/summary").json()
    assert summary["stale"] == 0 and summary["last_calculated_at"]
    assert c.post(f"{API}/assessments/{a.id}/risk/recalculate").json()["changed"] == 0
    assert db.scalar(select(func.count()).where(AuditLog.action == "risk.recalculated")) == 2
    # A change to the asset makes the saved score stale again.
    v["portal"].exposure = Exposure.INTERNAL
    db.commit()
    assert c.get(f"{API}/assessments/{a.id}/risk/summary").json()["stale"] == 1


def test_summary_counts(as_user, team):
    a, people, v = team
    s = as_user(people["observer"]).get(f"{API}/assessments/{a.id}/risk/summary").json()
    assert s["findings"] == 4 and s["scored"] == 3 and s["not_live"] == 1
    assert sum(s["by_band"].values()) == 3 and s["by_band"]["P2"] == 1
    assert sum(b["count"] for b in s["distribution"]) == 3
    assert s["unrecorded"]["business_impact"] == 3
    assert s["unrecorded"]["criticality"] == 1  # the banner finding has no asset
    assert s["can_recalculate"] is False
    assert s["acceptances"] == {"active": 0, "expiring": 0, "expired": 0}


# ------------------------------------------------------------ attack paths
def _path(f, a, v, status):
    entry = f.node(a, "Internet", GraphNodeType.ENTRY_POINT, is_entry_point=True)
    vuln = f.node(a, "SQLi", GraphNodeType.VULNERABILITY, vulnerability_id=v.id)
    data = f.node(a, "Customer DB", GraphNodeType.SENSITIVE_RESOURCE, is_sensitive_resource=True)
    f.rel(a, entry, vuln, status, relationship_type=GraphRelationshipType.REACHES)
    f.rel(a, vuln, data, ValidationStatus.ANALYST_VALIDATED,
          relationship_type=GraphRelationshipType.EXPLOITS)  # fmt: skip


def test_attack_path_factor_and_path_risk(as_user, team, f, db):
    a, people, v = team
    _path(f, a, v["sqli"], ValidationStatus.UNVERIFIED)
    db.commit()
    c = as_user(people["observer"])
    body = risk(c, v["sqli"]).json()
    ap = factor(body, "attack_path")
    assert ap["points"] == 2 and ap["recorded"] and "not an exploit" in ap["detail"]
    paths = c.get(f"{API}/assessments/{a.id}/risk/paths").json()
    assert paths["total"] == 1 and paths["capped"] is False
    p = paths["items"][0]
    assert p["status"] == "unverified" and p["weight"] == 0.6
    assert p["labels"] == ["Internet", "SQLi", "Customer DB"]
    assert p["findings"][0]["finding_ref"] == v["sqli"].finding_ref
    assert p["score"] == round(body["score"] * 0.6, 1)
    s = c.get(f"{API}/assessments/{a.id}/risk/summary").json()
    assert s["paths"]["total"] == 1


def test_a_path_through_a_finding_that_is_not_live_does_not_count(as_user, team, f, db):
    a, people, v = team
    _path(f, a, v["fixed"], ValidationStatus.ANALYST_VALIDATED)
    db.commit()
    c = as_user(people["observer"])
    assert c.get(f"{API}/assessments/{a.id}/risk/paths").json()["total"] == 0


def test_paths_of_another_assessment_never_count(as_user, team, f, db):
    a, people, v = team
    other = f.assessment(f.org("Elsewhere"), "Other")
    ov = f.vuln(other, Severity.CRITICAL, title="other finding")
    _path(f, other, ov, ValidationStatus.EVIDENCE_CONFIRMED)
    db.commit()
    c = as_user(people["observer"])
    assert factor(risk(c, v["sqli"]).json(), "attack_path")["recorded"] is False
    assert c.get(f"{API}/assessments/{a.id}/risk/paths").json()["total"] == 0


# ------------------------------------------------------------- acceptances
def _accept(c, v, days=None, note="Compensating control in place."):
    body = {"status": "accepted_risk", "note": note}
    if days is not None:
        body["expires_on"] = str(datetime.now(UTC).date() + timedelta(days=days))
    return c.post(f"{API}/vulnerabilities/{v.id}/status", json=body)


def test_accepting_with_an_expiry(as_user, team, db):
    a, people, v = team
    c = as_user(people["tester"])
    r = _accept(c, v["xss"], days=10)
    assert r.status_code == 200, r.text
    ra = r.json()["risk_acceptance"]
    assert ra["state"] == "expiring" and ra["days_left"] in (10, 11)
    assert ra["expires_at"].startswith(str(datetime.now(UTC).date() + timedelta(days=10)))
    assert ra["expires_at"].endswith(("23:59:59Z", "23:59:59+00:00"))
    log = db.scalar(select(AuditLog).where(AuditLog.action == "vulnerability.status_changed"))
    assert "expires_at" in log.details


def test_expiry_validation(as_user, team):
    a, people, v = team
    c = as_user(people["tester"])
    assert _accept(c, v["xss"], days=-1).status_code == 422
    assert _accept(c, v["xss"], days=800).status_code == 422
    r = c.post(
        f"{API}/vulnerabilities/{v['xss'].id}/status",
        json={"status": "confirmed", "expires_on": "2030-01-01"},
    )
    assert r.status_code == 422 and "accepting a risk" in r.text
    assert _accept(c, v["xss"], days=0).status_code == 200  # today is allowed


def test_leaving_accepted_risk_records_why_the_acceptance_ended(as_user, team, db):
    a, people, v = team
    c = as_user(people["tester"])
    _accept(c, v["xss"])
    c.post(f"{API}/vulnerabilities/{v['xss'].id}/status", json={"status": "open"})
    hist = c.get(f"{API}/vulnerabilities/{v['xss'].id}/risk/acceptances").json()["items"]
    assert len(hist) == 1
    assert hist[0]["ended_reason"] == "status_changed" and hist[0]["ended_by"] == "Tom"
    assert hist[0]["state"] is None


def test_renewal_keeps_the_old_acceptance_and_starts_a_new_one(as_user, team, db):
    a, people, v = team
    c = as_user(people["reviewer"])
    _accept(c, v["xss"], days=5)
    url = f"{API}/vulnerabilities/{v['xss'].id}/risk/acceptance/renew"
    assert c.post(url, json={"justification": "short"}).status_code == 422
    assert c.post(url, json={"justification": "x" * 20, "extra": 1}).status_code == 422
    until = datetime.now(UTC).date() + timedelta(days=90)
    r = c.post(url, json={"justification": "Reviewed with the owner: still acceptable.", "expires_on": str(until)})  # fmt: skip
    assert r.status_code == 200, r.text
    assert r.json()["acceptance"]["state"] == "active"
    hist = c.get(f"{API}/vulnerabilities/{v['xss'].id}/risk/acceptances").json()["items"]
    assert [h["ended_reason"] for h in hist] == [None, "renewed"]
    assert hist[0]["justification"].startswith("Reviewed with the owner")
    active = db.scalars(
        select(RiskAcceptance).where(
            RiskAcceptance.vulnerability_id == v["xss"].id, RiskAcceptance.revoked_at.is_(None)
        )
    ).all()
    assert len(active) == 1
    assert db.scalar(select(func.count()).where(AuditLog.action == "risk.acceptance_renewed")) == 1
    # Only an accepted risk can be renewed; observers can't.
    assert c.post(f"{API}/vulnerabilities/{v['sqli'].id}/risk/acceptance/renew", json={"justification": "x" * 20}).status_code == 409  # fmt: skip
    assert (
        as_user(people["observer"]).post(url, json={"justification": "x" * 20}).status_code == 403
    )


def test_acceptance_list_puts_expired_first_and_counts_states(as_user, team, f, db):
    a, people, v = team
    now = datetime.now(UTC)
    extra = [f.vuln(a, Severity.LOW, title=f"acc {i}", status=FindingStatus.ACCEPTED_RISK) for i in range(3)]  # fmt: skip
    for vv, exp in zip(
        extra, (now - timedelta(days=2), now + timedelta(days=5), None), strict=True
    ):
        db.add(
            RiskAcceptance(
                assessment_id=a.id,
                vulnerability_id=vv.id,
                justification="Accepted in the test fixture.",
                accepted_at=now - timedelta(days=30),
                expires_at=exp,
            )
        )
    db.commit()
    c = as_user(people["observer"])
    body = c.get(f"{API}/assessments/{a.id}/risk/acceptances").json()
    assert [i["state"] for i in body["items"]] == ["expired", "expiring", "active"]
    assert body["counts"] == {"active": 1, "expiring": 1, "expired": 1}
    expired = c.get(f"{API}/assessments/{a.id}/risk/acceptances", params={"state": "expired"})
    assert [i["title"] for i in expired.json()["items"]] == ["acc 0"]
    detail = c.get(f"{API}/vulnerabilities/{extra[0].id}").json()
    assert detail["risk_acceptance"]["state"] == "expired"
    # Expiry never changes the finding's status by itself.
    db.expire_all()
    assert db.get(Vulnerability, extra[0].id).status == FindingStatus.ACCEPTED_RISK
    s = c.get(f"{API}/assessments/{a.id}/risk/summary").json()
    assert s["acceptances"] == {"active": 1, "expiring": 1, "expired": 1}


@pg_only
def test_concurrent_renewals_leave_exactly_one_active_acceptance(team, db):
    a, people, v = team
    vv = v["xss"]
    vv.status = FindingStatus.ACCEPTED_RISK
    db.add(
        RiskAcceptance(
            assessment_id=a.id,
            vulnerability_id=vv.id,
            justification="Initial acceptance in the test.",
            accepted_at=datetime.now(UTC),
        )
    )
    db.commit()
    errors: list[BaseException] = []
    barrier = threading.Barrier(6)

    def go():
        sess = Session(bind=db.get_bind(), autoflush=False)
        try:
            u = sess.get(type(people["tester"]), people["tester"].id)
            barrier.wait(5)
            engine.renew_acceptance(
                sess, Principal(user=u, session=None), vv.id,
                RenewIn(justification="Renewed concurrently in a test."),
            )  # fmt: skip
            sess.commit()
        except BaseException as exc:  # noqa: BLE001 - collected and asserted below
            errors.append(exc)
            sess.rollback()
        finally:
            sess.close()

    threads = [threading.Thread(target=go) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(20)
    assert errors == []
    db.expire_all()
    rows = db.scalars(select(RiskAcceptance).where(RiskAcceptance.vulnerability_id == vv.id)).all()
    assert len(rows) == 7 and sum(r.revoked_at is None for r in rows) == 1
    assert sum(r.revoked_reason == "renewed" for r in rows) == 6


# --------------------------------------------------------------- dashboard
def test_dashboard_shows_saved_contextual_risk_apart_from_cvss(as_user, team, db):
    a, people, v = team
    m = as_user(people["manager"])
    url = f"{API}/workspaces/{a.organization_id}/dashboard"
    cr = m.get(url).json()["contextual_risk"]
    assert cr["kind"] == "contextual_risk" and cr["not_calculated"] == 3
    assert sum(cr["by_band"].values()) == 0 and cr["last_calculated_at"] is None
    m.post(f"{API}/assessments/{a.id}/risk/recalculate")
    body = m.get(url).json()
    cr = body["contextual_risk"]
    assert cr["not_calculated"] == 0 and sum(cr["by_band"].values()) == 3
    assert cr["model_version"] == MODEL_VERSION and cr["stale_model"] == 0
    assert body["cvss_distribution"]["kind"] == "official_cvss"


# -------------------------------------------------------------------- demo
def test_demo_workspace_has_risk_context_scores_and_acceptances(db, as_user, f):
    from app.services.demo_seed import seed_demo_workspace

    org = seed_demo_workspace(db)
    db.commit()
    accepted = db.scalar(
        select(func.count()).where(Vulnerability.status == FindingStatus.ACCEPTED_RISK)
    )
    active = db.scalars(select(RiskAcceptance).where(RiskAcceptance.revoked_at.is_(None))).all()
    assert len(active) == accepted > 0  # every accepted risk has its acceptance
    states = {state_of(r.expires_at.replace(tzinfo=UTC))[0] for r in active}
    assert "expired" in states or len(active) < 3
    assert db.scalar(select(func.count()).select_from(FindingRiskContext)) > 0
    unsaved = db.scalar(
        select(func.count()).where(
            Vulnerability.status.in_(
                [FindingStatus.OPEN, FindingStatus.CONFIRMED, FindingStatus.RETEST_REQUIRED]
            ),
            Vulnerability.contextual_risk_score.is_(None),
        )
    )
    assert unsaved == 0
    viewer = f.user(f.org("Acme"), "Vic", UserRole.VIEWER)
    db.commit()
    c = as_user(viewer)
    some = db.scalar(select(Vulnerability).where(Vulnerability.assessment_id.is_not(None)))
    assert risk(c, some).status_code == 200
    assert put_ctx(c, some).status_code == 403
    assert org.is_demo


def test_ids_that_do_not_exist_are_404(as_user, team):
    a, people, v = team
    c = as_user(people["manager"])
    assert c.get(f"{API}/vulnerabilities/{uuid.uuid4()}/risk").status_code == 404
    assert c.get(f"{API}/assessments/{uuid.uuid4()}/risk/summary").status_code == 404


def test_writes_need_the_csrf_token_put_included(as_user, team):
    a, people, v = team
    c = as_user(people["tester"])
    token = c.headers.pop("X-CSRF-Token")
    assert put_ctx(c, v["xss"], business_impact="high").status_code == 403
    assert c.post(f"{API}/assessments/{a.id}/risk/recalculate").status_code == 403
    c.headers["X-CSRF-Token"] = token
    assert put_ctx(c, v["xss"], business_impact="high").status_code == 200


def test_the_frontend_explains_the_same_weights_as_the_model():
    """The risk page lists each factor's maximum; it must match the model."""
    import re
    from pathlib import Path

    ts = Path(__file__).resolve().parents[2] / "frontend/src/features/risk/riskLabels.ts"
    if not ts.exists():
        pytest.skip("frontend sources not present")
    shown = {
        label: int(n)
        for label, n in re.findall(r'\["([A-Za-z ]+)", (\d+), "', ts.read_text(encoding="utf-8"))
    }
    assert shown == {model.LABELS[k]: v for k, v in model.MAX_POINTS.items()}


# ------------------------------------------------------------------- cache
def test_views_are_reused_until_any_input_changes(as_user, team, f, db, monkeypatch):
    a, people, v = team
    builds = []
    real = engine._gather

    def counting(db_, aid, only=None):
        if only is None:
            builds.append(aid)
        return real(db_, aid, only)

    monkeypatch.setattr(engine, "_gather", counting)
    c = as_user(people["tester"])
    s = f"{API}/assessments/{a.id}/risk/summary"
    c.get(s), c.get(f"{API}/assessments/{a.id}/risk/findings"), c.get(f"{API}/assessments/{a.id}/risk/paths")  # fmt: skip
    assert len(builds) == 1  # one calculation serves all three views

    def changed(step, expected=1):
        before = len(builds)
        step()
        db.commit()
        c.get(s)
        return len(builds) == before + expected

    assert changed(lambda: setattr(v["portal"], "business_criticality", Criticality.LOW))
    assert changed(lambda: f.evidence(a, "more", vulnerability_id=v["xss"].id))
    assert changed(lambda: put_ctx(c, v["xss"], business_impact="low"))
    assert changed(lambda: _accept(c, v["info"]))
    assert changed(lambda: _path(f, a, v["sqli"], ValidationStatus.UNVERIFIED))
    # Recalculation computes afresh (1), and the summary sees the saved scores (1).
    assert changed(lambda: c.post(f"{API}/assessments/{a.id}/risk/recalculate"), expected=2)
    assert changed(lambda: None, expected=0)


def test_a_busy_worker_answers_429_instead_of_queueing(as_user, team, monkeypatch):
    a, people, v = team
    engine.clear_cache()
    monkeypatch.setattr(engine, "_BUILD_WAIT_SECONDS", 0.05)
    held = [engine._BUILDS.acquire(timeout=1) for _ in range(2)]
    try:
        r = as_user(people["tester"]).get(f"{API}/assessments/{a.id}/risk/summary")
        assert r.status_code == 429 and r.headers["Retry-After"] == "5"
    finally:
        for ok in held:
            if ok:
                engine._BUILDS.release()
    assert (
        as_user(people["tester"]).get(f"{API}/assessments/{a.id}/risk/summary").status_code == 200
    )


@pg_only
def test_recalculation_never_deadlocks_with_a_finding_change(team, db, monkeypatch):
    """A status change holds its finding row, then writes its audit entry (whose
    foreign key needs a share lock on the assessment). A recalculation running at
    that moment must not hold the assessment in a way that deadlocks with it."""
    from app.schemas.vulnerability import StatusChange
    from app.services import audit
    from app.services import vulnerabilities as vsvc

    a, people, v = team
    entered, release = threading.Event(), threading.Event()
    real = audit.record

    def paused(db_, **kw):
        if kw.get("action") == "vulnerability.status_changed":
            entered.set()
            release.wait(10)
        return real(db_, **kw)

    monkeypatch.setattr(audit, "record", paused)
    errors: list[BaseException] = []

    def change():
        sess = Session(bind=db.get_bind(), autoflush=False)
        try:
            u = sess.get(type(people["tester"]), people["tester"].id)
            vsvc.change_status(sess, Principal(user=u, session=None), v["xss"].id,
                               StatusChange(status="confirmed"))  # fmt: skip
            sess.commit()
        except BaseException as exc:  # noqa: BLE001 - asserted below
            errors.append(exc)
            sess.rollback()
        finally:
            sess.close()

    def recalc():
        entered.wait(10)
        sess = Session(bind=db.get_bind(), autoflush=False)
        try:
            u = sess.get(type(people["lead"]), people["lead"].id)
            engine.recalculate(sess, Principal(user=u, session=None), a.id)
            sess.commit()
        except BaseException as exc:  # noqa: BLE001 - asserted below
            errors.append(exc)
            sess.rollback()
        finally:
            sess.close()

    t1, t2 = threading.Thread(target=change), threading.Thread(target=recalc)
    t1.start(), t2.start()
    entered.wait(10)
    time.sleep(0.7)  # the recalculation is now waiting for the finding row
    release.set()
    t1.join(20), t2.join(20)
    assert errors == []
    db.expire_all()
    assert db.get(Vulnerability, v["xss"].id).status == FindingStatus.CONFIRMED


def test_a_saved_score_is_cleared_when_the_finding_stops_being_live(as_user, team, db):
    """Review: on PostgreSQL the batched update must also work when every score
    in it is NULL (the column type can't be guessed from NULLs alone)."""
    a, people, v = team
    c = as_user(people["lead"])
    c.post(f"{API}/assessments/{a.id}/risk/recalculate")
    db.expire_all()
    assert db.get(Vulnerability, v["xss"].id).contextual_risk_score is not None
    v["xss"].status = FindingStatus.FIXED
    db.commit()
    out = c.post(f"{API}/assessments/{a.id}/risk/recalculate")
    assert out.status_code == 200, out.text
    assert out.json()["changed"] == 1  # only that finding is written
    db.expire_all()
    assert db.get(Vulnerability, v["xss"].id).contextual_risk_score is None


def test_the_acceptance_history_is_capped_but_counted(as_user, team, db, monkeypatch):
    """Review: every renewal adds a row, so the per-finding history is capped."""
    a, people, v = team
    monkeypatch.setattr(engine, "HISTORY_LISTED", 3)
    c = as_user(people["tester"])
    _accept(c, v["xss"])
    url = f"{API}/vulnerabilities/{v['xss'].id}/risk/acceptance/renew"
    for i in range(4):
        assert (
            c.post(url, json={"justification": f"Renewal number {i} reviewed."}).status_code == 200
        )
    body = c.get(f"{API}/vulnerabilities/{v['xss'].id}/risk/acceptances").json()
    assert body["total"] == 5 and len(body["items"]) == 3
    assert body["items"][0]["justification"] == "Renewal number 3 reviewed."


def test_the_finding_view_reuses_cached_paths_and_agrees_with_them(
    as_user, team, f, db, monkeypatch
):
    a, people, v = team
    dup = f.vuln(a, Severity.CRITICAL, title="dup of sqli", duplicate_of_id=v["sqli"].id)
    _path(
        f, a, dup, ValidationStatus.EVIDENCE_CONFIRMED
    )  # the path runs through the duplicate's node
    db.commit()
    c = as_user(people["observer"])
    engine.clear_cache()
    cold = risk(c, v["sqli"]).json()  # not cached: computes its own paths
    calls = []
    real = engine.find_paths
    monkeypatch.setattr(engine, "find_paths", lambda *x, **k: calls.append(1) or real(*x, **k))
    c.get(f"{API}/assessments/{a.id}/risk/summary")  # builds and caches the view
    warm = risk(c, v["sqli"]).json()
    assert len(calls) == 1  # only the view searched paths; the finding reused them
    assert warm["factors"] == cold["factors"] and warm["score"] == cold["score"]
    ap = factor(warm, "attack_path")
    # Through the duplicate's node; rated by the path's weakest (analyst-validated) step.
    assert ap["points"] == 5 and "analyst validated" in ap["detail"]


def test_undo_of_an_import_keeps_findings_with_risk_context(team, db):
    from app.core.errors import ConflictError
    from app.models.enums import ImporterKind
    from app.services.vulniq import ingest

    a, people, v = team
    p = Principal(user=people["tester"], session=None)
    job, _ = ingest.run_import(db, p, assessment_id=a.id, kind=ImporterKind.CSV,
                               filename="r.csv", data=b"title,severity\nImported one,high\n")  # fmt: skip
    db.commit()
    fid = db.scalar(select(Vulnerability.id).where(Vulnerability.title == "Imported one"))
    db.add(FindingRiskContext(assessment_id=a.id, vulnerability_id=fid,
                              business_impact=BusinessImpact.HIGH))  # fmt: skip
    db.commit()
    with pytest.raises(ConflictError):
        ingest.undo_import(db, Principal(user=people["lead"], session=None), job.id)
