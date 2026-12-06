"""VulnIQ vulnerability management API."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select

from app.models import AuditLog, Evidence, RiskAcceptance, Vulnerability
from app.models.enums import (
    AssessmentStatus,
    EvidenceType,
    FindingStatus,
    MemberRole,
    Severity,
    UserRole,
)

API = "/api/v1/vulnerabilities"
V98 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


@pytest.fixture()
def org(f):
    return f.org("Acme")


@pytest.fixture()
def team(f, org):
    a = f.assessment(org, "Portal VAPT")
    people = {
        "manager": f.user(org, "Max", UserRole.SECURITY_MANAGER),
        "lead": f.user(org, "Lea", UserRole.SECURITY_ANALYST),
        "tester": f.user(org, "Tom", UserRole.SECURITY_ANALYST),
        "reviewer": f.user(org, "Rae", UserRole.SECURITY_ANALYST),
        "observer": f.user(org, "Vic", UserRole.VIEWER),
        "outsider": f.user(org, "Ola", UserRole.SECURITY_ANALYST),
    }
    for who, role in [
        ("lead", MemberRole.LEAD),
        ("tester", MemberRole.TESTER),
        ("reviewer", MemberRole.REVIEWER),
        ("observer", MemberRole.OBSERVER),
    ]:
        f.member(a, people[who], role)
    return a, people


def new(a, **kw):
    return {
        "assessment_id": str(a.id),
        "title": "SQL injection in search",
        "cvss_vector": V98,
        **kw,
    }


def audit(db, action):
    return db.scalar(select(func.count()).select_from(AuditLog).where(AuditLog.action == action))


# ------------------------------------------------------------------ create
@pytest.mark.parametrize(
    ("who", "status"),
    [
        ("manager", 201),
        ("lead", 201),
        ("tester", 201),
        ("reviewer", 403),
        ("observer", 403),
        ("outsider", 404),
    ],
)
def test_create_permissions(as_user, team, who, status):
    a, people = team
    assert as_user(people[who]).post(API, json=new(a)).status_code == status


def test_create_computes_cvss_assigns_refs_and_audits(as_user, team, db):
    a, people = team
    c = as_user(people["tester"])
    r = c.post(API, json=new(a, cwe="89", parameter="q", http_method="GET", endpoint="/search"))
    assert r.status_code == 201, r.text
    v = r.json()
    assert (v["finding_ref"], v["cvss_score"], v["cvss_version"], v["severity"]) == (
        "VX-0001",
        9.8,
        "3.1",
        "critical",
    )
    assert v["cwe"] == "CWE-89" and v["status"] == "open" and v["source"] == "manual"
    assert v["severity_matches_cvss"] is True and v["fingerprint"]
    assert v["permissions"] == {
        "edit": True,
        "triage": True,
        "delete": False,
        "add_evidence": True,
        "reveal_evidence": True,
        "comment": True,
    }
    assert "confirmed" in v["allowed_transitions"]
    second = c.post(API, json=new(a, title="Second", cvss_vector=None, severity="low")).json()
    assert second["finding_ref"] == "VX-0002" and second["cvss_score"] is None
    assert audit(db, "vulnerability.created") == 2


def test_refs_continue_past_9999_and_after_deletes(as_user, team, f):
    a, people = team
    f.vuln(a, finding_ref="VX-9999")
    f.vuln(a, finding_ref="VX-0002")
    r = as_user(people["tester"]).post(API, json=new(a)).json()
    assert r["finding_ref"] == "VX-10000"


def test_ref_allocation_retries_on_collision(as_user, team, f, monkeypatch):
    from app.services import vulnerabilities as svc

    a, people = team
    f.vuln(a, finding_ref="VX-0001")
    calls = iter(["VX-0001", "VX-0002"])  # first guess collides (simulated race)
    monkeypatch.setattr(svc, "_next_ref", lambda db, aid: next(calls))
    r = as_user(people["tester"]).post(API, json=new(a))
    assert r.status_code == 201 and r.json()["finding_ref"] == "VX-0002"


@pytest.mark.parametrize(
    ("patch", "field"),
    [
        ({"cvss_score": 5.0}, "cvss_score"),  # contradicts vector (9.8)
        ({"cvss_vector": None, "cvss_score": 7.0}, "cvss_version"),
        ({"cvss_vector": None}, "severity"),
        (
            {"cvss_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"},
            "cvss_score",
        ),
        ({"cvss_vector": "CVSS:3.1/AV:N"}, "cvss_vector"),
        ({"cvss_version": "3.0"}, "cvss_version"),  # vector says 3.1
        ({"cwe": "XSS"}, "cwe"),
        ({"references": ["javascript:alert(1)"]}, "0"),
        ({"first_seen_at": (datetime.now(UTC) + timedelta(days=2)).isoformat()}, "first_seen_at"),
    ],
)
def test_create_validation(as_user, team, patch, field):
    a, people = team
    r = as_user(people["tester"]).post(API, json=new(a, **patch))
    assert r.status_code == 422, r.text
    assert r.json()["error"]["details"][0]["loc"][-1] == field


def test_v4_with_score_and_severity_override_flagged(as_user, team):
    a, people = team
    c = as_user(people["tester"])
    v4 = c.post(
        API,
        json=new(
            a,
            cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            cvss_score=9.3,
        ),
    ).json()
    assert v4["cvss_version"] == "4.0" and v4["severity"] == "critical"
    override = c.post(API, json=new(a, title="Override", severity="medium")).json()
    assert override["severity"] == "medium" and override["severity_matches_cvss"] is False
    assert override["cvss_score"] == 9.8  # official score untouched


def test_asset_and_owner_must_belong_to_the_assessment(as_user, team, f, org):
    a, people = team
    other = f.assessment(org, "Other")
    foreign_asset = f.asset(other, "x")
    c = as_user(people["tester"])
    assert c.post(API, json=new(a, asset_id=str(foreign_asset.id))).status_code == 422
    assert c.post(API, json=new(a, owner_id=str(people["outsider"].id))).status_code == 422
    assert c.post(API, json=new(a, owner_id=str(people["observer"].id))).status_code == 422
    stranger = f.user(f.org("Elsewhere"), role=UserRole.SECURITY_MANAGER)
    assert c.post(API, json=new(a, owner_id=str(stranger.id))).status_code == 422
    ok = c.post(
        API, json=new(a, owner_id=str(people["reviewer"].id), asset_id=str(f.asset(a, "p").id))
    )
    assert ok.status_code == 201 and ok.json()["owner"]["name"] == "Rae"
    assert c.post(API, json=new(a, owner_id=str(people["manager"].id))).status_code == 201


# ------------------------------------------------------------------ update
def test_update_recomputes_cvss_and_fingerprint(as_user, team, db):
    a, people = team
    c = as_user(people["tester"])
    v = c.post(API, json=new(a, endpoint="/a")).json()
    r = c.patch(
        f"{API}/{v['id']}",
        json={
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            "severity": "medium",
            "endpoint": "/b",
            "remediation": "Use parameterized queries.",
        },
    )
    assert r.status_code == 200, r.text
    u = r.json()
    assert u["cvss_score"] == 6.5 and u["severity"] == "medium" and u["severity_matches_cvss"]
    assert u["fingerprint"] != v["fingerprint"]
    changes = db.scalar(select(AuditLog).where(AuditLog.action == "vulnerability.updated")).details[
        "changes"
    ]
    assert changes["cvss_score"] == {"from": 9.8, "to": 6.5}
    assert changes["remediation"] == {"changed": True}
    assert c.patch(f"{API}/{v['id']}", json={"title": None}).status_code == 422
    assert c.patch(f"{API}/{v['id']}", json={"status": "fixed"}).status_code == 422  # use /status
    assert (
        as_user(people["reviewer"]).patch(f"{API}/{v['id']}", json={"title": "x"}).status_code
        == 403
    )


def test_noop_update_writes_no_audit(as_user, team, db):
    a, people = team
    c = as_user(people["tester"])
    v = c.post(API, json=new(a)).json()
    before = audit(db, "vulnerability.updated")
    c.patch(f"{API}/{v['id']}", json={"title": v["title"], "cvss_score": 9.8})
    assert audit(db, "vulnerability.updated") == before


# ------------------------------------------------------------- status flow
def test_status_workflow_and_risk_acceptance(as_user, team, db):
    a, people = team
    v = as_user(people["tester"]).post(API, json=new(a)).json()
    url = f"{API}/{v['id']}/status"
    reviewer = as_user(people["reviewer"])
    assert reviewer.post(url, json={"status": "confirmed"}).json()["status"] == "confirmed"
    assert reviewer.post(url, json={"status": "confirmed"}).status_code == 409  # already
    bad = reviewer.post(url, json={"status": "retest_required"})
    assert bad.status_code == 409 and "fixed" in bad.json()["error"]["details"]["allowed"]
    assert reviewer.post(url, json={"status": "accepted_risk"}).status_code == 422  # note required
    assert reviewer.post(url, json={"status": "accepted_risk", "note": "short"}).status_code == 422
    ok = reviewer.post(
        url, json={"status": "accepted_risk", "note": "Compensating WAF rule; review in Q2."}
    )
    assert ok.status_code == 200
    ra = ok.json()["risk_acceptance"]
    assert ra["justification"].startswith("Compensating") and ra["accepted_by"] == "Rae"
    back = reviewer.post(url, json={"status": "open"}).json()
    assert back["risk_acceptance"] is None
    assert db.scalar(select(RiskAcceptance.revoked_at)) is not None  # kept, revoked
    assert as_user(people["observer"]).post(url, json={"status": "confirmed"}).status_code == 403
    history = [h["action"] for h in back["history"]]
    assert history.count("vulnerability.status_changed") == 3
    assert any((h["details"].get("note") or "").startswith("Compensating") for h in back["history"])


def test_false_positive_drops_out_of_active_counts(as_user, team, org):
    a, people = team
    c = as_user(people["lead"])
    v = c.post(API, json=new(a)).json()
    c.post(
        f"{API}/{v['id']}/status",
        json={"status": "false_positive", "note": "Payload reflected but encoded."},
    )
    dash = as_user(people["manager"]).get(f"/api/v1/workspaces/{org.id}/dashboard").json()
    assert dash["totals"]["active_vulnerabilities"] == 0


# ------------------------------------------------------------------ delete
def test_delete_rules(as_user, team, f, db):
    a, people = team
    c = as_user(people["tester"])
    v = c.post(API, json=new(a)).json()
    assert c.delete(f"{API}/{v['id']}").status_code == 403
    db.add(
        Evidence(
            assessment_id=a.id,
            vulnerability_id=uuid.UUID(v["id"]),
            evidence_type=EvidenceType.NOTE,
            title="e",
        )
    )
    db.flush()
    lead = as_user(people["lead"])
    r = lead.delete(f"{API}/{v['id']}")
    assert r.status_code == 409 and r.json()["error"]["details"]["evidence"] == 1
    w = c.post(API, json=new(a, title="Other")).json()
    assert lead.delete(f"{API}/{w['id']}").status_code == 204
    log = db.scalar(select(AuditLog).where(AuditLog.action == "vulnerability.deleted"))
    assert log.details["finding_ref"] == w["finding_ref"]


def test_archived_assessment_blocks_finding_changes(as_user, team, db):
    a, people = team
    c = as_user(people["lead"])
    v = c.post(API, json=new(a)).json()
    a.status = AssessmentStatus.ARCHIVED
    db.flush()
    assert c.post(API, json=new(a)).status_code == 409
    assert c.patch(f"{API}/{v['id']}", json={"title": "x"}).status_code == 409
    assert c.post(f"{API}/{v['id']}/status", json={"status": "confirmed"}).status_code == 409
    detail = c.get(f"{API}/{v['id']}").json()
    perms = detail["permissions"]
    # Every change is off; revealing evidence is a read and stays (audited).
    assert detail["allowed_transitions"] == [] and perms.pop("reveal_evidence") is True
    assert not any(perms.values())


# -------------------------------------------------------------------- list
def test_list_filters_sort_facets_and_scope(as_user, team, f, org):
    a, people = team
    hidden = f.assessment(org, "Hidden")
    asset = f.asset(a, "portal")
    f.vuln(a, Severity.LOW, title="Cookie flag", cvss_score=3.1)
    f.vuln(a, Severity.CRITICAL, title="RCE", cvss_score=9.8, asset_id=asset.id)
    f.vuln(a, Severity.HIGH, title="IDOR", status=FindingStatus.CONFIRMED, cvss_score=8.1)
    orig = f.vuln(a, Severity.HIGH, title="IDOR dup")
    f.vuln(a, Severity.HIGH, title="dup", duplicate_of_id=orig.id)
    f.vuln(hidden, Severity.CRITICAL, title="Hidden RCE")

    t = as_user(people["tester"])
    page = t.get(API).json()
    assert [i["title"] for i in page["items"]] == ["RCE", "IDOR", "IDOR dup", "Cookie flag"]
    assert (
        page["facets"]["severity"]["critical"] == 1 and page["facets"]["status"]["confirmed"] == 1
    )
    assert t.get(API, params={"include_duplicates": True}).json()["total"] == 5
    filtered = t.get(API, params={"severity": "high"}).json()
    assert filtered["total"] == 2
    assert filtered["facets"]["severity"]["critical"] == 1  # other severities still counted
    assert filtered["facets"]["status"] == {
        **{s.value: 0 for s in FindingStatus},
        "open": 1,
        "confirmed": 1,
    }
    assert t.get(API, params={"status": "confirmed"}).json()["items"][0]["title"] == "IDOR"
    assert t.get(API, params={"asset_id": str(asset.id)}).json()["total"] == 1
    assert t.get(API, params={"q": "cookie"}).json()["total"] == 1
    assert t.get(API, params={"sort": "cvss"}).json()["items"][0]["title"] == "RCE"
    assert t.get(API, params={"assessment_id": str(hidden.id)}).status_code == 404
    assert as_user(people["manager"]).get(API).json()["total"] == 5


# ------------------------------------------------- cross-organization: 404
@pytest.mark.parametrize("idx", range(6))
def test_other_workspace_findings_are_not_found(as_user, f, idx, db):
    victim = f.org("Victim")
    va = f.assessment(victim, "Secret")
    v = f.vuln(va, title="Secret RCE")
    attacker = as_user(f.user(f.org("Attacker"), role=UserRole.ADMINISTRATOR))
    reqs = [
        ("GET", f"{API}/{v.id}", None),
        ("PATCH", f"{API}/{v.id}", {"title": "pwned"}),
        ("POST", f"{API}/{v.id}/status", {"status": "closed"}),
        ("DELETE", f"{API}/{v.id}", None),
        ("POST", API, {"assessment_id": str(va.id), "title": "x", "severity": "low"}),
        ("GET", f"{API}?workspace_id={victim.id}", None),
    ]
    method, url, payload = reqs[idx]
    before = db.scalar(select(func.count()).select_from(AuditLog))
    r = attacker.request(method, url, json=payload)
    assert r.status_code == 404, (method, url, r.status_code)
    assert "Secret" not in r.text
    assert db.scalar(select(func.count()).select_from(AuditLog)) == before
    db.expire_all()
    assert db.get(Vulnerability, v.id).title == "Secret RCE"


def test_every_finding_and_asset_write_is_audited(as_user, team, db):
    a, people = team
    c = as_user(people["lead"])
    asset = c.post(
        "/api/v1/assets",
        json={
            "assessment_id": str(a.id),
            "name": "p",
            "asset_type": "api",
            "url": "https://api.acme.test/",
        },
    ).json()
    other = c.post(
        "/api/v1/assets",
        json={"assessment_id": str(a.id), "name": "acme.test", "asset_type": "domain"},
    ).json()
    rel = c.post(
        "/api/v1/asset-relationships",
        json={
            "source_asset_id": other["id"],
            "target_asset_id": asset["id"],
            "relationship_type": "hosts",
        },
    ).json()
    c.patch(f"/api/v1/assets/{asset['id']}", json={"exposure": "internet"})
    v = c.post(API, json=new(a, asset_id=asset["id"])).json()
    c.patch(f"{API}/{v['id']}", json={"remediation": "fix"})
    c.post(f"{API}/{v['id']}/status", json={"status": "confirmed"})
    c.delete(f"{API}/{v['id']}")
    c.delete(f"/api/v1/asset-relationships/{rel['relationships'][0]['id']}")
    c.delete(f"/api/v1/assets/{asset['id']}")
    actions = list(
        db.scalars(
            select(AuditLog.action)
            .where(AuditLog.action.like("asset.%") | AuditLog.action.like("vulnerability.%"))
            .order_by(AuditLog.created_at)
        )
    )
    assert actions == [
        "asset.created",
        "asset.created",
        "asset.relationship_added",
        "asset.updated",
        "vulnerability.created",
        "vulnerability.updated",
        "vulnerability.status_changed",
        "vulnerability.deleted",
        "asset.relationship_removed",
        "asset.deleted",
    ]
