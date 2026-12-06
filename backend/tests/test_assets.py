"""Asset Intelligence API."""

from __future__ import annotations

import pytest
from sqlalchemy import func, select

from app.models import AttackGraphNode, AuditLog, Vulnerability
from app.models.enums import (
    AssessmentStatus,
    AssetType,
    FindingStatus,
    GraphNodeType,
    MemberRole,
    Severity,
    UserRole,
)

API = "/api/v1/assets"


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
    f.member(a, people["lead"], MemberRole.LEAD)
    f.member(a, people["tester"], MemberRole.TESTER)
    f.member(a, people["reviewer"], MemberRole.REVIEWER)
    f.member(a, people["observer"], MemberRole.OBSERVER)
    return a, people


def body(a, **kw):
    return {
        "assessment_id": str(a.id),
        "name": "Portal",
        "asset_type": "web_application",
        "url": "https://portal.acme.test/",
        **kw,
    }


def audit(db, action):
    return db.scalar(select(func.count()).select_from(AuditLog).where(AuditLog.action == action))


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
    assert as_user(people[who]).post(API, json=body(a)).status_code == status


def test_create_normalizes_and_rejects_duplicates(as_user, team, db):
    a, people = team
    c = as_user(people["tester"])
    r = c.post(
        API,
        json=body(
            a,
            technology=["React", "react", " Spring  Boot "],
            business_criticality="critical",
            exposure="internet",
        ),
    )
    assert r.status_code == 201, r.text
    asset = r.json()
    assert asset["url"] == "https://portal.acme.test/"
    assert asset["technology"] == ["React", "Spring Boot"]
    assert asset["permissions"] == {"edit": True, "delete": False}
    dup = c.post(API, json=body(a, name="Other name", url="HTTPS://PORTAL.acme.test:443/?x=1"))
    assert dup.status_code == 409
    assert dup.json()["error"]["details"]["existing_asset_id"] == asset["id"]
    d = c.post(API, json=body(a, name="Acme.TEST.", asset_type="domain", url=None))
    assert d.json()["name"] == "acme.test"
    assert (
        c.post(API, json=body(a, name="ACME.test", asset_type="domain", url=None)).status_code
        == 409
    )
    assert audit(db, "asset.created") == 2


@pytest.mark.parametrize(
    "patch",
    [
        {"url": "https://user:pw@h.test/"},
        {"url": "ftp://h.test/"},
        {"asset_type": "ip_address", "name": "db server", "url": None},
        {"asset_type": "ip_address", "name": "10.0.0.5", "ip_address": "10.0.0.6", "url": None},
        {"asset_type": "domain", "name": "not a domain", "url": None},
        {"technology": ["x"] * 26},
        {"technology": ["x" * 61]},
        {"name": "two\nlines"},
        {"ip_address": "300.1.1.1"},
        {"asset_type": "satellite"},
    ],
)
def test_create_validation(as_user, team, patch):
    a, people = team
    assert as_user(people["lead"]).post(API, json=body(a, **patch)).status_code == 422


def test_ip_asset_fills_ip_from_name(as_user, team):
    a, people = team
    r = as_user(people["lead"]).post(
        API, json=body(a, asset_type="ip_address", name="2001:db8:0::1", url=None)
    )
    assert r.status_code == 201 and r.json()["ip_address"] == r.json()["name"] == "2001:db8::1"


def test_list_scoping_filters_and_counts(as_user, team, f, org):
    a, people = team
    other = f.assessment(org, "Hidden")
    web = f.asset(
        a, "portal", asset_type=AssetType.WEB_APPLICATION, business_criticality="critical"
    )
    f.asset(a, "10.0.0.1", asset_type=AssetType.IP_ADDRESS, exposure="internal")
    f.asset(other, "secret.acme.test", asset_type=AssetType.SUBDOMAIN)
    f.vuln(a, Severity.CRITICAL, asset_id=web.id)
    f.vuln(a, Severity.HIGH, asset_id=web.id, status=FindingStatus.FIXED)  # not active
    f.vuln(a, Severity.HIGH, asset_id=web.id, status=FindingStatus.FALSE_POSITIVE)

    tester = as_user(people["tester"])
    names = [x["name"] for x in tester.get(API).json()["items"]]
    assert sorted(names) == ["10.0.0.1", "portal"]  # Hidden assessment not visible
    manager = as_user(people["manager"])
    assert manager.get(API).json()["total"] == 3
    top = manager.get(API, params={"sort": "findings"}).json()["items"][0]
    assert (
        top["name"] == "portal" and top["findings"]["critical"] == 1 and top["findings_total"] == 1
    )
    assert manager.get(API, params={"asset_type": "ip_address"}).json()["total"] == 1
    assert manager.get(API, params={"criticality": "critical"}).json()["total"] == 1
    assert manager.get(API, params={"exposure": "internal"}).json()["total"] == 1
    assert manager.get(API, params={"q": "SECRET"}).json()["total"] == 1
    assert manager.get(API, params={"assessment_id": str(a.id)}).json()["total"] == 2
    assert tester.get(API, params={"assessment_id": str(other.id)}).status_code == 404
    assert manager.get(API, params={"page_size": 1, "page": 3}).json()["items"][0]


def test_update_and_audit(as_user, team, f, db):
    a, people = team
    c = as_user(people["tester"])
    x = c.post(API, json=body(a)).json()
    c.post(API, json=body(a, name="Admin", url="https://admin.acme.test/"))
    r = c.patch(
        f"{API}/{x['id']}", json={"business_criticality": "high", "description": "secret text"}
    )
    assert r.status_code == 200 and r.json()["business_criticality"] == "high"
    log = db.scalar(select(AuditLog).where(AuditLog.action == "asset.updated"))
    assert log.details["changes"]["description"] == {"changed": True}
    assert c.patch(f"{API}/{x['id']}", json={"url": "https://admin.acme.test"}).status_code == 409
    assert c.patch(f"{API}/{x['id']}", json={"name": None}).status_code == 422
    assert (
        as_user(people["reviewer"])
        .patch(f"{API}/{x['id']}", json={"exposure": "internet"})
        .status_code
        == 403
    )


def test_archived_assessment_content_is_read_only(as_user, team, db):
    a, people = team
    x = as_user(people["lead"]).post(API, json=body(a)).json()
    a.status = AssessmentStatus.ARCHIVED
    db.flush()
    c = as_user(people["lead"])
    assert c.post(API, json=body(a, name="new", url="https://new.acme.test/")).status_code == 409
    assert c.patch(f"{API}/{x['id']}", json={"exposure": "internet"}).status_code == 409
    assert c.get(f"{API}/{x['id']}").json()["permissions"] == {"edit": False, "delete": False}
    assert (
        as_user(people["observer"])
        .patch(f"{API}/{x['id']}", json={"exposure": "internet"})
        .status_code
        == 403
    )


def test_relationships_and_graph(as_user, team, f, org, db):
    a, people = team
    c = as_user(people["tester"])
    dom = c.post(API, json=body(a, name="acme.test", asset_type="domain", url=None)).json()
    app_ = c.post(API, json=body(a)).json()
    rel = c.post(
        "/api/v1/asset-relationships",
        json={
            "source_asset_id": dom["id"],
            "target_asset_id": app_["id"],
            "relationship_type": "hosts",
        },
    )
    assert rel.status_code == 201
    out = rel.json()["relationships"]
    assert out[0]["direction"] == "outgoing" and out[0]["other"]["name"] == "Portal"
    incoming = c.get(f"{API}/{app_['id']}").json()["relationships"]
    assert incoming[0]["direction"] == "incoming"
    dup = {
        "source_asset_id": dom["id"],
        "target_asset_id": app_["id"],
        "relationship_type": "hosts",
    }
    assert c.post("/api/v1/asset-relationships", json=dup).status_code == 409
    self_loop = {**dup, "target_asset_id": dom["id"]}
    assert c.post("/api/v1/asset-relationships", json=self_loop).status_code == 422
    foreign = f.asset(f.assessment(org, "Other"), "x")
    assert (
        c.post(
            "/api/v1/asset-relationships", json={**dup, "target_asset_id": str(foreign.id)}
        ).status_code
        == 422
    )

    g = c.get(f"/api/v1/assessments/{a.id}/asset-graph").json()
    assert {n["name"] for n in g["nodes"]} == {"acme.test", "Portal"}
    assert g["edges"][0]["relationship_type"] == "hosts" and g["can_edit"] is True
    rid = out[0]["id"]
    assert (
        as_user(people["reviewer"]).delete(f"/api/v1/asset-relationships/{rid}").status_code == 403
    )
    assert c.delete(f"/api/v1/asset-relationships/{rid}").status_code == 204
    assert audit(db, "asset.relationship_added") == audit(db, "asset.relationship_removed") == 1


def test_delete_requires_detach_when_referenced(as_user, team, f, db):
    a, people = team
    asset = f.asset(a, "portal")
    v = f.vuln(a, asset_id=asset.id)
    db.add(
        AttackGraphNode(
            assessment_id=a.id, node_type=GraphNodeType.ASSET, label="n", asset_id=asset.id
        )
    )
    db.flush()
    assert as_user(people["tester"]).delete(f"{API}/{asset.id}").status_code == 403
    lead = as_user(people["lead"])
    r = lead.delete(f"{API}/{asset.id}")
    assert r.status_code == 409 and r.json()["error"]["details"] == {
        "findings": 1,
        "graph_nodes": 1,
    }
    assert lead.delete(f"{API}/{asset.id}", params={"detach": True}).status_code == 204
    db.expire_all()
    assert db.get(Vulnerability, v.id).asset_id is None
    assert db.scalar(select(AttackGraphNode.asset_id)) is None
    log = db.scalar(select(AuditLog).where(AuditLog.action == "asset.deleted"))
    assert log.details["findings_detached"] == 1


def test_demo_assets_are_read_only(as_user, team, f):
    _, people = team
    demo = f.org("Demo", is_demo=True)
    da = f.assessment(demo, "Sample")
    asset = f.asset(da, "sample.test")
    c = as_user(people["manager"])
    assert c.get(API, params={"workspace_id": str(demo.id)}).json()["total"] == 1
    assert c.patch(f"{API}/{asset.id}", json={"exposure": "internet"}).status_code == 403
    assert c.post(API, json=body(da)).status_code == 403


@pytest.mark.parametrize("idx", range(7))
def test_other_workspace_assets_are_not_found(as_user, f, idx, db):
    victim = f.org("Victim")
    va = f.assessment(victim, "Secret")
    s1 = f.asset(va, "secret-one.test")
    s2 = f.asset(va, "secret-two.test")
    from app.models import AssetRelationship
    from app.models.enums import AssetRelationshipType

    rel = AssetRelationship(
        assessment_id=va.id,
        source_asset_id=s1.id,
        target_asset_id=s2.id,
        relationship_type=AssetRelationshipType.HOSTS,
    )
    db.add(rel)
    db.flush()
    attacker = as_user(f.user(f.org("Attacker"), role=UserRole.ADMINISTRATOR))
    reqs = [
        ("GET", f"{API}/{s1.id}", None),
        ("PATCH", f"{API}/{s1.id}", {"exposure": "internet"}),
        ("DELETE", f"{API}/{s1.id}?detach=true", None),
        ("DELETE", f"/api/v1/asset-relationships/{rel.id}", None),
        ("GET", f"/api/v1/assessments/{va.id}/asset-graph", None),
        ("GET", f"{API}?workspace_id={victim.id}", None),
        ("POST", API, body(va)),
    ]
    method, url, payload = reqs[idx]
    before = db.scalar(select(func.count()).select_from(AuditLog))
    r = attacker.request(method, url, json=payload)
    assert r.status_code == 404, (method, url, r.status_code)
    assert "secret" not in r.text.lower()
    assert db.scalar(select(func.count()).select_from(AuditLog)) == before
