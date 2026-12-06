"""Phase 6: AttackGraph AI — builder, analyst edits, validation, evidence,
paths, permissions, isolation and the honesty rules."""

from __future__ import annotations

import os
import time
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session

from app.models import (
    AssetRelationship,
    AttackGraphNode,
    AttackGraphRelationship,
    AuditLog,
    Evidence,
    GraphSuppression,
    Vulnerability,
)
from app.models.enums import (
    AssessmentStatus,
    AssetRelationshipType,
    AssetType,
    Criticality,
    Exposure,
    FindingStatus,
    GraphNodeType,
    GraphRelationshipType,
    MemberRole,
    RelationshipOrigin,
    Severity,
    UserRole,
    ValidationStatus,
)
from app.services.access import Principal
from app.services.attackgraph import builder as graph_builder
from app.services.attackgraph import graph as graph_svc
from app.services.attackgraph.builder import weakness_class
from tests.test_review_phase3 import BACKEND

API = "/api/v1"
V = ValidationStatus


# ------------------------------------------------------------------ fixtures
@pytest.fixture()
def team(f):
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
    other = f.org("Globex")
    people["eve"] = f.user(other, "Eve", UserRole.ADMINISTRATOR)
    people["other_assessment"] = f.assessment(other, "Globex VAPT")
    return a, people


@pytest.fixture()
def portal(f, team, db):
    """The brief's example plus an injection path:

    docs-api (API, internet, critical) has a BOLA finding;
    portal (web app, internet) depends on db (host, critical) and has SQL injection.
    """
    a, people = team
    api = f.asset(
        a, "docs-api", asset_type=AssetType.API, exposure=Exposure.INTERNET,
        business_criticality=Criticality.CRITICAL,
    )  # fmt: skip
    web = f.asset(a, "portal", exposure=Exposure.INTERNET, business_criticality=Criticality.HIGH)
    dbh = f.asset(
        a, "db.internal", asset_type=AssetType.HOST, exposure=Exposure.INTERNAL,
        business_criticality=Criticality.CRITICAL,
    )  # fmt: skip
    quiet = f.asset(a, "intranet-wiki", exposure=Exposure.INTERNAL)  # nothing to draw
    db.add(
        AssetRelationship(
            assessment_id=a.id,
            source_asset_id=web.id,
            target_asset_id=dbh.id,
            relationship_type=AssetRelationshipType.DEPENDS_ON,
        )
    )
    v = {
        "bola": f.vuln(a, Severity.HIGH, title="BOLA on documents", asset_id=api.id,
                       cwe="CWE-639"),
        "sqli": f.vuln(a, Severity.CRITICAL, title="SQL injection", asset_id=web.id,
                       cwe="CWE-89"),
        "xss": f.vuln(a, Severity.MEDIUM, title="Reflected XSS", asset_id=web.id,
                      owasp_category="A03:2021 Injection"),
        "low": f.vuln(a, Severity.LOW, title="Verbose banner", asset_id=web.id),
        "fixed": f.vuln(a, Severity.HIGH, title="Old bug", asset_id=web.id,
                        status=FindingStatus.FIXED),
        "loose": f.vuln(a, Severity.HIGH, title="No asset"),
    }  # fmt: skip
    ev = f.evidence(a, "SQLi request", vulnerability_id=v["sqli"].id)
    db.commit()
    return a, people, {"api": api, "web": web, "db": dbh, "quiet": quiet}, v, ev


def url(a, tail=""):
    return f"{API}/assessments/{a.id}{tail}"


def build(c, a, **kw):
    r = c.post(url(a, "/graph/build"), json=kw)
    assert r.status_code == 200, r.text
    return r.json()


def graph(c, a):
    r = c.get(url(a, "/graph"))
    assert r.status_code == 200, r.text
    return r.json()


def node_by_label(g, label):
    return next(n for n in g["nodes"] if n["label"] == label)


def rel(c, a, s, t, rtype="exploits", **kw):
    body = {
        "source_node_id": s,
        "target_node_id": t,
        "relationship_type": rtype,
        "explanation": kw.pop("explanation", "Session can call the API with other IDs."),
        **kw,
    }
    return c.post(url(a, "/graph/relationships"), json=body)


def node(c, a, label, node_type="asset", **kw):
    return c.post(url(a, "/graph/nodes"), json={"node_type": node_type, "label": label, **kw})


# ================================================================== builder
def test_weakness_classes_come_from_cwe_then_owasp():
    assert weakness_class("CWE-89", None) == "injection"
    assert weakness_class("CWE-639", "A03:2021") == "authorization"  # CWE wins
    assert weakness_class(None, "API1:2023 Broken Object Level Authorization") == "authorization"
    assert weakness_class(None, "A1:2017-Injection") == "injection"
    assert weakness_class(None, "A07:2021 Identification and Authentication Failures") == (
        "authentication"
    )
    assert weakness_class("CWE-200", "A05:2021") is None
    assert weakness_class(None, "A03:2021 Injection") is None  # XSS lives there too
    assert weakness_class("CWE-79", "A03:2021 Injection") == "session-riding"


def test_builder_draws_the_assessment_as_unverified_rule_suggestions(as_user, portal, db):
    a, people, assets, v, _ = portal
    c = as_user(people["tester"])
    out = build(c, a)
    assert out["findings_drawn"] == 3  # bola, sqli, xss (medium+, live, with an asset)
    assert out["findings_below_medium"] == 1 and out["findings_without_asset"] == 1
    g = graph(c, a)
    labels = {n["label"] for n in g["nodes"]}
    assert {"docs-api", "portal", "db.internal"} <= labels
    assert "intranet-wiki" not in labels  # not critical, not internet, no findings, no links
    assert "Potential compromise of docs-api" in labels
    assert "Potential compromise of db.internal" in labels
    assert "Signed-in user of docs-api" in labels
    assert not any("Old bug" in x or "Verbose banner" in x for x in labels)
    api = node_by_label(g, "docs-api")
    assert api["is_entry_point"] and api["made_by_builder"]
    assert node_by_label(g, "Potential compromise of db.internal")["is_sensitive_resource"]
    # Every builder relationship is a rule-made, unverified suggestion that says so.
    assert g["relationships"] and all(
        r["origin"] == "rule" and r["validation_status"] == "unverified" for r in g["relationships"]
    )
    assert all(
        "VULNEX rule" in r["explanation"] or "has not been checked" in r["explanation"]
        for r in g["relationships"]
    )
    paths = c.get(url(a, "/attack-paths")).json()
    assert paths["total"] == 2 and paths["by_status"]["unverified"] == 2
    routes = {tuple(p["labels"]) for p in paths["items"]}
    sqli = f"{v['sqli'].finding_ref} · SQL injection"
    bola = f"{v['bola'].finding_ref} · BOLA on documents"
    assert ("portal", sqli, "Potential compromise of db.internal") in routes
    assert (
        "docs-api",
        "Signed-in user of docs-api",
        bola,
        "Potential compromise of docs-api",
    ) in routes  # fmt: skip — the brief's example chain
    assert paths["items"][0]["max_severity"] == "critical"  # ranked most severe first
    # Rebuilding changes nothing.
    again = build(c, a)
    assert again["nodes_created"] == again["relationships_created"] == 0
    assert again["nodes_removed"] == again["relationships_removed"] == 0
    assert db.scalar(select(func.count()).where(AuditLog.action == "attack_graph.built")) == 2


def test_builder_respects_what_analysts_did(as_user, portal, db):
    a, people, assets, v, ev = portal
    c = as_user(people["lead"])
    build(c, a)
    g = graph(c, a)
    sqli = node_by_label(g, f"{v['sqli'].finding_ref} · SQL injection")
    impact_db = node_by_label(g, "Potential compromise of db.internal")
    reach = next(
        r
        for r in g["relationships"]
        if r["source"] == sqli["id"] and r["target"] == impact_db["id"]
    )
    on_xss = next(
        r
        for r in g["relationships"]
        if r["target"] == node_by_label(g, f"{v['xss'].finding_ref} · Reflected XSS")["id"]
    )
    # Validate one, delete another, edit a node.
    c.post(f"{API}/graph/relationships/{reach['id']}/evidence", json={"evidence_ids": [str(ev.id)]})
    r = c.post(
        f"{API}/graph/relationships/{reach['id']}/validation", json={"status": "evidence_confirmed"}
    )
    assert r.status_code == 200 and r.json()["effective_status"] == "evidence_confirmed"
    assert c.delete(f"{API}/graph/relationships/{on_xss['id']}").status_code == 204
    portal_node = node_by_label(g, "portal")
    c.patch(f"{API}/graph/nodes/{portal_node['id']}", json={"label": "Customer portal"})
    # The data changes: the DB host is renamed, SQL injection gets fixed, the
    # portal's dependency on the DB is removed, docs-api is renamed.
    assets["db"].name = "db-primary"
    assets["api"].name = "documents-api"
    db.execute(AssetRelationship.__table__.delete())
    v["sqli"].status = FindingStatus.FIXED
    db.commit()
    out = build(c, a)
    assert out["skipped_removed_by_analyst"] >= 1  # the deleted relationship stays deleted
    g2 = graph(c, a)
    ids = {r["id"] for r in g2["relationships"]}
    assert reach["id"] in ids  # validated: kept although its basis is gone
    assert on_xss["id"] not in ids
    assert any(n["label"] == "Customer portal" for n in g2["nodes"])  # edited: left alone
    assert any(n["label"] == "documents-api" for n in g2["nodes"])  # untouched: follows data
    assert any(n["label"] == "Potential compromise of db-primary" for n in g2["nodes"])
    # The fixed finding's node stays (a validated relationship hangs on it) but
    # leaves the paths, and the portal→db rule relationship went with its basis.
    sqli2 = next(n for n in g2["nodes"] if n["id"] == sqli["id"])
    assert sqli2["finding"]["live"] is False
    paths = c.get(url(a, "/attack-paths")).json()
    assert all("SQL injection" not in " ".join(p["labels"]) for p in paths["items"])
    assert paths["left_out"] == 1
    # Restoring brings back what the analyst removed.
    out = build(c, a, restore_removed=True)
    assert out["restored"] >= 1
    assert db.scalar(select(func.count()).select_from(GraphSuppression)) == 0


def test_builder_reuses_an_analysts_node_for_a_finding(as_user, portal, db):
    a, people, _, v, _ = portal
    c = as_user(people["tester"])
    r = node(c, a, "Doc BOLA (manual)", "vulnerability", vulnerability_id=str(v["bola"].id))
    assert r.status_code == 201
    build(c, a)
    nodes = db.scalars(
        select(AttackGraphNode).where(AttackGraphNode.vulnerability_id == v["bola"].id)
    ).all()
    assert [n.label for n in nodes] == ["Doc BOLA (manual)"]
    assert nodes[0].builder_key is None  # still the analyst's; never removed by a rebuild
    assert db.scalar(
        select(func.count()).where(
            AttackGraphRelationship.target_node_id == nodes[0].id,
            AttackGraphRelationship.origin == RelationshipOrigin.RULE,
        )
    )


def test_deleting_a_builder_node_is_remembered(as_user, portal, db):
    a, people, _, v, _ = portal
    c = as_user(people["lead"])
    build(c, a)
    g = graph(c, a)
    xss = node_by_label(g, f"{v['xss'].finding_ref} · Reflected XSS")
    assert c.delete(f"{API}/graph/nodes/{xss['id']}").status_code == 204
    assert build(c, a)["nodes_created"] == 0
    assert all(n["label"] != xss["label"] for n in graph(c, a)["nodes"])
    assert graph(c, a)["suppressed"] == 1


def test_builder_stops_at_the_graph_limit(as_user, portal, monkeypatch):
    a, people, _, _, _ = portal
    monkeypatch.setattr(graph_builder, "MAX_NODES", 3)
    out = build(as_user(people["lead"]), a)
    assert out["limit_reached"] is True and out["nodes_created"] == 3


# ============================================================ edits & rules
def test_analyst_builds_the_briefs_example_by_hand(as_user, team, f, db):
    a, people = team
    c = as_user(people["tester"])
    login = node(c, a, "Application login", "entry_point").json()
    assert login["is_entry_point"]  # an entry-point node is always an entry point
    user = node(c, a, "Authenticated user", "user_role").json()
    bola = node(c, a, "Broken object level authorization", "vulnerability").json()
    docs = node(c, a, "Sensitive document API", "api").json()
    exposure = node(c, a, "Potential unauthorized data exposure", "impact",
                    is_sensitive_resource=True).json()  # fmt: skip
    for s, t, rt in [
        (login, user, "authenticates_as"),
        (user, bola, "exploits"),
        (bola, docs, "grants_access_to"),
        (docs, exposure, "leads_to"),
    ]:
        assert rel(c, a, s["id"], t["id"], rt).status_code == 201
    paths = c.get(url(a, "/attack-paths")).json()
    assert paths["total"] == 1
    assert paths["items"][0]["labels"] == [
        "Application login",
        "Authenticated user",
        "Broken object level authorization",
        "Sensitive document API",
        "Potential unauthorized data exposure",
    ]
    assert paths["items"][0]["status"] == "unverified"


def test_node_rules(as_user, portal, f, db):
    a, people, assets, v, _ = portal
    c = as_user(people["tester"])
    r = node(c, a, "x", "asset", vulnerability_id=str(v["bola"].id))
    assert r.status_code == 422  # only vulnerability nodes link findings
    other = f.asset(people["other_assessment"], "foreign")
    db.commit()
    assert node(c, a, "x", asset_id=str(other.id)).status_code == 422
    assert node(c, a, "bad\x00label").status_code == 422
    assert node(c, a, "x", colour="red").status_code == 422  # unknown field
    ok = node(c, a, "BOLA", "vulnerability", vulnerability_id=str(v["bola"].id))
    assert ok.status_code == 201 and ok.json()["finding"]["finding_ref"] == v["bola"].finding_ref
    again = node(c, a, "BOLA 2", "vulnerability", vulnerability_id=str(v["bola"].id))
    assert again.status_code == 409  # one node per finding
    keep = f.vuln(a, title="kept", asset_id=assets["web"].id)
    dup = f.vuln(a, title="dup", duplicate_of_id=keep.id)
    db.commit()
    r = node(c, a, "dup", "vulnerability", vulnerability_id=str(dup.id))
    assert r.status_code == 409 and keep.finding_ref in r.json()["error"]["message"]
    # Patch: changing type away from vulnerability while linked is refused.
    nid = ok.json()["id"]
    assert c.patch(f"{API}/graph/nodes/{nid}", json={"node_type": "asset"}).status_code == 422
    r = c.patch(
        f"{API}/graph/nodes/{nid}", json={"is_sensitive_resource": True, "description": "d"}
    )
    assert (
        r.status_code == 200
        and r.json()["is_sensitive_resource"]
        and r.json()["description"] == "d"
    )


def test_relationship_rules(as_user, team, f, db):
    a, people = team
    c = as_user(people["tester"])
    s = node(c, a, "s", "entry_point").json()["id"]
    t = node(c, a, "t", "vulnerability").json()["id"]
    assert rel(c, a, s, s).status_code == 422  # self-loop
    assert rel(c, a, s, t, explanation="short").status_code == 422  # explanation ≥ 10
    first = rel(c, a, s, t)
    assert first.status_code == 201
    body = first.json()
    assert (body["origin"], body["validation_status"]) == ("analyst", "unverified")
    assert body["created_by"] == "Tom" and body["source_label"] == "s"
    assert rel(c, a, s, t).status_code == 409  # same type between the same nodes
    assert rel(c, a, s, t, "reaches").status_code == 201  # another type is another claim
    foreign = f.node(people["other_assessment"], "foreign")
    db.commit()
    assert rel(c, a, s, str(foreign.id)).status_code == 422
    # "AI-suggested" can't be set by a person.
    assert rel(c, a, t, s, validation_status="ai_suggested").status_code == 422
    r = c.post(
        f"{API}/graph/relationships/{body['id']}/validation", json={"status": "ai_suggested"}
    )
    assert r.status_code == 422


def test_changing_the_type_resets_validation_but_rewording_does_not(as_user, team, f, db):
    a, people = team
    c = as_user(people["lead"])
    s = node(c, a, "s", "entry_point").json()["id"]
    t = node(c, a, "t", "vulnerability").json()["id"]
    r = rel(c, a, s, t, validation_status="analyst_validated").json()
    assert r["validation_status"] == "analyst_validated" and r["validated_by"] == "Lea"
    r = c.patch(f"{API}/graph/relationships/{r['id']}", json={"explanation": "A clearer reason."})
    assert r.json()["validation_status"] == "analyst_validated"
    r = c.patch(
        f"{API}/graph/relationships/{r.json()['id']}", json={"relationship_type": "reaches"}
    )
    body = r.json()
    assert body["validation_status"] == "unverified" and body["validated_by"] is None
    assert "validation reset" in body["history"][0]["summary"]


# ========================================================= evidence-confirmed
def test_evidence_confirmed_requires_linked_evidence(as_user, portal, f, db):
    a, people, _, v, ev = portal
    c = as_user(people["tester"])
    s = node(c, a, "s", "entry_point").json()["id"]
    t = node(c, a, "SQLi", "vulnerability", vulnerability_id=str(v["sqli"].id)).json()["id"]
    r = rel(c, a, s, t, validation_status="evidence_confirmed")
    assert r.status_code == 422
    assert r.json()["error"]["details"][0]["loc"] == ["body", "evidence_ids"]
    other_ev = f.evidence(people["other_assessment"], "foreign")
    db.commit()
    r = rel(c, a, s, t, validation_status="evidence_confirmed", evidence_ids=[str(other_ev.id)])
    assert r.status_code == 422  # evidence must belong to this assessment
    r = rel(c, a, s, t, validation_status="evidence_confirmed", evidence_ids=[str(ev.id)])
    assert r.status_code == 201
    body = r.json()
    assert body["effective_status"] == "evidence_confirmed" and body["evidence_count"] == 1
    assert body["evidence"][0]["finding_ref"] == v["sqli"].finding_ref
    rid = body["id"]
    # The last evidence of a confirmed relationship can't be unlinked …
    r = c.delete(f"{API}/graph/relationships/{rid}/evidence/{ev.id}")
    assert r.status_code == 409
    # … but with a second item it can.
    ev2 = f.evidence(a, "Response with data", vulnerability_id=v["sqli"].id)
    db.commit()
    r = c.post(f"{API}/graph/relationships/{rid}/evidence", json={"evidence_ids": [str(ev2.id)]})
    assert r.status_code == 200 and r.json()["evidence_count"] == 2
    r = c.delete(f"{API}/graph/relationships/{rid}/evidence/{ev.id}")
    assert r.status_code == 200 and r.json()["evidence_count"] == 1
    # Confirming via the validation endpoint also needs evidence.
    r2 = rel(c, a, t, s, "leads_to").json()
    r = c.post(
        f"{API}/graph/relationships/{r2['id']}/validation", json={"status": "evidence_confirmed"}
    )
    assert r.status_code == 422


def test_evidence_options_put_the_relationships_own_findings_first(as_user, portal, f, db):
    a, people, _, v, ev = portal
    unrelated = f.evidence(a, "Unrelated note", vulnerability_id=v["bola"].id)
    db.commit()
    c = as_user(people["reviewer"])
    tc = as_user(people["tester"])
    s = node(tc, a, "s", "entry_point").json()["id"]
    t = node(tc, a, "SQLi", "vulnerability", vulnerability_id=str(v["sqli"].id)).json()["id"]
    rid = rel(tc, a, s, t).json()["id"]
    page = c.get(url(a, "/graph/evidence"), params={"relationship_id": rid}).json()
    assert [i["id"] for i in page["items"]] == [str(ev.id), str(unrelated.id)]
    assert page["items"][0]["related"] and not page["items"][1]["related"]
    assert "content" not in page["items"][0]  # titles only; content shows once linked
    page = c.get(url(a, "/graph/evidence"), params={"q": "unrelated"}).json()
    assert [i["title"] for i in page["items"]] == ["Unrelated note"]


def test_linked_evidence_is_masked(as_user, team, f, db):
    a, people = team
    secret = f.evidence(
        a, "Login", content_text="POST /login\nCookie: session=abc123secret\n\npassword=hunter22"
    )
    db.commit()
    c = as_user(people["tester"])
    s = node(c, a, "s", "entry_point").json()["id"]
    t = node(c, a, "t", "vulnerability").json()["id"]
    r = rel(c, a, s, t, validation_status="evidence_confirmed", evidence_ids=[str(secret.id)])
    text = r.json()["evidence"][0]["content"]
    assert (
        "abc123secret" not in text and "hunter22" not in text and r.json()["evidence"][0]["masked"]
    )


# ================================================================ AI rules
def _ai_rel(f, a, s, t):
    return f.rel(
        a, s, t, V.AI_SUGGESTED, origin=RelationshipOrigin.AI,
        relationship_type=GraphRelationshipType.GRANTS_ACCESS_TO,
        explanation="Hypothesis: the key may be accepted by the API.",
    )  # fmt: skip


def test_ai_suggestions_need_a_person_and_a_reason(as_user, team, f, db):
    a, people = team
    s, t = f.node(a, "key", GraphNodeType.VULNERABILITY), f.node(a, "api", GraphNodeType.API)
    ai = _ai_rel(f, a, s, t)
    db.commit()
    c = as_user(people["reviewer"])
    vurl = f"{API}/graph/relationships/{ai.id}/validation"
    r = c.post(vurl, json={"status": "analyst_validated"})
    assert r.status_code == 422 and r.json()["error"]["details"][0]["loc"] == ["body", "note"]
    r = c.post(vurl, json={"status": "analyst_validated", "note": "Replayed the key; it works."})
    body = r.json()
    assert r.status_code == 200 and body["validation_status"] == "analyst_validated"
    assert body["origin"] == "ai" and body["validated_by"] == "Rae"
    # Back to "unverified" returns an AI suggestion to being one.
    r = c.post(vurl, json={"status": "unverified"})
    assert r.json()["validation_status"] == "ai_suggested" and r.json()["validated_at"] is None
    # Its wording is the AI's: no edits, only validation or deletion.
    tc = as_user(people["tester"])
    r = tc.patch(f"{API}/graph/relationships/{ai.id}", json={"explanation": "Now it is mine."})
    assert r.status_code == 409
    assert tc.delete(f"{API}/graph/relationships/{ai.id}").status_code == 204


def test_ai_hop_keeps_a_path_ai_suggested(as_user, team, f, db):
    a, people = team
    entry = f.node(a, "mobile", GraphNodeType.ENTRY_POINT, is_entry_point=True)
    key = f.node(a, "key", GraphNodeType.VULNERABILITY)
    crown = f.node(a, "docs", GraphNodeType.SENSITIVE_RESOURCE, is_sensitive_resource=True)
    f.rel(a, entry, key, V.ANALYST_VALIDATED, relationship_type=GraphRelationshipType.EXPOSES)
    _ai_rel(f, a, key, crown)
    db.commit()
    paths = as_user(people["observer"]).get(url(a, "/attack-paths")).json()
    assert paths["total"] == 1 and paths["items"][0]["status"] == "ai_suggested"


def test_setting_the_same_status_twice_records_one_change(as_user, team, f, db):
    a, people = team
    c = as_user(people["lead"])
    s = node(c, a, "s", "entry_point").json()["id"]
    t = node(c, a, "t", "vulnerability").json()["id"]
    rid = rel(c, a, s, t).json()["id"]
    for _ in range(3):
        r = c.post(
            f"{API}/graph/relationships/{rid}/validation", json={"status": "analyst_validated"}
        )
        assert r.status_code == 200
    assert (
        db.scalar(
            select(func.count()).where(
                AuditLog.action == "attack_graph.relationship_validated",
                AuditLog.entity_id == uuid_of(rid),
            )
        )
        == 1
    )


# ============================================================ permissions
def test_roles(as_user, portal, db):
    a, people, _, _, ev = portal
    obs = as_user(people["observer"])
    assert obs.get(url(a, "/graph")).json()["permissions"] == {"edit": False, "validate": False}
    assert obs.get(url(a, "/attack-paths")).status_code == 200
    assert obs.post(url(a, "/graph/build"), json={}).status_code == 403
    assert node(obs, a, "x").status_code == 403
    tester = as_user(people["tester"])
    assert tester.get(url(a, "/graph")).json()["permissions"] == {"edit": True, "validate": True}
    s = node(tester, a, "s", "entry_point").json()["id"]
    t = node(tester, a, "t", "vulnerability").json()["id"]
    rid = rel(tester, a, s, t).json()["id"]
    rev = as_user(people["reviewer"])
    assert rev.get(url(a, "/graph")).json()["permissions"] == {"edit": False, "validate": True}
    assert node(rev, a, "x").status_code == 403  # reviewers validate; they don't draw
    assert (
        rev.patch(f"{API}/graph/relationships/{rid}", json={"confidence": "high"}).status_code
        == 403
    )
    r = rev.post(f"{API}/graph/relationships/{rid}/evidence", json={"evidence_ids": [str(ev.id)]})
    assert r.status_code == 200
    r = rev.post(
        f"{API}/graph/relationships/{rid}/validation", json={"status": "evidence_confirmed"}
    )
    assert r.status_code == 200
    assert (
        obs.post(
            f"{API}/graph/relationships/{rid}/validation", json={"status": "unverified"}
        ).status_code
        == 403
    )
    # Creating an already-validated relationship needs the validate right too.
    assert (
        rel(tester, a, t, s, "leads_to", validation_status="analyst_validated").status_code == 201
    )


def test_other_workspaces_get_404_everywhere(as_user, portal, f, db):
    a, people, _, v, ev = portal
    lead = as_user(people["lead"])
    build(lead, a)
    g = graph(lead, a)
    nid, rid = g["nodes"][0]["id"], g["relationships"][0]["id"]
    eve = as_user(people["eve"])
    for method, path, body in [
        ("get", url(a, "/graph"), None),
        ("get", url(a, "/attack-paths"), None),
        ("get", url(a, "/graph/evidence"), None),
        ("post", url(a, "/graph/build"), {}),
        ("post", url(a, "/graph/nodes"), {"node_type": "asset", "label": "x"}),
        ("post", url(a, "/graph/relationships"),
         {"source_node_id": nid, "target_node_id": nid, "relationship_type": "reaches",
          "explanation": "xxxxxxxxxxxx"}),
        ("get", f"{API}/graph/nodes/{nid}", None),
        ("patch", f"{API}/graph/nodes/{nid}", {"label": "pwned"}),
        ("delete", f"{API}/graph/nodes/{nid}", None),
        ("get", f"{API}/graph/relationships/{rid}", None),
        ("patch", f"{API}/graph/relationships/{rid}", {"confidence": "high"}),
        ("post", f"{API}/graph/relationships/{rid}/validation", {"status": "analyst_validated"}),
        ("post", f"{API}/graph/relationships/{rid}/evidence", {"evidence_ids": [str(ev.id)]}),
        ("delete", f"{API}/graph/relationships/{rid}/evidence/{ev.id}", None),
        ("delete", f"{API}/graph/relationships/{rid}", None),
    ]:  # fmt: skip
        r = getattr(eve, method)(path, **({"json": body} if body is not None else {}))
        assert r.status_code == 404, (method, path, r.status_code)
    # Eve's own assessment can't reference our nodes or evidence either.
    other = people["other_assessment"]
    mine = node(eve, other, "mine").json()["id"]
    assert rel(eve, other, mine, nid).status_code == 422
    r = eve.get(url(other, "/graph/evidence"), params={"relationship_id": rid})
    assert r.status_code == 404
    assert graph(lead, a) == g  # nothing changed


def test_archived_and_demo_are_read_only(as_user, team, f, db):
    a, people = team
    c = as_user(people["lead"])
    s = node(c, a, "s", "entry_point").json()["id"]
    a.status = AssessmentStatus.ARCHIVED
    db.commit()
    assert c.post(url(a, "/graph/build"), json={}).status_code == 409
    assert node(c, a, "x").status_code == 409
    assert c.patch(f"{API}/graph/nodes/{s}", json={"label": "y"}).status_code == 409
    assert c.get(url(a, "/graph")).status_code == 200
    demo = f.assessment(f.org("Demo", is_demo=True), "Demo VAPT")
    db.commit()
    assert c.get(url(demo, "/graph")).status_code == 200
    assert c.post(url(demo, "/graph/build"), json={}).status_code == 403


# ================================================================== deletes
def test_deleting_a_node_with_validated_relationships_needs_confirmation(as_user, team, db):
    a, people = team
    c = as_user(people["lead"])
    s = node(c, a, "s", "entry_point").json()["id"]
    t = node(c, a, "t", "vulnerability").json()["id"]
    rel(c, a, s, t, validation_status="analyst_validated")
    r = c.delete(f"{API}/graph/nodes/{t}")
    assert r.status_code == 409 and r.json()["error"]["details"]["validated_relationships"] == 1
    assert c.delete(f"{API}/graph/nodes/{t}", params={"cascade": "true"}).status_code == 204
    assert db.scalar(select(func.count()).select_from(AttackGraphRelationship)) == 0
    entry = db.scalar(select(AuditLog).where(AuditLog.action == "attack_graph.node_deleted"))
    assert entry.details["validated_relationships_deleted"] == 1
    assert entry.assessment_id == a.id


def test_findings_and_assets_drawn_by_the_builder_can_still_be_deleted(as_user, portal, db):
    a, people, assets, v, _ = portal
    c = as_user(people["lead"])
    build(c, a)
    assert c.delete(f"{API}/vulnerabilities/{v['xss'].id}").status_code == 204
    assert not db.scalar(
        select(func.count()).where(AttackGraphNode.vulnerability_id == v["xss"].id)
    )
    # Once someone works on the node, it blocks the delete.
    g = graph(c, a)
    bola = node_by_label(g, f"{v['bola'].finding_ref} · BOLA on documents")
    rid = next(r["id"] for r in g["relationships"] if r["target"] == bola["id"])
    c.post(f"{API}/graph/relationships/{rid}/validation", json={"status": "analyst_validated"})
    r = c.delete(f"{API}/vulnerabilities/{v['bola'].id}")
    assert r.status_code == 409 and r.json()["error"]["details"]["graph_nodes"] == 1
    # The quiet asset has no node; the API's node is pruned only when untouched.
    r = c.delete(f"{API}/assets/{assets['db'].id}")
    assert r.status_code == 204  # its builder-made asset and impact nodes went with it


def test_import_undo_keeps_evidence_that_supports_the_graph(as_user, team, db):
    from tests.test_imports import upload

    a, people = team
    c = as_user(people["lead"])
    job = upload(c, a, "burp_xml", "burp.xml").json()
    ev = db.scalar(select(Evidence).where(Evidence.import_job_id == uuid_of(job["id"])))
    s = node(c, a, "s", "entry_point").json()["id"]
    t = node(c, a, "t", "vulnerability").json()["id"]
    rel(c, a, s, t, validation_status="evidence_confirmed", evidence_ids=[str(ev.id)])
    r = c.delete(f"{API}/imports/{job['id']}")
    assert r.status_code == 409 and "attack-graph" in r.json()["error"]["message"]


def uuid_of(x):
    import uuid

    return uuid.UUID(x)


# ===================================================================== misc
def test_every_write_is_audited_in_the_assessment(as_user, team, db):
    a, people = team
    c = as_user(people["lead"])
    s = node(c, a, "s", "entry_point").json()["id"]
    t = node(c, a, "t", "vulnerability").json()["id"]
    rid = rel(c, a, s, t).json()["id"]
    c.patch(f"{API}/graph/nodes/{s}", json={"label": "s2"})
    c.patch(f"{API}/graph/relationships/{rid}", json={"confidence": "high"})
    c.post(f"{API}/graph/relationships/{rid}/validation", json={"status": "analyst_validated"})
    c.delete(f"{API}/graph/relationships/{rid}")
    c.delete(f"{API}/graph/nodes/{t}")
    actions = db.scalars(
        select(AuditLog.action)
        .where(AuditLog.assessment_id == a.id, AuditLog.action.like("attack_graph.%"))
        .order_by(AuditLog.created_at)
    ).all()
    assert sorted(actions) == sorted(
        [
            "attack_graph.node_created",
            "attack_graph.node_created",
            "attack_graph.relationship_created",
            "attack_graph.node_updated",
            "attack_graph.relationship_updated",
            "attack_graph.relationship_validated",
            "attack_graph.relationship_deleted",
            "attack_graph.node_deleted",
        ]
    )
    detail = c.get(f"{API}/graph/nodes/{s}").json()
    assert detail["history"][0]["action"] == "attack_graph.node_updated"


def test_dashboard_and_graph_count_the_same_paths(as_user, portal, db):
    a, people, _, _, _ = portal
    c = as_user(people["manager"])
    build(c, a)
    dash = c.get(f"{API}/workspaces/{a.organization_id}/dashboard").json()
    assert dash["attack_paths"]["total"] == c.get(url(a, "/attack-paths")).json()["total"] == 2


def test_node_detail_shows_the_findings_evidence_masked(as_user, portal, db, f):
    a, people, _, v, _ = portal
    f.evidence(a, "Token", vulnerability_id=v["sqli"].id,
               content_text="Authorization: Bearer abcdefghijklmnop")  # fmt: skip
    db.commit()
    c = as_user(people["observer"])
    build(as_user(people["lead"]), a)
    sqli = node_by_label(graph(c, a), f"{v['sqli'].finding_ref} · SQL injection")
    d = c.get(f"{API}/graph/nodes/{sqli['id']}").json()
    assert d["finding_evidence_total"] == 2 and d["relationships_in"] == 1
    assert all("abcdefghijklmnop" not in (e["content"] or "") for e in d["finding_evidence"])


# ============================================================== concurrency
def _parallel(db, user, n, work):
    import threading

    barrier = threading.Barrier(n)
    out: list = []

    def run():
        s = Session(bind=db.get_bind(), autoflush=False)
        try:
            u = s.get(type(user), user.id)
            barrier.wait(5)
            work(s, Principal(user=u, session=None))
            s.commit()
            out.append("ok")
        except Exception as exc:  # noqa: BLE001 — reported to the test
            s.rollback()
            out.append(type(exc).__name__)
        finally:
            s.close()

    threads = [threading.Thread(target=run) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(20)
    return sorted(out)


pg_only = pytest.mark.skipif(
    not os.environ.get("TEST_DATABASE_URL"), reason="concurrent writers need PostgreSQL"
)


@pg_only
def test_concurrent_builds_draw_everything_once(db, portal):
    a, people, _, _, _ = portal
    outcomes = _parallel(
        db, people["lead"], 4,
        lambda s, p: graph_builder.build(s, p, a.id, restore_removed=False),
    )  # fmt: skip
    assert outcomes == ["ok"] * 4
    keys = db.scalars(
        select(AttackGraphNode.builder_key).where(AttackGraphNode.assessment_id == a.id)
    ).all()
    assert len(keys) == len(set(keys)) > 0


@pg_only
def test_concurrent_validations_record_one_change(db, team, f):
    a, people = team
    s, t = f.node(a, "s"), f.node(a, "t", GraphNodeType.VULNERABILITY)
    r = f.rel(a, s, t, V.UNVERIFIED)
    db.commit()
    outcomes = _parallel(
        db, people["lead"], 6,
        lambda sess, p: graph_svc.set_validation(sess, p, r.id, "analyst_validated", None),
    )  # fmt: skip
    assert outcomes == ["ok"] * 6
    assert (
        db.scalar(
            select(func.count()).where(AuditLog.action == "attack_graph.relationship_validated")
        )
        == 1
    )


@pg_only
def test_concurrent_unlinks_never_leave_a_confirmed_relationship_without_evidence(db, team, f):
    a, people = team
    s, t = f.node(a, "s"), f.node(a, "t", GraphNodeType.VULNERABILITY)
    r = f.rel(a, s, t, V.EVIDENCE_CONFIRMED)
    e1, e2 = f.evidence(a, "one"), f.evidence(a, "two")
    f.link(r, e1)
    f.link(r, e2)
    db.commit()
    ids = iter([e1.id, e2.id, e1.id, e2.id])
    lock = __import__("threading").Lock()

    def work(sess, p):
        with lock:
            eid = next(ids)
        graph_svc.unlink_evidence(sess, p, r.id, eid)

    _parallel(db, people["lead"], 4, work)
    db.expire_all()
    left = db.scalar(
        select(func.count()).select_from(
            __import__("app.models", fromlist=["RelationshipEvidence"]).RelationshipEvidence
        )
    )
    assert left == 1


# ================================================================ migration
def test_migration_0007_repairs_labels_and_timestamps(tmp_path):
    from app.models import Assessment
    from app.models.enums import AssessmentType

    url_ = f"sqlite:///{tmp_path / 'm.db'}"
    cfg = Config(str(BACKEND / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND / "alembic"))
    cfg.set_main_option("sqlalchemy.url", url_)
    cfg.attributes["skip_logging"] = True
    command.upgrade(cfg, "0006")
    engine = create_engine(url_)
    nodes_t = AttackGraphNode.__table__
    rels_t = AttackGraphRelationship.__table__
    with Session(engine) as s:  # data as it could exist before 0007 (manual edits)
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
            organization_id=o.id, name="A", client_name="C",
            assessment_type=AssessmentType.WEB_APPLICATION,
        )  # fmt: skip
        s.add(a)
        s.flush()
        now = datetime.now(UTC)
        vid = s.execute(
            Vulnerability.__table__.insert()
            .values(assessment_id=a.id, finding_ref="VX-0001", title="T", severity=Severity.LOW,
                    status=FindingStatus.OPEN, first_seen_at=now, last_seen_at=now)
            .returning(Vulnerability.__table__.c.id)
        ).scalar_one()  # fmt: skip
        ids = []
        for i, (label, vuln) in enumerate((("one", vid), ("two", vid), ("three", None))):
            at = now + timedelta(seconds=i)
            ids.append(
                s.execute(
                    nodes_t.insert()
                    .values(assessment_id=a.id, node_type="vulnerability", label=label,
                            vulnerability_id=vuln, is_entry_point=False,
                            is_sensitive_resource=False, properties={}, created_at=at,
                            updated_at=at)
                    .returning(nodes_t.c.id)
                ).scalar_one()
            )  # fmt: skip
        for src, tgt, status in ((0, 1, "ai_suggested"), (1, 2, "analyst_validated")):
            s.execute(
                rels_t.insert().values(
                    assessment_id=a.id, source_node_id=ids[src], target_node_id=ids[tgt],
                    relationship_type="leads_to", explanation="x", confidence="low",
                    validation_status=status, origin="analyst", created_at=now, updated_at=now,
                )
            )  # fmt: skip
        s.commit()
    command.upgrade(cfg, "head")
    with Session(engine) as s:
        statuses = dict(s.execute(select(rels_t.c.validation_status, rels_t.c.validated_at)).all())
        linked = (
            s.execute(select(nodes_t.c.label).where(nodes_t.c.vulnerability_id.is_not(None)))
            .scalars()
            .all()
        )
    assert set(statuses) == {"unverified", "analyst_validated"}
    assert statuses["analyst_validated"] is not None
    assert linked == ["one"]  # the older node keeps the finding
    command.downgrade(cfg, "0006")
    engine.dispose()


def test_builder_inserts_fall_back_one_by_one_when_an_analyst_got_there_first(db, team, f):
    """The batch insert fails on the unique keys; the builder then inserts
    row by row, adopts the analyst's node and skips the duplicate relationship."""
    from app.services.attackgraph.builder import NodePlan, _insert_all, _insert_nodes

    a, _ = team
    v1, v2 = f.vuln(a), f.vuln(a)
    theirs = f.node(a, "analyst's node", GraphNodeType.VULNERABILITY, vulnerability_id=v1.id)
    pending = []
    for v in (v1, v2):
        key = f"finding:{v.id}"
        np = NodePlan(key, GraphNodeType.VULNERABILITY, v.title, vulnerability_id=v.id)
        n = AttackGraphNode(assessment_id=a.id, node_type=np.node_type, label=np.label,
                            vulnerability_id=v.id, properties={}, builder_key=key)  # fmt: skip
        pending.append((key, np, n))
    ids: dict = {}
    assert _insert_nodes(db, a.id, pending, ids) == 1
    assert ids[f"finding:{v1.id}"] == theirs.id
    assert ids[f"finding:{v2.id}"] != theirs.id
    s, t = f.node(a, "s"), f.node(a, "t")
    f.rel(a, s, t, V.UNVERIFIED, relationship_type=GraphRelationshipType.REACHES)

    def mk(rtype):
        return AttackGraphRelationship(
            assessment_id=a.id, source_node_id=s.id, target_node_id=t.id, relationship_type=rtype,
            explanation="rule", validation_status=V.UNVERIFIED, origin=RelationshipOrigin.RULE,
        )  # fmt: skip

    assert (
        _insert_all(db, [mk(GraphRelationshipType.REACHES), mk(GraphRelationshipType.EXPOSES)]) == 1
    )


# ============================================================ review fixes
def test_graph_listing_cuts_long_texts_and_the_detail_has_them_all(as_user, team, f, db):
    a, people = team
    long = "Because " + "a very long reason " * 300
    s = f.node(a, "s", GraphNodeType.ENTRY_POINT, properties={"description": "d" * 4000})
    t = f.node(a, "t", GraphNodeType.VULNERABILITY)
    r = f.rel(a, s, t, V.UNVERIFIED, explanation=long)
    db.commit()
    c = as_user(people["observer"])
    g = graph(c, a)
    gr = next(x for x in g["relationships"] if x["id"] == str(r.id))
    gn = next(x for x in g["nodes"] if x["id"] == str(s.id))
    assert gr["explanation_truncated"] and len(gr["explanation"]) <= 201
    assert gn["description_truncated"] and len(gn["description"]) <= 201
    assert c.get(f"{API}/graph/relationships/{r.id}").json()["explanation"] == long
    assert c.get(f"{API}/graph/nodes/{s.id}").json()["description"] == "d" * 4000
    short = next(x for x in g["nodes"] if x["id"] == str(t.id))
    assert short["description_truncated"] is False


def test_a_node_deleted_by_another_request_is_404_not_500(db, team, f):
    """Regression: the row lock used .one(), so an edit or delete racing a
    delete raised NoResultFound (500). The session still holds the node, as a
    request that looked it up just before the other request deleted it."""
    from sqlalchemy import delete as sql_delete

    from app.core.errors import NotFoundError
    from app.schemas.attack_graph import NodePatch

    a, people = team
    n = f.node(a, "doomed")
    db.commit()
    p = Principal(user=people["lead"], session=None)
    db.execute(
        sql_delete(AttackGraphNode)
        .where(AttackGraphNode.id == n.id)
        .execution_options(synchronize_session=False)
    )
    with pytest.raises(NotFoundError):
        graph_svc.update_node(db, p, n.id, NodePatch(label="x"))
    with pytest.raises(NotFoundError):
        graph_svc.delete_node(db, p, n.id, cascade=False)
    with pytest.raises(NotFoundError):
        graph_svc.node_detail(db, p, n.id)


def test_evidence_search_treats_wildcards_literally(as_user, team, f, db):
    a, people = team
    f.evidence(a, "100% reproducible")
    f.evidence(a, "plain request")
    db.commit()
    c = as_user(people["tester"])

    def found(q):
        items = c.get(url(a, "/graph/evidence"), params={"q": q}).json()["items"]
        return [i["title"] for i in items]

    assert found("%") == ["100% reproducible"]
    assert found("_") == []
    assert found("PLAIN") == ["plain request"]


def test_node_detail_includes_merged_duplicates_evidence(as_user, team, f, db):
    a, people = team
    keep = f.vuln(a, title="kept")
    dup = f.vuln(a, title="dup", duplicate_of_id=keep.id)
    f.evidence(a, "own", vulnerability_id=keep.id)
    f.evidence(a, "from the duplicate", vulnerability_id=dup.id)
    n = f.node(a, "kept", GraphNodeType.VULNERABILITY, vulnerability_id=keep.id)
    db.commit()
    d = as_user(people["observer"]).get(f"{API}/graph/nodes/{n.id}").json()
    assert d["finding_evidence_total"] == 2
    via = {e["title"]: e["via_finding_ref"] for e in d["finding_evidence"]}
    assert via == {"own": None, "from the duplicate": dup.finding_ref}


@pg_only
def test_a_build_never_overwrites_an_edit_made_while_it_runs(db, portal, monkeypatch):
    """Regression: the builder read drawn nodes without a lock, so an analyst's
    edit committed during a build was overwritten by the builder's refresh."""
    import threading

    from app.schemas.attack_graph import NodePatch

    a, people, assets, _, _ = portal
    p = Principal(user=people["lead"], session=None)
    graph_builder.build(db, p, a.id, restore_removed=False)
    db.commit()
    node = db.scalar(
        select(AttackGraphNode).where(AttackGraphNode.builder_key == f"asset:{assets['web'].id}")
    )
    assets["web"].name = "portal-renamed"  # the next build wants to refresh the label
    db.commit()
    original = graph_builder._insert_nodes
    started = threading.Event()

    def slow(*args, **kw):
        started.set()
        time.sleep(1.0)
        return original(*args, **kw)

    monkeypatch.setattr(graph_builder, "_insert_nodes", slow)
    out: list = []

    def run_build():
        s = Session(bind=db.get_bind(), autoflush=False)
        try:
            graph_builder.build(s, Principal(user=s.get(type(p.user), p.user.id), session=None), a.id,
                                restore_removed=False)  # fmt: skip
            s.commit()
            out.append("built")
        finally:
            s.close()

    def run_edit():
        started.wait(5)
        s = Session(bind=db.get_bind(), autoflush=False)
        try:
            u = s.get(type(p.user), p.user.id)
            graph_svc.update_node(s, Principal(user=u, session=None), node.id,
                                  NodePatch(label="Customer portal (analyst)"))  # fmt: skip
            s.commit()
            out.append("edited")
        finally:
            s.close()

    threads = [threading.Thread(target=run_build), threading.Thread(target=run_edit)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(20)
    db.expire_all()
    final = db.get(AttackGraphNode, node.id)
    assert sorted(out) == ["built", "edited"]
    assert final.label == "Customer portal (analyst)" and final.edited_at is not None
