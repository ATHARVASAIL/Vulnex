"""Assessment management: CRUD, RBAC, membership, activity, isolation, audit."""

from __future__ import annotations

import pytest
from sqlalchemy import func, select

from app.models import Assessment, AuditLog
from app.models.enums import MemberRole, UserRole
from tests.conftest import d

API = "/api/v1/assessments"
BODY = {
    "name": "Portal Web VAPT",
    "client_name": "Acme Bank",
    "application_name": "Customer Portal",
    "assessment_type": "web_application",
    "environment": "uat",
    "scope": "https://portal.acme.test",
    "start_date": "2026-12-01",
    "end_date": "2026-12-20",
    "description": "Q4 test",
}


@pytest.fixture()
def org(f):
    return f.org("Acme")


@pytest.fixture()
def people(f, org):
    return {
        "admin": f.user(org, "Ada Admin", UserRole.ADMINISTRATOR),
        "manager": f.user(org, "Max Manager", UserRole.SECURITY_MANAGER),
        "lead": f.user(org, "Lea Lead", UserRole.SECURITY_ANALYST),
        "tester": f.user(org, "Tom Tester", UserRole.SECURITY_ANALYST),
        "outsider": f.user(org, "Ola Outsider", UserRole.SECURITY_ANALYST),
        "viewer": f.user(org, "Vic Viewer", UserRole.VIEWER),
    }


@pytest.fixture()
def assessment(f, org, people):
    a = f.assessment(org, "Existing", start_date=d("2026-11-01"))
    f.member(a, people["lead"], MemberRole.LEAD)
    f.member(a, people["tester"], MemberRole.TESTER)
    f.member(a, people["viewer"], MemberRole.OBSERVER)
    return a


def audit_count(db, action=None):
    stmt = select(func.count()).select_from(AuditLog)
    if action:
        stmt = stmt.where(AuditLog.action == action)
    return db.scalar(stmt)


# ------------------------------------------------------------------ create
def test_manager_creates_and_becomes_lead(as_user, people, db):
    c = as_user(people["manager"])
    r = c.post(API, json=BODY)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["environment"] == "uat" and body["status"] == "planned"
    assert [(m["full_name"], m["role"]) for m in body["members"]] == [("Max Manager", "lead")]
    assert body["permissions"] == {
        "edit": True,
        "delete": True,
        "manage_members": True,
        "manage_assets": True,
        "delete_assets": True,
        "write_findings": True,
        "triage_findings": True,
        "delete_findings": True,
        "manage_evidence": True,
        "reveal_evidence": True,
        "write_reports": True,
    }
    assert body["created_by_name"] == "Max Manager"
    assert audit_count(db, "assessment.created") == 1


@pytest.mark.parametrize("who", ["lead", "tester", "viewer"])
def test_only_org_wide_roles_create(as_user, people, who):
    assert as_user(people[who]).post(API, json=BODY).status_code == 403


@pytest.mark.parametrize(
    "patch",
    [
        {"name": ""},
        {"name": "   "},
        {"name": "x" * 201},
        {"client_name": None},
        {"assessment_type": "pentest"},
        {"start_date": "2026-12-20", "end_date": "2026-12-01"},
        {"unexpected": "field"},
        {"scope": "x" * 20_001},
    ],
)
def test_create_validation(as_user, people, patch):
    body = {**BODY, **patch}
    if patch.get("client_name", "") is None:
        body.pop("client_name")
    r = as_user(people["admin"]).post(API, json=body)
    assert r.status_code == 422
    assert r.json()["error"]["details"]


def test_names_unique_per_workspace_case_insensitive(as_user, people, f):
    c = as_user(people["admin"])
    assert c.post(API, json=BODY).status_code == 201
    assert c.post(API, json={**BODY, "name": BODY["name"].upper()}).status_code == 409
    other_org = f.org("Other")
    other_admin = as_user(f.user(other_org, role=UserRole.ADMINISTRATOR))
    assert other_admin.post(API, json=BODY).status_code == 201


# -------------------------------------------------------------- visibility
def test_list_visibility_by_role(as_user, people, assessment, f, org):
    f.assessment(org, "Not a member")
    names = lambda who: [a["name"] for a in as_user(people[who]).get(API).json()["items"]]  # noqa: E731
    assert names("admin") == names("manager") and len(names("admin")) == 2
    assert names("tester") == ["Existing"]
    assert names("viewer") == ["Existing"]
    assert names("outsider") == []


def test_non_member_analyst_gets_404_not_403(as_user, people, assessment):
    assert as_user(people["outsider"]).get(f"{API}/{assessment.id}").status_code == 404


def test_list_filters_sort_and_pagination(as_user, people, f, org):
    for i in range(7):
        f.assessment(
            org,
            f"Engagement {i:02d}",
            client_name="Globex" if i % 2 else "Initech",
            status="completed" if i < 3 else "in_progress",
        )
    c = as_user(people["admin"])
    page1 = c.get(API, params={"sort": "name", "page_size": 3}).json()
    page3 = c.get(API, params={"sort": "name", "page_size": 3, "page": 3}).json()
    assert page1["total"] == 7 and [a["name"] for a in page1["items"]][0] == "Engagement 00"
    assert len(page3["items"]) == 1
    assert c.get(API, params={"q": "globex"}).json()["total"] == 3
    assert c.get(API, params={"status": "completed"}).json()["total"] == 3
    assert c.get(API, params={"q": "%"}).json()["total"] == 0
    assert c.get(API, params={"sort": "nope"}).status_code == 422
    assert c.get(API, params={"page_size": 500}).status_code == 422


def test_list_reports_counts_and_my_role(as_user, people, assessment, f):
    asset = f.asset(assessment)
    f.vuln(assessment, asset_id=asset.id)
    item = as_user(people["lead"]).get(API).json()["items"][0]
    assert (item["member_count"], item["asset_count"], item["vulnerability_count"]) == (3, 1, 1)
    assert item["my_role"] == "lead"
    assert item["permissions"] == {
        "edit": True,
        "delete": False,
        "manage_members": True,
        "manage_assets": True,
        "delete_assets": True,
        "write_findings": True,
        "triage_findings": True,
        "delete_findings": True,
        "manage_evidence": True,
        "reveal_evidence": True,
        "write_reports": True,
    }


# ------------------------------------------------------------------ update
@pytest.mark.parametrize(
    ("who", "status"),
    [("admin", 200), ("manager", 200), ("lead", 200), ("tester", 403), ("viewer", 403)],
)
def test_edit_permissions(as_user, people, assessment, who, status):
    r = as_user(people[who]).patch(f"{API}/{assessment.id}", json={"description": "new"})
    assert r.status_code == status


def test_partial_update_records_changes(as_user, people, assessment, db):
    c = as_user(people["lead"])
    r = c.patch(f"{API}/{assessment.id}", json={"name": "Renamed", "scope": "secret scope text"})
    assert r.status_code == 200 and r.json()["name"] == "Renamed"
    assert r.json()["client_name"] == "Client"  # untouched
    entry = db.scalar(select(AuditLog).where(AuditLog.action == "assessment.updated"))
    assert entry.details["changes"]["name"] == {"from": "Existing", "to": "Renamed"}
    assert entry.details["changes"]["scope"] == {"changed": True}  # long text not copied
    # No-op PATCH writes no audit entry.
    before = audit_count(db)
    c.patch(f"{API}/{assessment.id}", json={"name": "Renamed"})
    assert audit_count(db) == before


def test_update_date_order_checked_against_stored_values(as_user, people, assessment):
    r = as_user(people["admin"]).patch(f"{API}/{assessment.id}", json={"end_date": "2026-10-01"})
    assert r.status_code == 422


def test_null_cannot_clear_required_fields(as_user, people, assessment):
    r = as_user(people["admin"]).patch(f"{API}/{assessment.id}", json={"name": None})
    assert r.status_code == 422


def test_archived_is_read_only_until_unarchived(as_user, people, assessment, db):
    c = as_user(people["manager"])
    assert c.patch(f"{API}/{assessment.id}", json={"status": "archived"}).status_code == 200
    assert audit_count(db, "assessment.status_changed") == 1
    assert c.patch(f"{API}/{assessment.id}", json={"description": "x"}).status_code == 409
    assert c.patch(f"{API}/{assessment.id}", json={"status": "completed"}).status_code == 200
    assert c.patch(f"{API}/{assessment.id}", json={"description": "x"}).status_code == 200


# ------------------------------------------------------------------ delete
@pytest.mark.parametrize(("who", "status"), [("lead", 403), ("tester", 403), ("viewer", 403)])
def test_only_org_wide_roles_delete(as_user, people, assessment, who, status):
    assert as_user(people[who]).delete(f"{API}/{assessment.id}").status_code == status


def test_delete_cascades_but_audit_trail_survives(as_user, people, assessment, f, db):
    f.vuln(assessment)
    c = as_user(people["admin"])
    c.patch(f"{API}/{assessment.id}", json={"description": "touched"})
    assert c.delete(f"{API}/{assessment.id}").status_code == 204
    assert db.get(Assessment, assessment.id) is None
    deleted = db.scalar(select(AuditLog).where(AuditLog.action == "assessment.deleted"))
    assert deleted.details["name"] == "Existing" and deleted.details["vulnerabilities"] == 1
    survivor = db.scalar(select(AuditLog).where(AuditLog.action == "assessment.updated"))
    assert survivor is not None and survivor.assessment_id is None
    assert c.get(f"{API}/{assessment.id}").status_code == 404


# ----------------------------------------------------------------- members
def test_member_lifecycle(as_user, people, assessment, db):
    c = as_user(people["lead"])
    url = f"{API}/{assessment.id}/members"
    r = c.post(url, json={"user_id": str(people["outsider"].id), "role": "tester"})
    assert r.status_code == 201 and len(r.json()) == 4
    assert c.post(url, json={"user_id": str(people["outsider"].id)}).status_code == 409
    r = c.patch(f"{url}/{people['outsider'].id}", json={"role": "reviewer"})
    assert {m["full_name"]: m["role"] for m in r.json()}["Ola Outsider"] == "reviewer"
    assert c.delete(f"{url}/{people['outsider'].id}").status_code == 200
    assert c.delete(f"{url}/{people['outsider'].id}").status_code == 404
    for action in ("member_added", "member_role_changed", "member_removed"):
        assert audit_count(db, f"assessment.{action}") == 1
    # The new member can now see it; after removal they cannot.
    assert as_user(people["outsider"]).get(f"{API}/{assessment.id}").status_code == 404


def test_member_rules(as_user, people, assessment, f, org):
    c = as_user(people["admin"])
    url = f"{API}/{assessment.id}/members"
    inactive = f.user(org, active=False)
    assert c.post(url, json={"user_id": str(inactive.id)}).status_code == 422
    foreign = f.user(f.org("Elsewhere"))
    assert c.post(url, json={"user_id": str(foreign.id)}).status_code == 404
    assert (
        as_user(people["tester"])
        .post(url, json={"user_id": str(people["outsider"].id)})
        .status_code
        == 403
    )


def test_last_lead_guard_applies_to_analysts_not_managers(as_user, people, assessment):
    url = f"{API}/{assessment.id}/members/{people['lead'].id}"
    lead = as_user(people["lead"])
    assert lead.patch(url, json={"role": "tester"}).status_code == 409
    assert lead.delete(url).status_code == 409
    assert as_user(people["manager"]).delete(url).status_code == 200


# ---------------------------------------------------------------- activity
def test_activity_history_is_paginated_and_scoped(as_user, people, assessment, f, org):
    c = as_user(people["admin"])
    for i in range(4):
        c.patch(f"{API}/{assessment.id}", json={"description": f"v{i}"})
    other = f.assessment(org, "Other")
    c.patch(f"{API}/{other.id}", json={"description": "noise"})
    page = c.get(f"{API}/{assessment.id}/activity", params={"page_size": 3}).json()
    assert page["total"] == 4 and len(page["items"]) == 3
    assert all(i["assessment_name"] == "Existing" for i in page["items"])
    assert as_user(people["outsider"]).get(f"{API}/{assessment.id}/activity").status_code == 404


# ------------------------------------------------------------- demo workspace
def test_demo_workspace_is_read_only_for_everyone(as_user, people, f):
    demo = f.org("Demo", is_demo=True)
    a = f.assessment(demo, "Sample")
    c = as_user(people["admin"])
    listed = c.get(API, params={"workspace_id": str(demo.id)}).json()
    assert [x["name"] for x in listed["items"]] == ["Sample"]
    assert not any(listed["items"][0]["permissions"].values())
    assert c.get(f"{API}/{a.id}").status_code == 200
    assert c.patch(f"{API}/{a.id}", json={"description": "x"}).status_code == 403
    assert c.delete(f"{API}/{a.id}").status_code == 403


# ------------------------------------------- cross-organization: always 404
def _foreign_requests(a, u):
    m = f"{API}/{a.id}/members"
    return [
        ("GET", f"{API}/{a.id}", None),
        ("PATCH", f"{API}/{a.id}", {"description": "x"}),
        ("DELETE", f"{API}/{a.id}", None),
        ("GET", m, None),
        ("POST", m, {"user_id": str(u.id)}),
        ("PATCH", f"{m}/{u.id}", {"role": "tester"}),
        ("DELETE", f"{m}/{u.id}", None),
        ("GET", f"{API}/{a.id}/activity", None),
        ("GET", API + f"?workspace_id={a.organization_id}", None),
        ("GET", f"/api/v1/workspaces/{a.organization_id}/dashboard", None),
        ("GET", f"/api/v1/workspaces/{a.organization_id}/assessments", None),
        ("PATCH", f"/api/v1/users/{u.id}", {"full_name": "Hacked"}),
    ]


@pytest.mark.parametrize("idx", range(12))
def test_other_workspace_resources_are_not_found(as_user, f, idx, db):
    victim_org = f.org("Victim")
    victim_user = f.user(victim_org, role=UserRole.SECURITY_ANALYST)
    a = f.assessment(victim_org, "Secret engagement")
    f.member(a, victim_user, MemberRole.LEAD)
    attacker = as_user(f.user(f.org("Attacker"), role=UserRole.ADMINISTRATOR))
    method, url, body = _foreign_requests(a, victim_user)[idx]
    before = audit_count(db)
    r = attacker.request(method, url, json=body)
    assert r.status_code == 404, (method, url, r.status_code, r.text)
    assert "Secret engagement" not in r.text
    assert audit_count(db) == before  # nothing changed, nothing logged
    assert db.get(Assessment, a.id).description is None


# --------------------------------------------- every write leaves an audit entry
def test_every_assessment_write_is_audited(as_user, people, db):
    c = as_user(people["admin"])
    steps = []
    a = c.post(API, json=BODY).json()
    steps.append("assessment.created")
    c.patch(f"{API}/{a['id']}", json={"scope": "new"})
    steps.append("assessment.updated")
    c.patch(f"{API}/{a['id']}", json={"status": "in_progress"})
    steps.append("assessment.status_changed")
    mem = f"{API}/{a['id']}/members"
    c.post(mem, json={"user_id": str(people["tester"].id)})
    steps.append("assessment.member_added")
    c.patch(f"{mem}/{people['tester'].id}", json={"role": "reviewer"})
    steps.append("assessment.member_role_changed")
    c.delete(f"{mem}/{people['tester'].id}")
    steps.append("assessment.member_removed")
    c.delete(f"{API}/{a['id']}")
    steps.append("assessment.deleted")
    logged = list(
        db.scalars(
            select(AuditLog.action)
            .where(AuditLog.action.like("assessment.%"))
            .order_by(AuditLog.created_at)
        )
    )
    assert logged == steps
    actors = set(db.scalars(select(AuditLog.actor_id).where(AuditLog.action.like("assessment.%"))))
    assert actors == {people["admin"].id}


def test_dashboard_is_scoped_for_restricted_roles(as_user, people, assessment, f, org):
    hidden = f.assessment(org, "Hidden")
    f.vuln(hidden)
    f.vuln(assessment)
    f.log(org, hidden, "hidden activity")
    f.log(org, assessment, "visible activity")
    tester = as_user(people["tester"])
    body = tester.get(f"/api/v1/workspaces/{org.id}/dashboard").json()
    assert body["totals"]["assessments"] == 1 and body["totals"]["vulnerabilities"] == 1
    assert [x["summary"] for x in body["recent_activity"]] == ["visible activity"]
    r = tester.get(
        f"/api/v1/workspaces/{org.id}/dashboard", params={"assessment_id": str(hidden.id)}
    )
    assert r.status_code == 404
    admin = as_user(people["admin"]).get(f"/api/v1/workspaces/{org.id}/dashboard").json()
    assert admin["totals"]["vulnerabilities"] == 2
    # Sign-in events never appear in the dashboard feed.
    assert not any(x["action"].startswith("auth.") for x in admin["recent_activity"])
