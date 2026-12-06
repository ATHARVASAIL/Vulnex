"""Phase 11: team management, temporary passwords, finding comments,
ownership and remediation, notifications, the audit-log viewer and
integrations."""

from __future__ import annotations

import csv
import io
import re
import uuid
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import func, select

from app.models import AuditLog, Comment, ImportJob, Notification, User
from app.models.enums import (
    AssessmentStatus,
    FindingStatus,
    ImporterKind,
    ImportStatus,
    MemberRole,
    NotificationKind,
    UserRole,
)
from app.services import notifications as notif_service
from tests.conftest import login_as

API = "/api/v1"
FIX = Path(__file__).parent / "fixtures" / "imports"
TEMP_PW = re.compile(r"^[A-Za-z2-9]{5}(-[A-Za-z2-9]{5}){3}$")
TOKEN = "abcdefghijklmnopqrstuvwxyz012345"


@pytest.fixture()
def team(f, db):
    org = f.org("Acme")
    people = {
        "admin": f.user(org, "Ada Admin", UserRole.ADMINISTRATOR),
        "manager": f.user(org, "Max Manager", UserRole.SECURITY_MANAGER),
        "lead": f.user(org, "Lea Lead"),
        "tester": f.user(org, "Tom Tester"),
        "tester2": f.user(org, "Tia Tester"),
        "reviewer": f.user(org, "Rae Reviewer"),
        "observer": f.user(org, "Oli Observer", UserRole.VIEWER),
        "outsider": f.user(org, "Ned Nonmember"),
    }
    a = f.assessment(org, "Portal")
    for key, role in (
        ("lead", MemberRole.LEAD),
        ("tester", MemberRole.TESTER),
        ("tester2", MemberRole.TESTER),
        ("reviewer", MemberRole.REVIEWER),
        ("observer", MemberRole.OBSERVER),
    ):
        f.member(a, people[key], role)
    v = [f.vuln(a, title=f"Finding {i}") for i in range(4)]
    other = f.org("Globex")
    stranger = f.user(other, "Sam Stranger", UserRole.ADMINISTRATOR)
    b = f.assessment(other, "Their app")
    w = f.vuln(b, title="Theirs")
    db.commit()
    return {"org": org, "a": a, "v": v, "other": other, "stranger": stranger, "b": b, "w": w,
            **people}  # fmt: skip


def _notes(db, user) -> list[Notification]:
    db.expire_all()
    return list(db.scalars(select(Notification).where(Notification.user_id == user.id)))


# ================================================================== team
def test_the_team_is_for_administrators_and_managers(as_user, team):
    for key in ("admin", "manager"):
        r = as_user(team[key]).get(f"{API}/team/users")
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["total"] == 8  # the other workspace's admin isn't listed
        tom = next(u for u in body["items"] if u["full_name"] == "Tom Tester")
        assert tom["assessments"] == 1 and tom["open_findings"] == 0
    for key in ("lead", "tester", "observer"):
        assert as_user(team[key]).get(f"{API}/team/users").status_code == 403
        assert as_user(team[key]).get(f"{API}/team/users/{team['tester'].id}").status_code == 403


def test_team_listing_filters_and_pages(as_user, team, db):
    team["outsider"].is_active = False
    db.commit()
    c = as_user(team["admin"])
    assert c.get(f"{API}/team/users", params={"q": "tester"}).json()["total"] == 2
    assert c.get(f"{API}/team/users", params={"q": "%"}).json()["total"] == 0  # literal
    assert c.get(f"{API}/team/users", params={"role": "viewer"}).json()["total"] == 1
    assert c.get(f"{API}/team/users", params={"status": "inactive"}).json()["total"] == 1
    assert c.get(f"{API}/team/users", params={"status": "all"}).json()["total"] == 8
    page = c.get(f"{API}/team/users", params={"page_size": 3, "page": 2}).json()
    assert len(page["items"]) == 3 and page["total"] == 7
    assert c.get(f"{API}/team/users", params={"status": "nope"}).status_code == 422


def test_user_detail_lists_assignments_and_rights(as_user, team, f, db):
    archived = f.assessment(team["org"], "Old", status=AssessmentStatus.ARCHIVED)
    f.member(archived, team["tester"], MemberRole.TESTER)
    team["v"][0].owner_id = team["tester"].id
    team["v"][0].remediation_due_date = date.today() - timedelta(days=3)
    db.commit()
    admin = as_user(team["admin"])
    d = admin.get(f"{API}/team/users/{team['tester'].id}").json()
    assert {m["assessment_name"]: m["can_manage"] for m in d["memberships"]} == {
        "Old": False,
        "Portal": True,
    }
    assert d["open_findings"] == 1 and d["overdue_findings"] == 1
    assert d["permissions"] == {"edit": True, "deactivate": True, "reset_password": True,
                                "sign_out": True, "assign": True, "reset_mfa": False}  # fmt: skip
    me = admin.get(f"{API}/team/users/{team['admin'].id}").json()["permissions"]
    assert not me["deactivate"] and not me["reset_password"]
    mgr = as_user(team["manager"]).get(f"{API}/team/users/{team['tester'].id}").json()
    assert mgr["permissions"]["assign"] and not mgr["permissions"]["reset_password"]
    assert admin.get(f"{API}/team/users/{team['stranger'].id}").status_code == 404
    # Assignable: not archived, not already on it.
    new = f.assessment(team["org"], "New one")
    db.commit()
    names = {x["name"] for x in admin.get(
        f"{API}/team/users/{team['tester'].id}/assignable-assessments").json()}  # fmt: skip
    assert names == {"New one"} and new.name in names


def test_a_created_account_starts_with_a_temporary_password(as_user, team, make_client, db):
    admin = as_user(team["admin"])
    r = admin.post(f"{API}/users", json={"email": "new@example.test", "full_name": "New Person",
                                         "role": "security_analyst"})  # fmt: skip
    assert r.status_code == 201, r.text
    temp = r.json()["temporary_password"]
    assert TEMP_PW.match(temp) and r.json()["must_change_password"]
    user = db.scalar(select(User).where(User.email == "new@example.test"))
    # The password is in no audit entry.
    assert not any(temp in str(x.details) + x.summary for x in db.scalars(select(AuditLog)))

    c = login_as(make_client(), user, temp)
    me = c.get(f"{API}/auth/me").json()
    assert me["must_change_password"] is True
    blocked = c.get(f"{API}/assessments")
    assert blocked.status_code == 403
    assert blocked.json()["error"]["code"] == "password_change_required"
    upload = c.post(f"{API}/evidence", data={"assessment_id": str(team["a"].id)},
                    files={"file": ("a.txt", b"x", "text/plain")})  # fmt: skip
    assert upload.status_code == 403  # the upload routes are gated too
    assert c.get(f"{API}/notifications").status_code == 403
    r = c.post(f"{API}/auth/change-password",
               json={"current_password": temp, "new_password": "my own long passphrase"})  # fmt: skip
    assert r.status_code == 204, r.text
    assert c.get(f"{API}/auth/me").json()["must_change_password"] is False
    assert c.get(f"{API}/assessments").status_code == 200


def test_an_admin_chosen_password_must_be_replaced_too(as_user, team, make_client, db):
    r = as_user(team["admin"]).post(
        f"{API}/users",
        json={"email": "chosen@example.test", "full_name": "Chosen", "role": "viewer",
              "password": "an admin chose this one"},
    )  # fmt: skip
    assert r.status_code == 201 and r.json()["temporary_password"] is None
    user = db.scalar(select(User).where(User.email == "chosen@example.test"))
    c = login_as(make_client(), user, "an admin chose this one")
    assert c.get(f"{API}/workspaces").json()["error"]["code"] == "password_change_required"


def test_resetting_a_password(as_user, team, make_client, db):
    tom_client = as_user(team["tester"])
    team["tester"].failed_login_count = 4
    team["tester"].locked_until = datetime.now(UTC) + timedelta(minutes=10)
    db.commit()
    admin = as_user(team["admin"])
    r = admin.post(f"{API}/team/users/{team['tester'].id}/reset-password")
    assert r.status_code == 200, r.text
    temp = r.json()["temporary_password"]
    assert TEMP_PW.match(temp) and r.json()["sessions_revoked"] >= 1
    assert tom_client.get(f"{API}/auth/me").status_code == 401  # signed out everywhere
    db.expire_all()
    tom = db.get(User, team["tester"].id)
    assert tom.must_change_password and tom.locked_until is None and tom.failed_login_count == 0
    c = login_as(make_client(), tom, temp)
    assert c.get(f"{API}/assessments").status_code == 403
    entry = db.scalar(select(AuditLog).where(AuditLog.action == "user.password_reset"))
    assert entry is not None and temp not in str(entry.details)
    # Who and whom.
    assert admin.post(f"{API}/team/users/{team['admin'].id}/reset-password").status_code == 409
    assert as_user(team["manager"]).post(
        f"{API}/team/users/{team['tester2'].id}/reset-password").status_code == 403  # fmt: skip
    assert admin.post(f"{API}/team/users/{team['stranger'].id}/reset-password").status_code == 404
    team["outsider"].is_active = False
    db.commit()
    assert admin.post(f"{API}/team/users/{team['outsider'].id}/reset-password").status_code == 409


def test_signing_someone_out_everywhere(as_user, team, db):
    t1, t2 = as_user(team["tester"]), as_user(team["tester"])
    admin = as_user(team["admin"])
    r = admin.post(f"{API}/team/users/{team['tester'].id}/sign-out")
    assert r.status_code == 200 and r.json()["sessions_revoked"] == 2
    assert (
        t1.get(f"{API}/auth/me").status_code == 401 and t2.get(f"{API}/auth/me").status_code == 401
    )
    # Signing yourself out keeps the current session.
    other = as_user(team["admin"])
    assert (
        admin.post(f"{API}/team/users/{team['admin'].id}/sign-out").json()["sessions_revoked"] == 1
    )
    assert admin.get(f"{API}/auth/me").status_code == 200
    assert other.get(f"{API}/auth/me").status_code == 401
    assert as_user(team["manager"]).post(
        f"{API}/team/users/{team['tester'].id}/sign-out").status_code == 403  # fmt: skip
    assert db.scalar(select(func.count()).where(AuditLog.action == "user.signed_out")) == 2


# ============================================================== comments
def test_comment_rights(as_user, team, db):
    v = team["v"][0]
    url = f"{API}/vulnerabilities/{v.id}/comments"
    tom, rae, obs, lea = (as_user(team[k]) for k in ("tester", "reviewer", "observer", "lead"))
    r = tom.post(url, json={"body": "Reproduced on staging too."})
    assert r.status_code == 201, r.text
    cid = r.json()["id"]
    assert r.json()["can_edit"] and r.json()["can_delete"]
    assert rae.post(url, json={"body": "Agreed."}).status_code == 201
    assert obs.post(url, json={"body": "I can't."}).status_code == 403
    page = obs.get(url).json()
    assert page["total"] == 2 and not page["can_comment"]
    assert all(not c["can_edit"] and not c["can_delete"] for c in page["items"])
    assert as_user(team["stranger"]).get(url).status_code == 404
    assert as_user(team["stranger"]).post(url, json={"body": "x"}).status_code == 404
    # Only the author edits; leads and managers may delete.
    assert rae.patch(f"{API}/finding-comments/{cid}", json={"body": "Hijack"}).status_code == 403
    assert lea.patch(f"{API}/finding-comments/{cid}", json={"body": "Hijack"}).status_code == 403
    e = tom.patch(f"{API}/finding-comments/{cid}", json={"body": "Reproduced on staging and prod."})
    assert e.status_code == 200 and e.json()["edited_at"] is not None
    assert rae.delete(f"{API}/finding-comments/{cid}").status_code == 403
    assert lea.delete(f"{API}/finding-comments/{cid}").status_code == 204
    assert lea.delete(f"{API}/finding-comments/{cid}").status_code == 404
    actions = set(db.scalars(select(AuditLog.action).where(AuditLog.entity_id == v.id)))
    assert {"vulnerability.commented", "vulnerability.comment_edited",
            "vulnerability.comment_deleted"} <= actions  # fmt: skip
    # Validation and CSRF.
    for bad in ({"body": ""}, {"body": "x" * 5001}, {"body": "a\x00b"}, {"body": "x", "extra": 1}):
        assert tom.post(url, json=bad).status_code == 422, bad
    tom.headers.pop("X-CSRF-Token")
    assert tom.post(url, json={"body": "no token"}).status_code == 403


def test_comments_on_archived_assessments_are_read_only(as_user, team, db):
    v = team["v"][0]
    tom = as_user(team["tester"])
    cid = tom.post(f"{API}/vulnerabilities/{v.id}/comments", json={"body": "Before."}).json()["id"]
    team["a"].status = AssessmentStatus.ARCHIVED
    db.commit()
    assert tom.post(f"{API}/vulnerabilities/{v.id}/comments", json={"body": "x"}).status_code == 409
    assert tom.patch(f"{API}/finding-comments/{cid}", json={"body": "y"}).status_code == 409
    assert tom.get(f"{API}/vulnerabilities/{v.id}/comments").json()["total"] == 1


def test_credentials_in_comments_are_masked_for_observers(as_user, team):
    v = team["v"][0]
    url = f"{API}/vulnerabilities/{v.id}/comments"
    as_user(team["tester"]).post(url, json={"body": f"Authorization: Bearer {TOKEN}"})
    mine = as_user(team["tester"]).get(url).json()["items"][0]
    assert TOKEN in mine["body"] and not mine["masked"]
    seen = as_user(team["observer"]).get(url).json()["items"][0]
    assert TOKEN not in seen["body"] and seen["masked"]


def test_comments_notify_the_owner_and_people_asked(as_user, team, db):
    v = team["v"][0]
    v.owner_id = team["lead"].id
    db.commit()
    tom = as_user(team["tester"])
    url = f"{API}/vulnerabilities/{v.id}/comments"
    cands = tom.get(f"{API}/assessments/{team['a'].id}/mention-candidates").json()
    names = {c["name"] for c in cands}
    assert {"Rae Reviewer", "Ada Admin", "Max Manager", "Lea Lead"} <= names
    assert "Tom Tester" not in names and "Ned Nonmember" not in names
    assert as_user(team["observer"]).get(
        f"{API}/assessments/{team['a'].id}/mention-candidates").status_code == 403  # fmt: skip
    # Someone who can't see the assessment can't be notified.
    bad = tom.post(url, json={"body": "Look", "notify": [str(team["outsider"].id)]})
    assert bad.status_code == 422
    assert (
        tom.post(url, json={"body": "Look", "notify": [str(team["stranger"].id)]}).status_code
        == 422
    )
    r = tom.post(url, json={"body": "Can you check?", "notify": [str(team["reviewer"].id)]})
    assert r.status_code == 201
    (rae_note,) = _notes(db, team["reviewer"])
    assert rae_note.kind == NotificationKind.MENTION and v.finding_ref in rae_note.title
    (lea_note,) = _notes(db, team["lead"])
    assert lea_note.kind == NotificationKind.COMMENT
    assert _notes(db, team["tester"]) == []  # never the author
    # Mentioning the owner gives one notice, not two.
    tom.post(url, json={"body": "Lea?", "notify": [str(team["lead"].id)]})
    assert [n.kind for n in _notes(db, team["lead"])].count(NotificationKind.MENTION) == 1
    assert len(_notes(db, team["lead"])) == 2


def test_deleting_a_finding_removes_its_comments(as_user, team, db):
    v = team["v"][3]
    as_user(team["tester"]).post(f"{API}/vulnerabilities/{v.id}/comments", json={"body": "x"})
    assert as_user(team["lead"]).delete(f"{API}/vulnerabilities/{v.id}").status_code == 204
    assert (
        db.scalar(select(func.count()).select_from(Comment).where(Comment.entity_id == v.id)) == 0
    )


# ========================================================== ownership
def test_bulk_assignment(as_user, team, db):
    ids = [str(x.id) for x in team["v"][:3]]
    url = f"{API}/assessments/{team['a'].id}/findings/assign"
    tom = as_user(team["tester"])
    r = tom.post(url, json={"finding_ids": ids, "owner_id": str(team["reviewer"].id)})
    assert r.status_code == 200 and r.json() == {"updated": 3, "unchanged": 0}
    assert tom.post(url, json={"finding_ids": ids, "owner_id": str(team["reviewer"].id)}).json() == {
        "updated": 0, "unchanged": 3}  # fmt: skip
    (note,) = _notes(db, team["reviewer"])
    assert note.kind == NotificationKind.FINDING_ASSIGNED and "3 findings" in note.title
    assert note.entity_type == "assessment"
    history = db.scalars(select(AuditLog).where(AuditLog.entity_id == team["v"][0].id,
                                                AuditLog.action == "vulnerability.updated")).all()  # fmt: skip
    assert len(history) == 1 and "assigned to Rae Reviewer" in history[0].summary
    # One finding: the notice points at it.
    tom.post(url, json={"finding_ids": ids[:1], "owner_id": str(team["lead"].id)})
    (one,) = _notes(db, team["lead"])
    assert one.entity_type == "vulnerability" and one.entity_id == team["v"][0].id
    # Unassign.
    assert tom.post(url, json={"finding_ids": ids, "owner_id": None}).json()["updated"] == 3
    # Observers can't own findings; nobody outside the assessment can.
    for who in ("observer", "outsider", "stranger"):
        bad = tom.post(url, json={"finding_ids": ids, "owner_id": str(team[who].id)})
        assert bad.status_code == 422, who
    # Another assessment's finding, reviewers, other workspaces.
    assert (
        tom.post(url, json={"finding_ids": [str(team["w"].id)], "owner_id": None}).status_code
        == 422
    )
    assert (
        as_user(team["reviewer"]).post(url, json={"finding_ids": ids, "owner_id": None}).status_code
        == 403
    )
    assert (
        as_user(team["stranger"]).post(url, json={"finding_ids": ids, "owner_id": None}).status_code
        == 404
    )
    assert tom.post(url, json={"finding_ids": [], "owner_id": None}).status_code == 422
    assert (
        tom.post(url, json={"finding_ids": [str(uuid.uuid4())] * 201, "owner_id": None}).status_code
        == 422
    )


def test_assigning_one_finding_notifies_the_new_owner(as_user, team, db):
    v = team["v"][0]
    tom = as_user(team["tester"])
    r = tom.patch(f"{API}/vulnerabilities/{v.id}", json={"owner_id": str(team["tester2"].id)})
    assert r.status_code == 200, r.text
    (note,) = _notes(db, team["tester2"])
    assert note.kind == NotificationKind.FINDING_ASSIGNED and v.finding_ref in note.title
    tom.patch(f"{API}/vulnerabilities/{v.id}", json={"title": "Renamed"})
    assert len(_notes(db, team["tester2"])) == 1  # only a change of owner notifies
    tom.patch(f"{API}/vulnerabilities/{v.id}", json={"owner_id": str(team["tester"].id)})
    assert _notes(db, team["tester"]) == []  # assigning to yourself notifies nobody


def test_due_dates_overdue_and_filters(as_user, team, db):
    tom = as_user(team["tester"])
    v0, v1, v2, _v3 = team["v"]
    past, soon = date.today() - timedelta(days=5), date.today() + timedelta(days=3)
    assert tom.patch(f"{API}/vulnerabilities/{v0.id}",
                     json={"remediation_due_date": past.isoformat()}).json()["overdue"]  # fmt: skip
    d = tom.patch(f"{API}/vulnerabilities/{v1.id}", json={"remediation_due_date": soon.isoformat(),
                                                           "owner_id": str(team["tester"].id)})  # fmt: skip
    assert d.status_code == 200 and not d.json()["overdue"]
    hist = db.scalar(
        select(AuditLog).where(
            AuditLog.entity_id == v1.id, AuditLog.action == "vulnerability.updated"
        )
    )
    assert hist.details["changes"]["remediation_due_date"]["to"] == soon.isoformat()
    for bad in ("1999-12-31", (date.today() + timedelta(days=6 * 366)).isoformat()):
        r = tom.patch(f"{API}/vulnerabilities/{v2.id}", json={"remediation_due_date": bad})
        assert r.status_code == 422, bad
    lst = tom.get(
        f"{API}/vulnerabilities", params={"assessment_id": str(team["a"].id), "overdue": True}
    ).json()
    assert [x["id"] for x in lst["items"]] == [str(v0.id)]
    mine = tom.get(
        f"{API}/vulnerabilities",
        params={"assessment_id": str(team["a"].id), "assigned_to_me": True},
    ).json()
    assert [x["id"] for x in mine["items"]] == [str(v1.id)]
    unassigned = tom.get(
        f"{API}/vulnerabilities", params={"assessment_id": str(team["a"].id), "unassigned": True}
    ).json()
    assert unassigned["total"] == 3
    by_due = tom.get(
        f"{API}/vulnerabilities", params={"assessment_id": str(team["a"].id), "sort": "due"}
    ).json()
    assert [x["id"] for x in by_due["items"][:2]] == [str(v0.id), str(v1.id)]
    # Fixed findings aren't overdue.
    rae = as_user(team["reviewer"])
    assert (
        rae.post(f"{API}/vulnerabilities/{v0.id}/status", json={"status": "fixed"}).status_code
        == 200
    )
    assert not tom.get(f"{API}/vulnerabilities/{v0.id}").json()["overdue"]


def test_the_remediation_summary(as_user, team, f, db):
    v0, v1, v2, v3 = team["v"]
    today = date.today()
    v0.owner_id, v0.remediation_due_date = team["tester"].id, today - timedelta(days=10)
    v1.owner_id, v1.remediation_due_date = team["tester"].id, today + timedelta(days=5)
    v2.owner_id, v2.remediation_due_date = team["reviewer"].id, today - timedelta(days=1)
    v3.status = FindingStatus.FIXED
    dup = f.vuln(team["a"], title="Dup", duplicate_of_id=v0.id)
    dup.remediation_due_date = today - timedelta(days=30)
    db.commit()
    s = as_user(team["observer"]).get(f"{API}/assessments/{team['a'].id}/remediation").json()
    assert s["open"] == 3 and s["overdue"] == 2 and s["due_soon"] == 1
    assert s["without_due_date"] == 0 and s["unassigned"] == 0
    assert s["by_status"]["fixed"] == 1 and s["by_status"]["open"] == 3
    assert [(o["name"], o["open"], o["overdue"]) for o in s["owners"]] == [
        ("Tom Tester", 2, 1),
        ("Rae Reviewer", 1, 1),
    ]
    assert [i["finding_ref"] for i in s["overdue_items"]] == [v0.finding_ref, v2.finding_ref]
    assert s["overdue_items"][0]["days_overdue"] == 10
    assert (
        as_user(team["stranger"]).get(f"{API}/assessments/{team['a'].id}/remediation").status_code
        == 404
    )


# ======================================================== notifications
def test_notifications_list_read_and_access(as_user, team, db, f):
    lea = as_user(team["lead"])
    r = lea.post(f"{API}/assessments/{team['a'].id}/members",
                 json={"user_id": str(team["outsider"].id), "role": "tester"})  # fmt: skip
    assert r.status_code in (200, 201), r.text
    ned = as_user(team["outsider"])
    page = ned.get(f"{API}/notifications").json()
    assert page["unread"] == 1 and page["items"][0]["kind"] == "assessment_assigned"
    assert (
        page["items"][0]["assessment_name"] == "Portal" and page["items"][0]["actor"] == "Lea Lead"
    )
    nid = page["items"][0]["id"]
    # Someone else's notification can't be marked.
    assert (
        as_user(team["tester"])
        .post(f"{API}/notifications/read", json={"ids": [nid]})
        .json()["marked"]
        == 0
    )
    assert ned.post(f"{API}/notifications/read", json={"ids": [nid]}).json() == {
        "marked": 1,
        "unread": 0,
    }
    assert ned.get(f"{API}/notifications/unread-count").json() == {"unread": 0}
    # Once off the team, its notices are no longer listed.
    tom = as_user(team["tester"])
    tom.patch(
        f"{API}/vulnerabilities/{team['v'][0].id}", json={"owner_id": str(team["outsider"].id)}
    )
    assert ned.get(f"{API}/notifications/unread-count").json()["unread"] == 1
    assert lea.delete(
        f"{API}/assessments/{team['a'].id}/members/{team['outsider'].id}"
    ).status_code in (200, 204)
    assert ned.get(f"{API}/notifications").json()["total"] == 0
    assert ned.get(f"{API}/notifications/unread-count").json()["unread"] == 0
    # Mark all.
    as_user(team["lead"]).patch(
        f"{API}/vulnerabilities/{team['v'][1].id}", json={"owner_id": str(team["tester"].id)}
    )
    as_user(team["lead"]).patch(
        f"{API}/vulnerabilities/{team['v'][2].id}", json={"owner_id": str(team["tester"].id)}
    )
    assert tom.post(f"{API}/notifications/read", json={"all": True}).json() == {
        "marked": 2,
        "unread": 0,
    }
    assert tom.get(f"{API}/notifications", params={"unread_only": True}).json()["total"] == 0


def test_notifications_skip_inactive_people_and_the_demo(team, db, f):
    team["tester2"].is_active = False
    demo = f.org("Demo", is_demo=True)
    demo_user = f.user(demo, "Demo person")
    db.commit()
    n = notif_service.notify(db, organization_id=team["org"].id,
                             user_ids=[team["tester2"].id, team["tester"].id, None],
                             kind=NotificationKind.COMMENT, title="x", entity_type="vulnerability",
                             entity_id=None, assessment_id=None, actor=None)  # fmt: skip
    assert n == 1
    assert notif_service.notify(db, organization_id=demo.id, user_ids=[demo_user.id],
                                kind=NotificationKind.COMMENT, title="x", entity_type="x",
                                entity_id=None, assessment_id=None, actor=None) == 0  # fmt: skip
    long = notif_service.notify(db, organization_id=team["org"].id, user_ids=[team["lead"].id],
                                kind=NotificationKind.COMMENT, title=f"T {TOKEN} " + "y" * 400,
                                entity_type="x", entity_id=None, assessment_id=None,
                                actor=None)  # fmt: skip
    assert long == 1
    db.flush()
    note = db.scalar(select(Notification).where(Notification.user_id == team["lead"].id))
    assert len(note.title) == 300 and note.title.endswith("…")


def test_report_review_and_approval_notify(as_user, team, db):
    tom, rae = as_user(team["tester"]), as_user(team["reviewer"])
    d = tom.post(f"{API}/reports", json={"assessment_id": str(team["a"].id),
                                         "report_type": "technical_vapt"}).json()  # fmt: skip
    d = tom.post(f"{API}/reports/{d['id']}/status",
                 json={"base_version": d["version"], "status": "in_review"}).json()  # fmt: skip
    assert [n.kind for n in _notes(db, team["reviewer"])] == [NotificationKind.REPORT_REVIEW]
    assert [n.kind for n in _notes(db, team["lead"])] == [NotificationKind.REPORT_REVIEW]
    assert _notes(db, team["tester2"]) == []
    r = rae.post(
        f"{API}/reports/{d['id']}/status", json={"base_version": d["version"], "status": "final"}
    )
    assert r.status_code == 200, r.text
    assert [n.kind for n in _notes(db, team["tester"])] == [NotificationKind.REPORT_APPROVED]


def test_old_notifications_are_pruned(team, db):
    old = Notification(organization_id=team["org"].id, user_id=team["lead"].id,
                       kind=NotificationKind.COMMENT, entity_type="x", title="old",
                       created_at=datetime.now(UTC) - timedelta(days=200))  # fmt: skip
    new = Notification(organization_id=team["org"].id, user_id=team["lead"].id,
                       kind=NotificationKind.COMMENT, entity_type="x", title="new",
                       created_at=datetime.now(UTC))  # fmt: skip
    db.add_all([old, new])
    db.commit()
    assert notif_service.prune(db, days=180) == 1
    assert [n.title for n in _notes(db, team["lead"])] == ["new"]


# ============================================================ audit log
def test_the_audit_log_is_for_administrators_and_managers(as_user, team, f, db):
    f.log(team["org"], team["a"], "Something in Acme")
    f.log(team["other"], team["b"], "Something in Globex")
    db.commit()
    for key in ("admin", "manager"):
        body = as_user(team[key]).get(f"{API}/audit-logs").json()
        summaries = {e["summary"] for e in body["items"]}
        assert "Something in Acme" in summaries and "Something in Globex" not in summaries
    for key in ("lead", "tester", "observer"):
        assert as_user(team[key]).get(f"{API}/audit-logs").status_code == 403
        assert as_user(team[key]).get(f"{API}/audit-logs/export").status_code == 403
        assert as_user(team[key]).get(f"{API}/audit-logs/facets").status_code == 403


def test_audit_log_filters(as_user, team, db):
    tom = as_user(team["tester"])
    v = team["v"][0]
    tom.post(f"{API}/vulnerabilities/{v.id}/comments", json={"body": "One"})
    tom.patch(f"{API}/vulnerabilities/{v.id}", json={"title": "Renamed finding"})
    as_user(team["reviewer"]).post(f"{API}/vulnerabilities/{v.id}/status",
                                   json={"status": "accepted_risk", "note": f"Bearer {TOKEN} risk accepted"})  # fmt: skip
    c = as_user(team["admin"])

    def get(**params):
        r = c.get(f"{API}/audit-logs", params=params)
        assert r.status_code == 200, r.text
        return r.json()

    assert {e["action"] for e in get(action="vulnerability.commented")["items"]} == {
        "vulnerability.commented"
    }
    prefix = {e["action"] for e in get(action="vulnerability.")["items"]}
    assert {
        "vulnerability.commented",
        "vulnerability.updated",
        "vulnerability.status_changed",
    } <= prefix
    assert all(
        e["actor"]["name"] == "Tom Tester" for e in get(actor_id=str(team["tester"].id))["items"]
    )
    assert get(assessment_id=str(team["a"].id))["total"] >= 3
    assert get(q="renamed")["total"] == 0 and get(q="updated VX")["total"] >= 1
    assert get(entity_type="vulnerability")["total"] >= 3
    assert get(system_only=True)["total"] == 0
    tomorrow = (date.today() + timedelta(days=1)).isoformat()
    assert get(date_from=tomorrow)["total"] == 0
    assert (
        c.get(
            f"{API}/audit-logs", params={"date_from": tomorrow, "date_to": date.today().isoformat()}
        ).status_code
        == 422
    )
    assert c.get(f"{API}/audit-logs", params={"action": "DROP TABLE"}).status_code == 422
    # Notes in details are masked.
    status = get(action="vulnerability.status_changed")["items"][0]
    assert TOKEN not in str(status["details"]) and "risk accepted" in status["details"]["note"]
    facets = c.get(f"{API}/audit-logs/facets").json()
    assert "vulnerability.commented" in {x["value"] for x in facets["actions"]}
    assert "vulnerability" in {x["value"] for x in facets["entity_types"]}
    page = get(page_size=2)
    assert len(page["items"]) == 2 and page["total"] > 2


def test_the_audit_export(as_user, team, f, db):
    f.log(team["org"], team["a"], '=HYPERLINK("http://evil.test")')
    db.commit()
    c = as_user(team["manager"])
    r = c.get(f"{API}/audit-logs/export")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert "attachment" in r.headers["content-disposition"]
    text = r.content.decode("utf-8")
    assert text.startswith("﻿")
    rows = list(csv.reader(io.StringIO(text.lstrip("﻿"))))
    assert rows[0][:4] == ["time_utc", "actor", "actor_email", "action"]
    summaries = [row[7] for row in rows[1:]]
    assert '\'=HYPERLINK("http://evil.test")' in summaries  # never a live formula
    entry = db.scalar(select(AuditLog).where(AuditLog.action == "audit.exported"))
    assert entry is not None and entry.details["rows"] == len(rows) - 1
    filtered = c.get(
        f"{API}/audit-logs/export", params={"action": "audit.exported"}
    ).content.decode()
    assert filtered.count("audit.exported") == 1


# ========================================================== integrations
def _job(db, a, kind, status, created=3, at=None):
    j = ImportJob(assessment_id=a.id, importer=kind, original_filename="x", sha256=uuid.uuid4().hex,
                  size_bytes=1, status=status, stats={"findings_created": created},
                  created_at=at or datetime.now(UTC))  # fmt: skip
    db.add(j)
    db.flush()
    return j


def test_integrations_are_file_imports_with_real_counts(as_user, team, f, db):
    other_a = f.assessment(team["org"], "Elsewhere")
    _job(db, team["a"], ImporterKind.BURP_XML, ImportStatus.SUCCEEDED, 4)
    _job(db, team["a"], ImporterKind.BURP_JSON, ImportStatus.PARTIAL, 2)
    _job(db, team["a"], ImporterKind.BURP_XML, ImportStatus.FAILED, 0)
    _job(db, other_a, ImporterKind.NMAP_XML, ImportStatus.SUCCEEDED, 7)
    _job(db, team["b"], ImporterKind.NMAP_XML, ImportStatus.SUCCEEDED, 9)
    db.commit()
    admin = as_user(team["admin"]).get(f"{API}/integrations").json()
    assert [i["key"] for i in admin["items"]] == ["burp", "nmap", "nuclei", "openapi", "csv"]
    assert all(
        i["mode"] == "file_import" and i["live"] is False and i["enabled"] for i in admin["items"]
    )
    burp = admin["items"][0]
    assert {fmt["importer"] for fmt in burp["formats"]} == {"burp_xml", "burp_json"}
    assert burp["formats"][0]["steps"]
    assert burp["stats"] == {**burp["stats"], "imports": 2, "failed": 1, "findings_created": 6}
    assert admin["items"][1]["stats"]["findings_created"] == 7  # not the other workspace's 9
    assert admin["can_manage"] is True
    # A tester counts only what they can see.
    tom = as_user(team["tester"]).get(f"{API}/integrations").json()
    assert tom["items"][1]["stats"]["imports"] == 0 and tom["can_manage"] is False
    assert as_user(team["manager"]).get(f"{API}/integrations").json()["can_manage"] is False


def test_turning_off_an_integration_refuses_its_imports(as_user, team, db):
    admin = as_user(team["admin"])
    r = admin.patch(f"{API}/integrations/burp", json={"enabled": False})
    assert r.status_code == 200 and r.json()["enabled"] is False
    importers = {
        i["kind"]: i["enabled"] for i in as_user(team["tester"]).get(f"{API}/importers").json()
    }
    assert (
        importers["burp_xml"] is False and importers["burp_json"] is False and importers["nmap_xml"]
    )
    tom = as_user(team["tester"])
    up = tom.post(f"{API}/imports", data={"assessment_id": str(team["a"].id), "importer": "burp_xml"},
                  files={"file": ("burp.xml", (FIX / "burp.xml").read_bytes(), "application/xml")})  # fmt: skip
    assert up.status_code == 409 and "turned off" in up.json()["error"]["message"]
    ok = tom.post(f"{API}/imports", data={"assessment_id": str(team["a"].id), "importer": "nmap_xml"},
                  files={"file": ("nmap.xml", (FIX / "nmap.xml").read_bytes(), "application/xml")})  # fmt: skip
    assert ok.status_code == 201, ok.text
    assert db.scalar(select(func.count()).where(AuditLog.action == "integration.updated")) == 1
    # Switching to the current state changes nothing and isn't audited.
    admin.patch(f"{API}/integrations/burp", json={"enabled": False})
    assert db.scalar(select(func.count()).where(AuditLog.action == "integration.updated")) == 1
    assert admin.patch(f"{API}/integrations/burp", json={"enabled": True}).json()["enabled"] is True
    # The other workspace is unaffected; only administrators switch; unknown keys.
    stranger = as_user(team["stranger"]).get(f"{API}/integrations").json()
    assert all(i["enabled"] for i in stranger["items"])
    assert (
        as_user(team["manager"])
        .patch(f"{API}/integrations/nmap", json={"enabled": False})
        .status_code
        == 403
    )
    assert admin.patch(f"{API}/integrations/zap", json={"enabled": False}).status_code == 404
    assert admin.patch(f"{API}/integrations/BURP", json={"enabled": False}).status_code == 422
    assert admin.patch(f"{API}/integrations/nmap", json={"enabled": "maybe"}).status_code == 422
