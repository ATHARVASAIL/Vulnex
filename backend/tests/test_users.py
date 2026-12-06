"""User administration API (UI arrives in Phase 11)."""

from __future__ import annotations

import pytest
from sqlalchemy import select

from app.models import AuditLog, User
from app.models.enums import UserRole
from tests.conftest import login_as

API = "/api/v1/users"
NEW = {
    "email": "New.Person@Example.test",
    "full_name": "New Person",
    "role": "security_analyst",
    "password": "a long enough passphrase",
}


@pytest.fixture()
def org(f):
    return f.org("Acme")


@pytest.fixture()
def admin(f, org):
    return f.user(org, "Ada Admin", UserRole.ADMINISTRATOR)


@pytest.mark.parametrize(
    ("role", "status"),
    [
        (UserRole.ADMINISTRATOR, 200),
        (UserRole.SECURITY_MANAGER, 200),
        (UserRole.SECURITY_ANALYST, 403),
        (UserRole.VIEWER, 403),
    ],
)
def test_listing_by_role(as_user, f, org, role, status):
    assert as_user(f.user(org, role=role)).get(API).status_code == status


def test_only_lead_analysts_get_the_directory(as_user, f, org):
    from app.models.enums import MemberRole

    analyst = f.user(org, role=UserRole.SECURITY_ANALYST)
    a = f.assessment(org)
    f.member(a, analyst, MemberRole.TESTER)
    assert as_user(analyst).get(API).status_code == 403
    lead = f.user(org, role=UserRole.SECURITY_ANALYST)
    f.member(a, lead, MemberRole.LEAD)
    assert as_user(lead).get(API).status_code == 200
    # Leading an assessment in ANOTHER workspace grants nothing here.
    other = f.org("Other")
    outsider = f.user(other, role=UserRole.SECURITY_ANALYST)
    f.member(f.assessment(org, "x"), outsider, MemberRole.LEAD)
    assert as_user(outsider).get(API).status_code == 403


def test_demoting_to_viewer_makes_memberships_observer(as_user, f, org, admin, db):
    from app.models import AssessmentMember
    from app.models.enums import MemberRole

    analyst = f.user(org, role=UserRole.SECURITY_ANALYST)
    f.member(f.assessment(org), analyst, MemberRole.LEAD)
    r = as_user(admin).patch(f"{API}/{analyst.id}", json={"role": "viewer"})
    assert r.status_code == 200
    roles = set(
        db.scalars(select(AssessmentMember.role).where(AssessmentMember.user_id == analyst.id))
    )
    assert roles == {MemberRole.OBSERVER}


def test_service_validates_identity_for_cli_paths(db, org):
    from app.core.errors import ValidationFailed
    from app.services.auth import create_user

    for email, name in [
        ("not-an-email", "N"),
        ("a\x00@b.co", "N"),
        ("ok@b.co", "  "),
        ("ok@b.co", "a\nb"),
    ]:
        with pytest.raises(ValidationFailed):
            create_user(
                db,
                org,
                email=email,
                full_name=name,
                role=UserRole.VIEWER,
                password="long enough passphrase",
                actor=None,
            )


def test_list_only_own_workspace_and_active_by_default(as_user, f, org, admin):
    f.user(org, "Gone", active=False)
    f.user(f.org("Other"), "Stranger")
    c = as_user(admin)
    assert [u["full_name"] for u in c.get(API).json()] == ["Ada Admin"]
    assert len(c.get(API, params={"include_inactive": True}).json()) == 2


def test_admin_creates_user_who_can_sign_in(as_user, make_client, admin, db):
    r = as_user(admin).post(API, json=NEW)
    assert r.status_code == 201 and r.json()["email"] == "new.person@example.test"
    assert as_user(admin).post(API, json=NEW).status_code == 409
    created = db.scalar(select(User).where(User.email == "new.person@example.test"))
    login_as(make_client(), created, NEW["password"])
    assert db.scalar(select(AuditLog).where(AuditLog.action == "user.created")) is not None


@pytest.mark.parametrize("role", [UserRole.SECURITY_MANAGER, UserRole.SECURITY_ANALYST])
def test_only_admins_manage_users(as_user, f, org, admin, role):
    c = as_user(f.user(org, role=role))
    assert c.post(API, json=NEW).status_code == 403
    assert c.patch(f"{API}/{admin.id}", json={"full_name": "x"}).status_code == 403


def test_last_admin_cannot_be_removed(as_user, admin, f, org):
    c = as_user(admin)
    assert c.patch(f"{API}/{admin.id}", json={"role": "viewer"}).status_code == 409
    assert c.patch(f"{API}/{admin.id}", json={"is_active": False}).status_code == 409
    f.user(org, "Second Admin", UserRole.ADMINISTRATOR)
    assert c.patch(f"{API}/{admin.id}", json={"role": "security_manager"}).status_code == 200


def test_role_change_takes_effect_immediately(as_user, make_client, admin, f, org):
    analyst = f.user(org, role=UserRole.SECURITY_ANALYST)
    session = login_as(make_client(), analyst)
    assert as_user(admin).patch(f"{API}/{analyst.id}", json={"role": "viewer"}).status_code == 200
    # Privilege changes revoke existing sessions; the user must sign in again.
    assert session.get("/api/v1/auth/me").status_code == 401
    assert (
        login_as(make_client(), analyst).get("/api/v1/auth/me").json()["user"]["role"] == "viewer"
    )
