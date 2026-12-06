from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, StringConstraints

from app.models.enums import UserRole
from app.schemas.common import Email, Name, Password


class LoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: Email
    password: Password


class ChangePasswordIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    current_password: Password
    new_password: Password


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    email: str
    full_name: str
    role: UserRole
    is_active: bool
    last_login_at: datetime | None


class OrganizationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    slug: str
    is_demo: bool


class Permissions(BaseModel):
    create_assessment: bool
    manage_users: bool
    view_all_assessments: bool
    view_team: bool = False  # Phase 11: team management and the audit log
    view_audit_log: bool = False


class MeOut(BaseModel):
    user: UserOut
    organization: OrganizationOut
    permissions: Permissions
    session_expires_at: datetime
    # A temporary password from an administrator: only sign-out and changing
    # it are allowed until then (Phase 11).
    must_change_password: bool = False
    # Two-step sign-in (Phase 12): on for this account; required by the
    # workspace but not set up yet (only the setup routes answer until it is).
    mfa_enabled: bool = False
    mfa_setup_required: bool = False


class MfaChallengeOut(BaseModel):
    """The password was right; send a code with this challenge to finish."""

    mfa_required: Literal[True] = True
    challenge: str
    expires_in_seconds: int


class SessionOut(BaseModel):
    id: uuid.UUID
    created_at: datetime
    last_seen_at: datetime
    ip_address: str | None
    user_agent: str | None
    current: bool


class UserCreateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: Email
    full_name: Name
    role: UserRole
    # Omitted: the server generates a temporary password and returns it once.
    # Either way the person must choose their own at the first sign-in.
    password: Password | None = None


class UserUpdateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    full_name: Name | None = None
    role: UserRole | None = None
    is_active: bool | None = None


# --------------------------------------------------- two-step sign-in (P12)
# A 6-digit code or a recovery code (XXXX-XXXX-XXXX-XXXX); spaces allowed.
MfaCode = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True, min_length=6, max_length=24, pattern=r"^[A-Za-z0-9 -]+$"
    ),
]


class MfaLoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    challenge: Annotated[
        str, StringConstraints(min_length=20, max_length=100, pattern=r"^[A-Za-z0-9_-]+$")
    ]
    code: MfaCode


class MfaStatusOut(BaseModel):
    enabled: bool
    enabled_at: datetime | None
    recovery_codes_left: int
    required_by_workspace: bool
    available: bool  # the server has an encryption key


class MfaPasswordIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    password: Password


class MfaSetupOut(BaseModel):
    secret: str  # shown once, grouped in fours, for typing into the app
    otpauth_uri: str
    qr_svg_data_uri: str


class MfaCodeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: MfaCode


class MfaConfirmIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    password: Password
    code: MfaCode


class RecoveryCodesOut(BaseModel):
    recovery_codes: list[str]  # shown once
