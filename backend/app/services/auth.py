"""Authentication: login with lockout, server-side sessions, password changes.

Transaction note: unlike most services, `login` commits failure bookkeeping
itself (failed-attempt counters and their audit entries must persist even
though the request ends in an error).
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.errors import (
    ConflictError,
    TemporaryPasswordExpired,
    UnauthorizedError,
    ValidationFailed,
)
from app.core.security import (
    hash_password,
    needs_rehash,
    new_token,
    password_policy_errors,
    token_digest,
    verify_password,
)
from app.models import Organization, User, UserSession
from app.schemas.common import EMAIL_RE, is_single_line
from app.services import audit

logger = logging.getLogger("vulnex.auth")

GENERIC_LOGIN_ERROR = "Invalid email or password, or the account is temporarily locked."
TOUCH_INTERVAL = timedelta(seconds=60)


def as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def normalize_email(email: str) -> str:
    return email.strip().lower()


@dataclass
class IssuedSession:
    session: UserSession
    token: str
    csrf_token: str


def _issue_session(
    db: Session, user: User, *, ip: str | None, user_agent: str | None, now: datetime
) -> IssuedSession:
    settings = get_settings()
    token, csrf = new_token(), new_token()
    session = UserSession(
        user_id=user.id,
        token_hash=token_digest(token),
        csrf_hash=token_digest(csrf),
        created_at=now,
        last_seen_at=now,
        expires_at=now + timedelta(hours=settings.session_absolute_hours),
        ip_address=ip,
        user_agent=(user_agent or "")[:300] or None,
    )
    db.add(session)
    db.flush()
    _prune_sessions(db, user.id, keep=session.id, now=now)
    return IssuedSession(session=session, token=token, csrf_token=csrf)


def _prune_sessions(db: Session, user_id: uuid.UUID, *, keep: uuid.UUID, now: datetime) -> None:
    """Delete dead sessions and cap live ones per user (oldest revoked first)."""
    settings = get_settings()
    idle_cutoff = now - timedelta(minutes=settings.session_idle_minutes)
    db.execute(
        delete(UserSession).where(
            UserSession.user_id == user_id,
            UserSession.id != keep,
            or_(
                UserSession.revoked_at.is_not(None),
                UserSession.expires_at <= now,
                UserSession.last_seen_at <= idle_cutoff,
            ),
        )
    )
    live = db.scalars(
        select(UserSession.id)
        .where(UserSession.user_id == user_id, UserSession.id != keep)
        .order_by(UserSession.last_seen_at.desc())
    ).all()
    excess = live[settings.max_sessions_per_user - 1 :]
    if excess:
        db.execute(update(UserSession).where(UserSession.id.in_(excess)).values(revoked_at=now))


def is_session_live(session: UserSession, now: datetime) -> bool:
    settings = get_settings()
    return (
        session.revoked_at is None
        and as_utc(session.expires_at) > now
        and as_utc(session.last_seen_at) + timedelta(minutes=settings.session_idle_minutes) > now
    )


def rotate_csrf(db: Session, session: UserSession) -> str:
    """Issue a fresh CSRF token for an existing session (e.g. cookie was lost)."""
    csrf = new_token()
    session.csrf_hash = token_digest(csrf)
    return csrf


def temporary_password_expired(user: User, now: datetime | None = None) -> bool:
    """A temporary password unused for `temporary_password_days` stops working."""
    if not user.must_change_password or user.password_changed_at is None:
        return False
    days = get_settings().temporary_password_days
    return as_utc(user.password_changed_at) + timedelta(days=days) <= (now or datetime.now(UTC))


def login(
    db: Session,
    email: str,
    password: str,
    *,
    ip: str | None,
    user_agent: str | None,
    now: datetime | None = None,
) -> tuple[User, IssuedSession | None, str | None]:
    """(user, session, None) — or (user, None, challenge) when the account uses
    two-step sign-in and the second factor is still to come."""
    settings = get_settings()
    now = now or datetime.now(UTC)
    user = db.scalar(select(User).where(func.lower(User.email) == normalize_email(email)))

    if user is None:
        verify_password(password, None)  # equalize timing with real accounts
        logger.info("Login failed for unknown account from %s", ip)
        raise UnauthorizedError(GENERIC_LOGIN_ERROR)

    locked_until = as_utc(user.locked_until)
    if locked_until and locked_until > now:
        verify_password(password, None)
        audit.record(
            db,
            organization_id=user.organization_id,
            actor=None,
            action="auth.login_blocked",
            entity_type="user",
            entity_id=user.id,
            summary=f"Blocked sign-in for locked account {user.email}",
            ip_address=ip,
        )
        db.commit()
        raise UnauthorizedError(GENERIC_LOGIN_ERROR)

    if not verify_password(password, user.password_hash) or not user.is_active:
        # Atomic SQL-side increment: concurrent wrong guesses cannot lose
        # updates and slip past the lockout threshold.
        db.execute(
            update(User)
            .where(User.id == user.id)
            .values(failed_login_count=User.failed_login_count + 1)
        )
        db.refresh(user, ["failed_login_count"])
        details = {"failed_attempts": user.failed_login_count}
        if user.failed_login_count >= settings.lockout_threshold:
            user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
            user.failed_login_count = 0
            details["locked_minutes"] = settings.lockout_minutes
        audit.record(
            db,
            organization_id=user.organization_id,
            actor=None,
            action="auth.login_failed",
            entity_type="user",
            entity_id=user.id,
            summary=f"Failed sign-in for {user.email}",
            details=details,
            ip_address=ip,
        )
        db.commit()
        raise UnauthorizedError(GENERIC_LOGIN_ERROR)

    if temporary_password_expired(user, now):
        # The password was right (so saying why leaks nothing), but it is a
        # temporary one past its window: an administrator must issue a new one.
        audit.record(
            db,
            organization_id=user.organization_id,
            actor=None,
            action="auth.login_failed",
            entity_type="user",
            entity_id=user.id,
            summary=f"Expired temporary password used for {user.email}",
            details={"reason": "temporary_password_expired"},
            ip_address=ip,
        )
        db.commit()
        raise TemporaryPasswordExpired(
            "This temporary password has expired. Ask an administrator for a new one."
        )

    if user.password_hash and needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
    from app.services import mfa

    if mfa.is_enabled(user):
        # The password was right; the session waits for the second factor.
        # Failure counters are reset only once both steps succeed.
        return user, None, mfa.create_challenge(db, user, ip=ip)
    return user, complete_login(db, user, ip=ip, user_agent=user_agent, now=now), None


def complete_login(
    db: Session,
    user: User,
    *,
    ip: str | None,
    user_agent: str | None,
    now: datetime | None = None,
    second_factor: str | None = None,
) -> IssuedSession:
    now = now or datetime.now(UTC)
    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = now
    issued = _issue_session(db, user, ip=ip, user_agent=user_agent, now=now)
    audit.record(
        db,
        organization_id=user.organization_id,
        actor=user,
        action="auth.login",
        entity_type="user",
        entity_id=user.id,
        summary=f"{user.full_name} signed in"
        + (" with a recovery code" if second_factor == "recovery_code" else ""),
        details={"second_factor": second_factor} if second_factor else None,
        ip_address=ip,
    )
    return issued


def resolve_session(
    db: Session, token: str | None, *, now: datetime | None = None, touch: bool = True
) -> tuple[UserSession, User] | None:
    """Return the live session and its user, or None. Touches last_seen_at,
    unless `touch` is false (background checks must not keep an idle session
    alive)."""
    if not token or len(token) > 200:
        return None
    now = now or datetime.now(UTC)
    session = db.scalar(select(UserSession).where(UserSession.token_hash == token_digest(token)))
    if session is None or not is_session_live(session, now):
        return None
    user = db.get(User, session.user_id)
    if user is None or not user.is_active:
        return None
    if touch and now - as_utc(session.last_seen_at) >= TOUCH_INTERVAL:
        session.last_seen_at = now
        db.commit()
    return session, user


def revoke_session(db: Session, session: UserSession, *, now: datetime | None = None) -> None:
    session.revoked_at = now or datetime.now(UTC)


def revoke_user_sessions(
    db: Session, user_id: uuid.UUID, *, except_id: uuid.UUID | None = None
) -> int:
    stmt = update(UserSession).where(
        UserSession.user_id == user_id, UserSession.revoked_at.is_(None)
    )
    if except_id is not None:
        stmt = stmt.where(UserSession.id != except_id)
    return db.execute(stmt.values(revoked_at=datetime.now(UTC))).rowcount or 0


def check_password_policy(password: str, email: str) -> None:
    errors = password_policy_errors(
        password, email=email, min_length=get_settings().password_min_length
    )
    if errors:
        raise ValidationFailed(
            "Password does not meet the policy.",
            details=[{"loc": ["body", "new_password"], "msg": e} for e in errors],
        )


def change_password(
    db: Session,
    user: User,
    session: UserSession,
    current_password: str,
    new_password: str,
    *,
    ip: str | None,
) -> int:
    if not verify_password(current_password, user.password_hash):
        audit.record(
            db,
            organization_id=user.organization_id,
            actor=user,
            action="auth.password_change_failed",
            entity_type="user",
            entity_id=user.id,
            summary=f"Failed password change for {user.email}",
            ip_address=ip,
        )
        db.commit()
        raise ValidationFailed(
            "Current password is incorrect.",
            details=[{"loc": ["body", "current_password"], "msg": "Incorrect password."}],
        )
    if current_password == new_password:
        raise ValidationFailed(
            "New password must differ from the current one.",
            details=[{"loc": ["body", "new_password"], "msg": "Choose a different password."}],
        )
    check_password_policy(new_password, user.email)
    user.password_hash = hash_password(new_password)
    user.password_changed_at = datetime.now(UTC)
    user.must_change_password = False
    revoked = revoke_user_sessions(db, user.id, except_id=session.id)
    audit.record(
        db,
        organization_id=user.organization_id,
        actor=user,
        action="auth.password_changed",
        entity_type="user",
        entity_id=user.id,
        summary=f"{user.full_name} changed their password",
        details={"other_sessions_revoked": revoked},
        ip_address=ip,
    )
    return revoked


def admin_set_password(
    db: Session, user: User, new_password: str, *, actor: User | None, temporary: bool = False
) -> int:
    """Operator reset (CLI): new password, lockout cleared, all sessions revoked.
    `temporary` makes the person choose their own at the next sign-in."""
    check_password_policy(new_password, user.email)
    user.password_hash = hash_password(new_password)
    user.password_changed_at = datetime.now(UTC)
    user.must_change_password = temporary
    user.failed_login_count = 0
    user.locked_until = None
    revoked = revoke_user_sessions(db, user.id)
    audit.record(
        db,
        organization_id=user.organization_id,
        actor=actor,
        action="auth.password_reset",
        entity_type="user",
        entity_id=user.id,
        summary=f"Password reset for {user.full_name} by an operator",
        details={"sessions_revoked": revoked, "temporary": temporary},
    )
    return revoked


def create_user(
    db: Session,
    organization: Organization,
    *,
    email: str,
    full_name: str,
    role,
    password: str,
    actor: User | None,
    ip: str | None = None,
) -> User:
    if organization.is_demo:
        raise ValidationFailed("Users cannot be created in a demo workspace.")
    email = normalize_email(email)
    full_name = full_name.strip()
    if len(email) > 320 or not EMAIL_RE.match(email):
        raise ValidationFailed("Enter a valid email address.")
    if not full_name or len(full_name) > 200 or not is_single_line(full_name):
        raise ValidationFailed("Full name is required (1–200 characters, single line).")
    if db.scalar(select(User.id).where(func.lower(User.email) == email)) is not None:
        raise ConflictError("A user with this email already exists.")
    check_password_policy(password, email)
    user = User(
        organization_id=organization.id,
        email=email,
        full_name=full_name,
        role=role,
        password_hash=hash_password(password),
        password_changed_at=datetime.now(UTC),
    )
    db.add(user)
    db.flush()
    audit.record(
        db,
        organization_id=organization.id,
        actor=actor or user,
        action="user.created",
        entity_type="user",
        entity_id=user.id,
        summary=f"Created user {user.full_name} ({user.role.value})",
        details={"email": email, "role": user.role.value},
        ip_address=ip,
    )
    return user
