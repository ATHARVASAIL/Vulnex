"""Two-step sign-in (Phase 12): time-based one-time codes (RFC 6238) from an
authenticator app, with one-time recovery codes.

* The seed is 160 random bits, encrypted at rest with DATA_ENCRYPTION_KEY
  (core/crypto.py); it is shown once, while setting up, as a QR code and text.
* Codes are 6 digits for 30-second steps; one step either side is accepted
  (clock drift), and a step that was used can't be used again (replay).
* Ten recovery codes of 80 random bits; only their SHA-256 is stored, and each
  works once.
* Signing in with a password then asks for a code against a single-use
  challenge (5 minutes, 5 tries). Wrong codes count as failed sign-ins: they
  feed the account lockout and the shared per-IP throttle.
* A workspace can require two-step sign-in for everyone: until people set it
  up, the API answers only the setup routes (api/deps.py).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import secrets
import struct
import time
import uuid
from datetime import UTC, datetime, timedelta
from urllib.parse import quote

import segno
from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from app.core import crypto
from app.core.config import get_settings
from app.core.errors import (
    ConflictError,
    MfaUnavailable,
    UnauthorizedError,
    ValidationFailed,
)
from app.core.security import verify_password
from app.models import LoginChallenge, MfaRecoveryCode, Organization, User, UserSession
from app.services import audit

log = logging.getLogger(__name__)

STEP_SECONDS = 30
DIGITS = 6
DRIFT_STEPS = 1
RECOVERY_CODES = 10
CHALLENGE_MINUTES = 5
CHALLENGE_ATTEMPTS = 5
# Crockford-style alphabet without look-alikes: 32 symbols = 5 bits each.
_RC_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


# ------------------------------------------------------------------- TOTP
def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _key(secret: str) -> bytes:
    return base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)


def code_at(secret: str, step: int) -> str:
    digest = hmac.new(_key(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10**DIGITS).zfill(DIGITS)


def current_step(now: float | None = None) -> int:
    return int((time.time() if now is None else now) // STEP_SECONDS)


def match_step(
    secret: str, code: str, *, last_step: int | None, now: float | None = None
) -> int | None:
    """The step the code belongs to, or None. Steps at or before `last_step`
    (already used) never match."""
    code = code.strip().replace(" ", "")
    if len(code) != DIGITS or not code.isdigit():
        return None
    step = current_step(now)
    for s in range(step - DRIFT_STEPS, step + DRIFT_STEPS + 1):
        if last_step is not None and s <= last_step:
            continue
        if hmac.compare_digest(code_at(secret, s), code):
            return s
    return None


def provisioning_uri(secret: str, email: str) -> str:
    issuer = get_settings().app_name
    label = quote(f"{issuer}:{email}")
    return (
        f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}"
        f"&algorithm=SHA1&digits={DIGITS}&period={STEP_SECONDS}"
    )


# --------------------------------------------------------- recovery codes
def _normalize(code: str) -> str:
    return "".join(ch for ch in code.upper() if ch.isalnum())


def _hash_code(code: str) -> str:
    return hashlib.sha256(_normalize(code).encode()).hexdigest()


def _new_recovery_codes(db: Session, user: User) -> list[str]:
    db.execute(delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user.id))
    codes = []
    for _ in range(RECOVERY_CODES):
        raw = "".join(secrets.choice(_RC_ALPHABET) for _ in range(16))
        codes.append("-".join(raw[i : i + 4] for i in range(0, 16, 4)))
        db.add(MfaRecoveryCode(user_id=user.id, code_hash=_hash_code(raw)))
    return codes


def recovery_codes_left(db: Session, user_id: uuid.UUID) -> int:
    return (
        db.scalar(
            select(func.count())
            .select_from(MfaRecoveryCode)
            .where(MfaRecoveryCode.user_id == user_id, MfaRecoveryCode.used_at.is_(None))
        )
        or 0
    )


# ----------------------------------------------------------------- status
def is_enabled(user: User) -> bool:
    return user.mfa_enabled_at is not None and bool(user.mfa_secret)


def setup_required(db: Session, user: User) -> bool:
    """The workspace requires two-step sign-in and this person has none yet."""
    if is_enabled(user):
        return False
    org = db.get(Organization, user.organization_id)
    return bool(org and org.require_mfa)


def status(db: Session, user: User) -> dict:
    org = db.get(Organization, user.organization_id)
    return {
        "enabled": is_enabled(user),
        "enabled_at": user.mfa_enabled_at,
        "recovery_codes_left": recovery_codes_left(db, user.id) if is_enabled(user) else 0,
        "required_by_workspace": bool(org and org.require_mfa),
        "available": crypto.available(),
    }


def _require_available() -> None:
    if not crypto.available():
        raise MfaUnavailable(
            "Two-step sign-in isn't available: the server has no DATA_ENCRYPTION_KEY."
        )


def _check_password(user: User, password: str) -> None:
    if not verify_password(password, user.password_hash):
        raise ValidationFailed(
            "Current password is incorrect.",
            details=[{"loc": ["body", "password"], "msg": "Incorrect password."}],
        )


def _secret(user: User) -> str:
    """The person's seed. A missing or wrong key (e.g. a database restored
    without its key) is a 503 the operator can act on, never a 500."""
    try:
        return crypto.decrypt(user.mfa_secret or "")
    except (crypto.EncryptionUnavailable, crypto.DecryptionFailed) as exc:
        log.error("Two-step secret of user %s can't be decrypted: %s", user.id, exc)
        raise MfaUnavailable(
            "Two-step sign-in can't be checked right now: the server's encryption key "
            "doesn't match. Ask an administrator (they can reset your two-step sign-in)."
        ) from exc


def _lock_user(db: Session, user: User) -> User:
    """Lock the person's row and re-read it, so two requests (a double click)
    can't both set up two-step sign-in or both issue recovery codes."""
    return db.scalars(
        select(User)
        .where(User.id == user.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one()


def _verify_factor(db: Session, user: User, code: str) -> str | None:
    """'totp' or 'recovery_code' when the code is right (and consumes it)."""
    if not is_enabled(user):
        return None
    cleaned = code.strip().replace(" ", "")
    if cleaned.isdigit() and len(cleaned) == DIGITS:
        step = match_step(_secret(user), cleaned, last_step=user.mfa_last_step)
        if step is None:
            return None
        # Conditional update: two requests with the same code can't both win.
        won = db.execute(
            update(User)
            .where(
                User.id == user.id,
                (User.mfa_last_step.is_(None)) | (User.mfa_last_step < step),
            )
            .values(mfa_last_step=step)
        ).rowcount
        if not won:
            return None
        user.mfa_last_step = step
        return "totp"
    if len(_normalize(cleaned)) != 16:
        return None
    used = db.execute(
        update(MfaRecoveryCode)
        .where(
            MfaRecoveryCode.user_id == user.id,
            MfaRecoveryCode.code_hash == _hash_code(cleaned),
            MfaRecoveryCode.used_at.is_(None),
        )
        .values(used_at=datetime.now(UTC))
    ).rowcount
    return "recovery_code" if used else None


# ------------------------------------------------------------------ setup
def begin_setup(db: Session, user: User, password: str, *, ip: str | None) -> dict:
    _require_available()
    _check_password(user, password)
    if is_enabled(user):
        raise ConflictError("Two-step sign-in is already on. Turn it off first to change it.")
    secret = new_secret()
    user.mfa_pending_secret = crypto.encrypt(secret)
    uri = provisioning_uri(secret, user.email)
    audit.record(
        db,
        organization_id=user.organization_id,
        actor=user,
        action="auth.mfa_setup_started",
        entity_type="user",
        entity_id=user.id,
        summary=f"{user.full_name} started setting up two-step sign-in",
        ip_address=ip,
    )
    db.flush()
    return {
        "secret": " ".join(secret[i : i + 4] for i in range(0, len(secret), 4)),
        "otpauth_uri": uri,
        "qr_svg_data_uri": segno.make(uri, error="m").svg_data_uri(
            scale=5, dark="#0b1220", light="#ffffff", border=2
        ),
    }


def confirm_setup(
    db: Session, user: User, session: UserSession, code: str, *, ip: str | None
) -> dict:
    _require_available()
    user = _lock_user(db, user)
    if is_enabled(user):
        raise ConflictError("Two-step sign-in is already on.")
    if not user.mfa_pending_secret:
        raise ConflictError("Start the setup again: no code was requested.")
    try:
        secret = crypto.decrypt(user.mfa_pending_secret)
    except (crypto.EncryptionUnavailable, crypto.DecryptionFailed) as exc:
        raise ConflictError("Start the setup again: the server's key has changed.") from exc
    step = match_step(secret, code, last_step=None)
    if step is None:
        raise ValidationFailed(
            "That code didn't match. Check the time on your phone and try the next code.",
            details=[{"loc": ["body", "code"], "msg": "Incorrect code."}],
        )
    user.mfa_secret = user.mfa_pending_secret
    user.mfa_pending_secret = None
    user.mfa_enabled_at = datetime.now(UTC)
    user.mfa_last_step = step
    codes = _new_recovery_codes(db, user)
    from app.services.auth import revoke_user_sessions

    revoked = revoke_user_sessions(db, user.id, except_id=session.id)
    audit.record(
        db,
        organization_id=user.organization_id,
        actor=user,
        action="auth.mfa_enabled",
        entity_type="user",
        entity_id=user.id,
        summary=f"{user.full_name} turned on two-step sign-in",
        details={"other_sessions_revoked": revoked},
        ip_address=ip,
    )
    db.flush()
    return {"recovery_codes": codes}


def _check_password_and_code(db: Session, user: User, password: str, code: str) -> None:
    _check_password(user, password)
    if _verify_factor(db, user, code) is None:
        raise ValidationFailed(
            "That code didn't match.",
            details=[{"loc": ["body", "code"], "msg": "Incorrect code."}],
        )


def disable(db: Session, user: User, password: str, code: str, *, ip: str | None) -> None:
    user = _lock_user(db, user)
    if not is_enabled(user):
        raise ConflictError("Two-step sign-in is already off.")
    org = db.get(Organization, user.organization_id)
    if org and org.require_mfa:
        raise ConflictError("Your workspace requires two-step sign-in, so it can't be turned off.")
    _check_password_and_code(db, user, password, code)
    _clear(db, user)
    audit.record(
        db,
        organization_id=user.organization_id,
        actor=user,
        action="auth.mfa_disabled",
        entity_type="user",
        entity_id=user.id,
        summary=f"{user.full_name} turned off two-step sign-in",
        ip_address=ip,
    )
    db.flush()


def regenerate_codes(db: Session, user: User, password: str, code: str, *, ip: str | None) -> dict:
    user = _lock_user(db, user)
    if not is_enabled(user):
        raise ConflictError("Turn on two-step sign-in first.")
    _check_password_and_code(db, user, password, code)
    codes = _new_recovery_codes(db, user)
    audit.record(
        db,
        organization_id=user.organization_id,
        actor=user,
        action="auth.mfa_recovery_codes_renewed",
        entity_type="user",
        entity_id=user.id,
        summary=f"{user.full_name} made new recovery codes",
        ip_address=ip,
    )
    db.flush()
    return {"recovery_codes": codes}


def _clear(db: Session, user: User) -> None:
    user.mfa_secret = None
    user.mfa_pending_secret = None
    user.mfa_enabled_at = None
    user.mfa_last_step = None
    db.execute(delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user.id))
    db.execute(delete(LoginChallenge).where(LoginChallenge.user_id == user.id))


def admin_reset(db: Session, actor: User | None, user: User, *, ip: str | None) -> int:
    """For a lost phone: turn two-step sign-in off and end every session. If the
    workspace requires it, the person sets it up again at the next sign-in."""
    user = _lock_user(db, user)
    if not is_enabled(user) and not user.mfa_pending_secret:
        raise ConflictError("Two-step sign-in isn't on for this account.")
    _clear(db, user)
    from app.services.auth import revoke_user_sessions

    revoked = revoke_user_sessions(db, user.id)
    audit.record(
        db,
        organization_id=user.organization_id,
        actor=actor,
        action="auth.mfa_reset",
        entity_type="user",
        entity_id=user.id,
        summary=f"Two-step sign-in reset for {user.full_name}"
        + (" by an operator" if actor is None else ""),
        details={"sessions_revoked": revoked},
        ip_address=ip,
    )
    db.flush()
    return revoked


# ------------------------------------------------------- sign-in challenge
def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_challenge(db: Session, user: User, *, ip: str | None) -> str:
    now = datetime.now(UTC)
    # One open challenge per person; expired ones are cleared as they go.
    db.execute(delete(LoginChallenge).where(LoginChallenge.user_id == user.id))
    db.execute(delete(LoginChallenge).where(LoginChallenge.expires_at < now))
    token = secrets.token_urlsafe(32)
    db.add(
        LoginChallenge(
            user_id=user.id,
            token_hash=_token_hash(token),
            expires_at=now + timedelta(minutes=CHALLENGE_MINUTES),
            attempts=0,
            ip_address=ip,
        )
    )
    db.flush()
    return token


GENERIC_CODE_ERROR = "That code didn't work. Check it and try again."


def answer_challenge(db: Session, token: str, code: str, *, ip: str | None) -> tuple[User, str]:
    """(user, method) for a right code; raises UnauthorizedError otherwise.
    The caller issues the session and commits."""
    from app.services.auth import as_utc

    now = datetime.now(UTC)
    ch = db.scalars(
        select(LoginChallenge)
        .where(LoginChallenge.token_hash == _token_hash(token or ""))
        .with_for_update()
    ).first()
    if ch is None or as_utc(ch.expires_at) <= now:
        raise UnauthorizedError("This sign-in has expired. Enter your password again.")
    user = db.get(User, ch.user_id)
    locked = user is not None and user.locked_until and as_utc(user.locked_until) > now
    if user is None or not user.is_active or locked:
        db.delete(ch)
        db.commit()
        raise UnauthorizedError("This sign-in has expired. Enter your password again.")
    method = _verify_factor(db, user, code)
    if method is None:
        settings = get_settings()
        ch.attempts += 1
        db.execute(
            update(User)
            .where(User.id == user.id)
            .values(failed_login_count=User.failed_login_count + 1)
        )
        db.refresh(user, ["failed_login_count"])
        details: dict = {"failed_attempts": user.failed_login_count, "step": "second_factor"}
        if user.failed_login_count >= settings.lockout_threshold:
            user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
            user.failed_login_count = 0
            details["locked_minutes"] = settings.lockout_minutes
        if ch.attempts >= CHALLENGE_ATTEMPTS or "locked_minutes" in details:
            db.delete(ch)
        audit.record(
            db,
            organization_id=user.organization_id,
            actor=None,
            action="auth.login_failed",
            entity_type="user",
            entity_id=user.id,
            summary=f"Wrong two-step code for {user.email}",
            details=details,
            ip_address=ip,
        )
        db.commit()
        raise UnauthorizedError(GENERIC_CODE_ERROR)
    db.delete(ch)
    return user, method


def require_mfa_policy(db: Session, actor: User, org: Organization, required: bool) -> None:
    if required and not org.require_mfa:
        _require_available()
        if not is_enabled(actor):
            raise ConflictError(
                "Turn on two-step sign-in for your own account first, so the policy "
                "can't lock you out."
            )
    if org.require_mfa != required:
        org.require_mfa = required
        audit.record(
            db,
            organization_id=org.id,
            actor=actor,
            action="workspace.security_updated",
            entity_type="organization",
            entity_id=org.id,
            summary=f"{'Required' if required else 'Stopped requiring'} two-step sign-in "
            "for everyone",
            details={"require_mfa": required},
        )
    db.flush()
