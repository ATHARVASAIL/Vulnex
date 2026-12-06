from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.api.deps import (
    AUTHENTICATED,
    AUTHENTICATED_ANY_PASSWORD,
    AUTHENTICATED_ENROLLING,
    client_ip,
    get_principal,
    request_hygiene,
)
from app.core.config import get_settings
from app.core.db import get_db
from app.core.errors import RateLimitedError, UnauthorizedError, ValidationFailed
from app.core.security import token_digest, tokens_match
from app.models import Organization, UserSession
from app.schemas.auth import (
    ChangePasswordIn,
    LoginIn,
    MeOut,
    MfaChallengeOut,
    MfaCodeIn,
    MfaConfirmIn,
    MfaLoginIn,
    MfaPasswordIn,
    MfaSetupOut,
    MfaStatusOut,
    Permissions,
    RecoveryCodesOut,
    SessionOut,
)
from app.services import audit, mfa
from app.services import auth as auth_service
from app.services.access import Principal, can_create_assessment
from app.services.auth import as_utc

router = APIRouter(prefix="/auth", tags=["auth"])


def _cookie_args() -> dict:
    s = get_settings()
    return dict(
        max_age=s.session_absolute_hours * 3600,
        secure=s.session_cookie_secure,
        samesite="strict",
        path="/",
    )


def _set_csrf_cookie(response: Response, csrf: str) -> None:
    # Readable by the SPA so it can echo it in X-CSRF-Token; the server
    # compares it with the digest stored on the session.
    response.set_cookie(get_settings().csrf_cookie_name, csrf, httponly=False, **_cookie_args())


def _set_cookies(response: Response, token: str, csrf: str) -> None:
    response.set_cookie(get_settings().session_cookie_name, token, httponly=True, **_cookie_args())
    _set_csrf_cookie(response, csrf)


def _clear_cookies(response: Response) -> None:
    s = get_settings()
    for name in (s.session_cookie_name, s.csrf_cookie_name):
        response.delete_cookie(name, path="/", secure=s.session_cookie_secure, samesite="strict")


def _me(db: Session, p: Principal) -> MeOut:
    org = db.get(Organization, p.org_id)
    return MeOut(
        user=p.user,
        organization=org,
        permissions=Permissions(
            create_assessment=can_create_assessment(p, org),
            manage_users=p.is_admin,
            view_all_assessments=p.org_wide,
            view_team=p.org_wide,
            view_audit_log=p.org_wide,
        ),
        session_expires_at=as_utc(p.session.expires_at),
        must_change_password=p.user.must_change_password,
        mfa_enabled=mfa.is_enabled(p.user),
        mfa_setup_required=mfa.setup_required(db, p.user),
    )


@router.post(
    "/login", response_model=MeOut | MfaChallengeOut, dependencies=[Depends(request_hygiene)]
)
def login(body: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    limiter = request.app.state.login_limiter
    ip = client_ip(request) or "unknown"
    key = f"ip:{ip}"
    # Only failures count: colleagues behind one office IP must not lock each
    # other out by signing in successfully.
    if limiter.blocked(db, key):
        raise RateLimitedError(
            "Too many failed sign-in attempts. Try again later.",
            headers={"Retry-After": str(limiter.retry_after(db, key))},
        )
    try:
        user, issued, challenge = auth_service.login(
            db, body.email, body.password, ip=ip, user_agent=request.headers.get("user-agent")
        )
    except UnauthorizedError:
        limiter.hit(db, key)
        db.commit()
        raise
    if challenge is not None:
        db.commit()
        return MfaChallengeOut(challenge=challenge, expires_in_seconds=mfa.CHALLENGE_MINUTES * 60)
    return _start_session(db, request, response, user, issued, ip)


@router.post("/login/mfa", response_model=MeOut, dependencies=[Depends(request_hygiene)])
def login_second_step(
    body: MfaLoginIn, request: Request, response: Response, db: Session = Depends(get_db)
):
    """The second step of signing in: a code from the authenticator app or a
    recovery code, against the challenge the password step returned."""
    limiter = request.app.state.login_limiter
    ip = client_ip(request) or "unknown"
    key = f"ip:{ip}"
    if limiter.blocked(db, key):
        raise RateLimitedError(
            "Too many failed sign-in attempts. Try again later.",
            headers={"Retry-After": str(limiter.retry_after(db, key))},
        )
    try:
        user, method = mfa.answer_challenge(db, body.challenge, body.code, ip=ip)
    except UnauthorizedError:
        limiter.hit(db, key)
        db.commit()
        raise
    issued = auth_service.complete_login(
        db, user, ip=ip, user_agent=request.headers.get("user-agent"), second_factor=method
    )
    return _start_session(db, request, response, user, issued, ip)


def _start_session(db, request: Request, response: Response, user, issued, ip) -> MeOut:
    # A session presented with the login request is replaced, never reused
    # (prevents session fixation and orphaned sessions).
    presented = request.cookies.get(get_settings().session_cookie_name)
    if presented:
        db.execute(
            update(UserSession)
            .where(
                UserSession.token_hash == token_digest(presented),
                UserSession.revoked_at.is_(None),
            )
            .values(revoked_at=datetime.now(UTC))
        )
    db.commit()
    _set_cookies(response, issued.token, issued.csrf_token)
    return _me(db, Principal(user=user, session=issued.session, ip=ip))


# Logout deliberately skips the CSRF token: forcing a logout is harmless, and
# a user whose CSRF cookie was lost must still be able to end the session.
# Origin checking (request_hygiene) and SameSite=Strict still apply.
@router.post(
    "/logout", status_code=204, dependencies=[Depends(request_hygiene), Depends(get_principal)]
)
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    p: Principal = request.state.principal
    auth_service.revoke_session(db, p.session)
    audit.record(
        db,
        organization_id=p.org_id,
        actor=p.user,
        action="auth.logout",
        entity_type="user",
        entity_id=p.user.id,
        summary=f"{p.user.full_name} signed out",
        ip_address=p.ip,
    )
    db.commit()
    _clear_cookies(response)
    response.status_code = 204
    return response


@router.get("/me", response_model=MeOut, dependencies=AUTHENTICATED_ANY_PASSWORD)
def me(request: Request, response: Response, db: Session = Depends(get_db)):
    p: Principal = request.state.principal
    # Self-heal a lost or stale CSRF cookie so "reload the page" really works.
    cookie = request.cookies.get(get_settings().csrf_cookie_name)
    if not tokens_match(cookie, p.session.csrf_hash):
        _set_csrf_cookie(response, auth_service.rotate_csrf(db, p.session))
        db.commit()
    return _me(db, p)


@router.post("/change-password", status_code=204, dependencies=AUTHENTICATED_ANY_PASSWORD)
def change_password(
    body: ChangePasswordIn, request: Request, response: Response, db: Session = Depends(get_db)
):
    p: Principal = request.state.principal
    limiter = request.app.state.login_limiter
    key = f"pw:{p.user.id}"
    if limiter.blocked(db, key):
        raise RateLimitedError(
            "Too many failed attempts. Try again later.",
            headers={"Retry-After": str(limiter.retry_after(db, key))},
        )
    try:
        auth_service.change_password(
            db, p.user, p.session, body.current_password, body.new_password, ip=p.ip
        )
    except ValidationFailed as exc:
        if isinstance(exc.details, list) and any(
            d.get("loc", [])[-1:] == ["current_password"] for d in exc.details
        ):
            limiter.hit(db, key)  # only wrong current passwords count as guesses
            db.commit()
        raise
    db.commit()
    response.status_code = 204
    return response


@router.get("/sessions", response_model=list[SessionOut], dependencies=AUTHENTICATED)
def sessions(request: Request, db: Session = Depends(get_db)):
    p: Principal = request.state.principal
    now = datetime.now(UTC)
    rows = db.scalars(
        select(UserSession)
        .where(UserSession.user_id == p.user.id, UserSession.revoked_at.is_(None))
        .order_by(UserSession.last_seen_at.desc())
    ).all()
    rows = [s for s in rows if auth_service.is_session_live(s, now)]
    return [
        SessionOut(
            id=s.id,
            created_at=as_utc(s.created_at),
            last_seen_at=as_utc(s.last_seen_at),
            ip_address=s.ip_address,
            user_agent=s.user_agent,
            current=s.id == p.session.id,
        )
        for s in rows
    ]


@router.post("/sessions/revoke-others", status_code=204, dependencies=AUTHENTICATED)
def revoke_others(request: Request, response: Response, db: Session = Depends(get_db)):
    p: Principal = request.state.principal
    n = auth_service.revoke_user_sessions(db, p.user.id, except_id=p.session.id)
    audit.record(
        db,
        organization_id=p.org_id,
        actor=p.user,
        action="auth.sessions_revoked",
        entity_type="user",
        entity_id=p.user.id,
        summary=f"{p.user.full_name} signed out {n} other session(s)",
        ip_address=p.ip,
    )
    db.commit()
    response.status_code = 204
    return response


# ------------------------------------------------------ two-step sign-in
def _guarded(request: Request, db: Session, fn):
    """Run a password/code check under the shared per-account throttle: wrong
    passwords and wrong codes count as guesses (422 for the field), and too
    many lock the action for the throttle window."""
    p: Principal = request.state.principal
    limiter = request.app.state.login_limiter
    key = f"pw:{p.user.id}"
    if limiter.blocked(db, key):
        raise RateLimitedError(
            "Too many failed attempts. Try again later.",
            headers={"Retry-After": str(limiter.retry_after(db, key))},
        )
    try:
        return fn(p)
    except ValidationFailed as exc:
        if isinstance(exc.details, list) and any(
            d.get("loc", [])[-1:] in (["password"], ["code"]) for d in exc.details
        ):
            db.rollback()
            limiter.hit(db, key)
            db.commit()
        raise


@router.get("/mfa", response_model=MfaStatusOut, dependencies=AUTHENTICATED_ENROLLING)
def mfa_status(request: Request, db: Session = Depends(get_db)):
    return mfa.status(db, request.state.principal.user)


@router.post("/mfa/setup", response_model=MfaSetupOut, dependencies=AUTHENTICATED_ENROLLING)
def mfa_setup(body: MfaPasswordIn, request: Request, db: Session = Depends(get_db)):
    """Start setting up: a new secret, shown once as a QR code and as text."""
    out = _guarded(request, db, lambda p: mfa.begin_setup(db, p.user, body.password, ip=p.ip))
    db.commit()
    return out


@router.post("/mfa/enable", response_model=RecoveryCodesOut, dependencies=AUTHENTICATED_ENROLLING)
def mfa_enable(body: MfaCodeIn, request: Request, db: Session = Depends(get_db)):
    """Confirm with a code from the app: two-step sign-in is on, other sessions
    end, and the recovery codes are returned once."""
    out = _guarded(
        request, db, lambda p: mfa.confirm_setup(db, p.user, p.session, body.code, ip=p.ip)
    )
    db.commit()
    return out


@router.post("/mfa/disable", status_code=204, dependencies=AUTHENTICATED)
def mfa_disable(body: MfaConfirmIn, request: Request, db: Session = Depends(get_db)):
    _guarded(request, db, lambda p: mfa.disable(db, p.user, body.password, body.code, ip=p.ip))
    db.commit()
    return Response(status_code=204)


@router.post("/mfa/recovery-codes", response_model=RecoveryCodesOut, dependencies=AUTHENTICATED)
def mfa_recovery_codes(body: MfaConfirmIn, request: Request, db: Session = Depends(get_db)):
    out = _guarded(
        request, db, lambda p: mfa.regenerate_codes(db, p.user, body.password, body.code, ip=p.ip)
    )
    db.commit()
    return out
