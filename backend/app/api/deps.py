"""Request-level dependencies: authentication, CSRF and request hygiene."""

from __future__ import annotations

from urllib.parse import urlsplit

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import get_db
from app.core.errors import (
    CsrfError,
    ForbiddenError,
    MfaSetupRequired,
    PasswordChangeRequired,
    UnauthorizedError,
    UnsupportedMediaTypeError,
)
from app.core.security import tokens_match
from app.services.access import Principal
from app.services.auth import resolve_session

UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def client_ip(request: Request) -> str | None:
    # Behind a reverse proxy, run uvicorn with --proxy-headers and
    # --forwarded-allow-ips so request.client reflects the real client.
    return request.client.host if request.client else None


def _same_origin(origin: str, request: Request) -> bool:
    parts = urlsplit(origin)
    return parts.netloc == request.headers.get("host", "") and parts.scheme in ("http", "https")


def request_hygiene(request: Request) -> None:
    """For state-changing requests: trusted Origin and JSON bodies only.

    Browsers always send Origin on cross-site POST/PATCH/DELETE, so rejecting
    unknown origins blocks cross-site request forgery even before a session
    exists (login CSRF). Requiring application/json means a plain HTML form
    can never reach these endpoints.
    """
    if request.method not in UNSAFE_METHODS:
        return
    origin = request.headers.get("origin")
    if (
        origin
        and origin not in get_settings().cors_origin_list
        and not _same_origin(origin, request)
    ):
        raise ForbiddenError("Cross-origin request rejected.")
    has_body = request.headers.get("content-length", "0") not in ("", "0") or (
        "transfer-encoding" in request.headers
    )
    if has_body:
        ctype = request.headers.get("content-type", "").split(";")[0].strip().lower()
        if ctype != "application/json":
            raise UnsupportedMediaTypeError("Request body must be application/json.")


def origin_guard(request: Request) -> None:
    """Reject state-changing requests from untrusted origins (before anything else)."""
    if request.method not in UNSAFE_METHODS:
        return
    origin = request.headers.get("origin")
    if (
        origin
        and origin not in get_settings().cors_origin_list
        and not _same_origin(origin, request)
    ):
        raise ForbiddenError("Cross-origin request rejected.")


def multipart_only(request: Request) -> None:
    """File uploads: multipart/form-data only. Runs after authentication, and
    the endpoint parses the body only after this, so an unauthenticated client
    cannot make the server parse an upload."""
    ctype = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if ctype != "multipart/form-data":
        raise UnsupportedMediaTypeError("Upload files as multipart/form-data.")


# Requests the browser makes on its own (the notification bell's poll) must not
# count as activity, or a tab left open would never reach the idle timeout
# (Phase 11 review R1).
BACKGROUND_PATHS = frozenset({"/api/v1/notifications/unread-count"})


def get_principal(request: Request, db: Session = Depends(get_db)) -> Principal:
    token = request.cookies.get(get_settings().session_cookie_name)
    resolved = resolve_session(db, token, touch=request.url.path not in BACKGROUND_PATHS)
    if resolved is None:
        raise UnauthorizedError("Sign in to continue.")
    session, user = resolved
    principal = Principal(user=user, session=session, ip=client_ip(request))
    request.state.principal = principal
    return principal


def require_csrf(request: Request, principal: Principal = Depends(get_principal)) -> Principal:
    """Synchronizer token: X-CSRF-Token must match this session's token."""
    if request.method in UNSAFE_METHODS:
        if not tokens_match(request.headers.get("x-csrf-token"), principal.session.csrf_hash):
            raise CsrfError("Missing or invalid CSRF token. Reload the page and try again.")
    return principal


def password_current(principal: Principal = Depends(get_principal)) -> Principal:
    """An account with a temporary password (set by an administrator) may only
    see who it is, change the password and sign out until the user picks their
    own. Enforced here, on every other route, not just in the browser."""
    if principal.user.must_change_password:
        raise PasswordChangeRequired(
            "Choose a new password before continuing: your administrator set a temporary one."
        )
    return principal


def account_ready(
    principal: Principal = Depends(password_current), db: Session = Depends(get_db)
) -> Principal:
    """Own password, and two-step sign-in when the workspace requires it
    (Phase 12). Until it is set up, only the setup routes answer."""
    if principal.user.mfa_enabled_at is None:
        from app.services.mfa import setup_required

        if setup_required(db, principal.user):
            raise MfaSetupRequired(
                "Your workspace requires two-step sign-in. Set it up to continue."
            )
    return principal


# Applied to every authenticated router: hygiene → session → CSRF → own
# password → two-step sign-in if required.
AUTHENTICATED = [Depends(request_hygiene), Depends(require_csrf), Depends(account_ready)]
# /auth/me and /auth/change-password: everything but the account gates.
AUTHENTICATED_ANY_PASSWORD = [Depends(request_hygiene), Depends(require_csrf)]
# Two-step sign-in setup: own password required, two-step not yet.
AUTHENTICATED_ENROLLING = [
    Depends(request_hygiene),
    Depends(require_csrf),
    Depends(password_current),
]
# File-upload routes: origin → session → CSRF → account gates → multipart,
# then the endpoint parses the body itself (never before these checks).
UPLOAD = [
    Depends(origin_guard),
    Depends(require_csrf),
    Depends(account_ready),
    Depends(multipart_only),
]
