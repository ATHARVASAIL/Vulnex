"""Application errors and the single JSON error shape.

Services raise `APIError` subclasses (no FastAPI imports needed); handlers in
`install_error_handlers` render them. Unexpected exceptions never leak stack
traces or internals to clients.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import DataError, IntegrityError, OperationalError
from starlette.exceptions import HTTPException as StarletteHTTPException

logger = logging.getLogger("vulnex.errors")


class APIError(Exception):
    status_code = 400
    code = "bad_request"

    def __init__(
        self, message: str, *, details: Any = None, headers: dict[str, str] | None = None
    ) -> None:
        super().__init__(message)
        self.message = message
        self.details = details
        self.headers = headers


class NotFoundError(APIError):
    status_code = 404
    code = "not_found"


class ValidationFailed(APIError):
    status_code = 422
    code = "validation_failed"


class ConflictError(APIError):
    status_code = 409
    code = "conflict"


class UnauthorizedError(APIError):
    status_code = 401
    code = "unauthorized"


class TemporaryPasswordExpired(UnauthorizedError):
    """The (correct) temporary password is older than the allowed window."""

    code = "temporary_password_expired"


class ForbiddenError(APIError):
    status_code = 403
    code = "forbidden"


class CsrfError(ForbiddenError):
    code = "csrf_failed"


class PasswordChangeRequired(ForbiddenError):
    """The account has a temporary password set by an administrator."""

    code = "password_change_required"


class MfaSetupRequired(ForbiddenError):
    """The workspace requires two-step sign-in and this account has none yet."""

    code = "mfa_setup_required"


class MfaUnavailable(APIError):
    status_code = 503
    code = "mfa_unavailable"


class RateLimitedError(APIError):
    status_code = 429
    code = "rate_limited"


class UnsupportedMediaTypeError(APIError):
    status_code = 415
    code = "unsupported_media_type"


class PayloadTooLargeError(APIError):
    status_code = 413
    code = "payload_too_large"


class AINotConfiguredError(APIError):
    """No AI provider/key on the server: a setup step, not a client error."""

    status_code = 503
    code = "ai_not_configured"


# PostgreSQL: deadlock detected, lock not available (NOWAIT), serialization failure.
_LOCK_SQLSTATES = {"40P01", "55P03", "40001"}


def lock_conflict(exc: Exception) -> bool:
    """A database error caused by a concurrent writer, worth retrying."""
    return getattr(getattr(exc, "orig", None), "sqlstate", None) in _LOCK_SQLSTATES


def _body(code: str, message: str, request: Request, details: Any = None) -> dict:
    err: dict[str, Any] = {
        "code": code,
        "message": message,
        "request_id": getattr(request.state, "request_id", None),
    }
    if details is not None:
        err["details"] = details
    return {"error": err}


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(APIError)
    async def _api_error(request: Request, exc: APIError) -> JSONResponse:
        return JSONResponse(
            _body(exc.code, exc.message, request, exc.details),
            status_code=exc.status_code,
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, exc: RequestValidationError) -> JSONResponse:
        # Echo field locations and messages only — never the submitted input,
        # which may contain sensitive evidence.
        details = [
            {"loc": [str(p) for p in e.get("loc", [])], "msg": e.get("msg", "")}
            for e in exc.errors()
        ]
        return JSONResponse(
            _body("validation_failed", "Request validation failed.", request, details),
            status_code=422,
        )

    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = {401: "unauthorized", 403: "forbidden", 404: "not_found", 405: "method_not_allowed"}
        return JSONResponse(
            _body(code.get(exc.status_code, "http_error"), str(exc.detail), request),
            status_code=exc.status_code,
            headers=getattr(exc, "headers", None),
        )

    # Safety nets for races and values the database refuses. The request's DB
    # session is rolled back when get_db closes it.
    @app.exception_handler(IntegrityError)
    async def _integrity(request: Request, exc: IntegrityError) -> JSONResponse:
        logger.info(
            "Integrity conflict (request_id=%s)", getattr(request.state, "request_id", None)
        )
        return JSONResponse(
            _body(
                "conflict",
                "The change conflicts with existing data. Reload and try again.",
                request,
            ),
            status_code=409,
        )

    @app.exception_handler(OperationalError)
    async def _operational(request: Request, exc: OperationalError) -> JSONResponse:
        if not lock_conflict(exc):
            return await _unhandled(request, exc)
        logger.info("Lock conflict (request_id=%s)", getattr(request.state, "request_id", None))
        return JSONResponse(
            _body(
                "conflict",
                "Another change to the same data was being made at the same moment. Try again.",
                request,
            ),
            status_code=409,
        )

    @app.exception_handler(DataError)
    async def _data(request: Request, exc: DataError) -> JSONResponse:
        logger.info(
            "Rejected unstorable value (request_id=%s)", getattr(request.state, "request_id", None)
        )
        return JSONResponse(
            _body(
                "validation_failed", "The request contains a value that cannot be stored.", request
            ),
            status_code=422,
        )

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception) -> JSONResponse:
        logger.exception(
            "Unhandled error (request_id=%s)", getattr(request.state, "request_id", None)
        )
        return JSONResponse(
            _body("internal_error", "An unexpected error occurred.", request),
            status_code=500,
        )
