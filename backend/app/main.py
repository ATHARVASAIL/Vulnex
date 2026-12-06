"""VULNEX FastAPI application factory."""

from __future__ import annotations

import logging
import re
import sys

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.api.v1 import api_router
from app.core.apilimit import ApiRateLimitMiddleware
from app.core.bodylimit import BodySizeLimitMiddleware
from app.core.config import Settings, get_settings
from app.core.errors import install_error_handlers
from app.core.middleware import RequestContextMiddleware
from app.services.throttle import DbThrottle


class UnsafeConfiguration(RuntimeError):
    pass


def check_startup_safety(settings: Settings) -> None:
    """Refuse configurations that would expose sessions or data."""
    if "*" in settings.cors_origin_list:
        raise UnsafeConfiguration("CORS_ORIGINS must not contain '*'.")
    if settings.environment != "production":
        return
    if not settings.session_cookie_secure:
        raise UnsafeConfiguration(
            "ENVIRONMENT=production requires SESSION_COOKIE_SECURE=true (serve over HTTPS)."
        )
    if not settings.database_url.startswith("postgresql"):
        raise UnsafeConfiguration(
            "ENVIRONMENT=production requires PostgreSQL (row locks and concurrency "
            "guarantees depend on it); SQLite is for local development."
        )
    hosts = settings.allowed_host_list
    if not hosts or "*" in hosts:
        raise UnsafeConfiguration(
            "ENVIRONMENT=production requires ALLOWED_HOSTS: the public host name(s), "
            "comma-separated, no '*'."
        )
    insecure = [o for o in settings.cors_origin_list if not o.startswith("https://")]
    if insecure:
        raise UnsafeConfiguration(
            f"ENVIRONMENT=production requires https origins in CORS_ORIGINS: {insecure}"
        )
    key = settings.data_encryption_key.get_secret_value() if settings.data_encryption_key else ""
    if not key:
        raise UnsafeConfiguration(
            "ENVIRONMENT=production requires DATA_ENCRYPTION_KEY "
            "(generate one with: python -m app.cli generate-key)."
        )
    from app.core.crypto import valid_key

    if not valid_key(key):
        raise UnsafeConfiguration(
            "DATA_ENCRYPTION_KEY is not a valid key (32 bytes, urlsafe base64); "
            "generate one with: python -m app.cli generate-key."
        )
    from app.core.crypto import old_keys

    if not all(valid_key(k) for k in old_keys(settings.data_encryption_old_keys)):
        raise UnsafeConfiguration(
            "DATA_ENCRYPTION_OLD_KEYS holds an invalid key (comma-separated keys as "
            "made by generate-key)."
        )


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    check_startup_safety(settings)
    logging.basicConfig(level=settings.log_level)

    docs_enabled = settings.environment != "production"
    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description="VULNEX — vulnerability intelligence, attack-path mapping and VAPT reporting.",
        docs_url="/api/docs" if docs_enabled else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if docs_enabled else None,
    )
    # Innermost: size limit (so CORS and security headers still wrap its 413s).
    app.add_middleware(
        BodySizeLimitMiddleware,
        max_bytes=settings.max_json_body_bytes,
        # Scanner uploads: the file limit plus room for the multipart envelope.
        overrides={
            # 0 = no limit: the upload streams to disk, never into memory.
            "/api/v1/imports": (settings.import_max_bytes + 64_000)
            if settings.import_max_bytes
            else sys.maxsize,
            # Evidence uploads: a file or pasted text plus a few form fields.
            re.compile(r"/api/v1/evidence(/[0-9a-fA-F-]{36}/content)?"): settings.evidence_max_bytes
            + 64_000,
        },
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "X-CSRF-Token", "X-Request-ID"],
        expose_headers=["X-Request-ID"],
        max_age=600,
    )
    # Inside the request-context middleware, so a 429 still carries the request
    # ID and security headers; before any routing or database work.
    app.add_middleware(
        ApiRateLimitMiddleware,
        per_session=settings.api_rate_limit_per_minute,
        per_ip=settings.api_rate_limit_anonymous_per_minute,
        session_cookie=settings.session_cookie_name,
    )
    if settings.allowed_host_list:
        # Inside the request context, so refusals carry the security headers.
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_host_list)
    app.add_middleware(RequestContextMiddleware)
    # Failures are counted in the database, so the limit holds across workers.
    app.state.login_limiter = DbThrottle(
        settings.login_rate_limit, settings.login_rate_window_seconds
    )
    install_error_handlers(app)
    app.include_router(api_router)
    return app


app = create_app()
