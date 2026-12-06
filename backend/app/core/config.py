"""Application settings, loaded from environment variables / `.env`.

Secrets are only ever read here and never serialized to API responses.
"""

from __future__ import annotations

import json
from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "VULNEX"
    app_version: str = "1.0.1"
    environment: Literal["development", "test", "production"] = "development"
    debug: bool = False
    log_level: str = "INFO"

    # SQLite for zero-setup local development; Postgres in docker-compose / prod.
    database_url: str = "sqlite:///./vulnex.db"

    # Comma-separated or JSON list. Parsed manually (see cors_origin_list) so
    # a plain `CORS_ORIGINS=a,b` env var does not trip pydantic's JSON decoding.
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Dashboard guard rails.
    dashboard_max_range_days: int = Field(default=3660, ge=1)
    attack_path_max_depth: int = Field(default=8, ge=2, le=20)
    attack_path_count_cap: int = Field(default=1000, ge=10)

    # --- Authentication (Phase 2) -------------------------------------
    session_cookie_name: str = "vulnex_session"
    csrf_cookie_name: str = "vulnex_csrf"
    # Must be true whenever the app is served over HTTPS (always in production).
    session_cookie_secure: bool = False
    session_idle_minutes: int = Field(default=120, ge=5, le=1440)
    # A password set by an administrator (Phase 11) must be replaced at the first
    # sign-in; one left unused this long stops working (review R2).
    temporary_password_days: int = Field(default=7, ge=1, le=90)
    session_absolute_hours: int = Field(default=12, ge=1, le=168)
    password_min_length: int = Field(default=12, ge=8, le=64)
    lockout_threshold: int = Field(default=5, ge=3, le=20)
    lockout_minutes: int = Field(default=15, ge=1, le=1440)
    login_rate_limit: int = Field(default=10, ge=1)  # attempts per IP …
    login_rate_window_seconds: int = Field(default=300, ge=10)  # … per window
    # General API rate limit (Phase 12): requests per minute per session, and per
    # IP for requests without a session. Per worker; 0 turns it off.
    api_rate_limit_per_minute: int = Field(default=600, ge=0)
    api_rate_limit_anonymous_per_minute: int = Field(default=120, ge=0)
    max_json_body_bytes: int = Field(default=1_000_000, ge=1024)
    max_sessions_per_user: int = Field(default=10, ge=1, le=100)
    # Scanner imports. Uploads are written to disk and read as a stream, so
    # file size doesn't drive memory; 0 = no limit (the default). Set a cap to
    # bound disk use or processing time on a shared server.
    import_max_bytes: int = Field(default=0, ge=0)
    import_max_findings: int = Field(default=0, ge=0)
    # Formats that can only be parsed as one document (Burp REST JSON, Nuclei
    # JSON array, OpenAPI) are held in memory; this bounds that. Burp XML,
    # Nmap XML, Nuclei JSON Lines and CSV are streamed and not affected.
    import_max_document_bytes: int = Field(default=300_000_000, ge=1_000_000)

    @field_validator("import_max_bytes")
    @classmethod
    def _import_cap(cls, v: int) -> int:
        if 0 < v < 10_000:
            raise ValueError("IMPORT_MAX_BYTES must be 0 (no limit) or at least 10000")
        return v

    # --- AI Security Analyst (Phase 7) ----------------------------------
    # The key is read only here and used only by services/ai/provider.py; it is
    # never serialised (SecretStr hides it from reprs and logs too).
    ai_provider: Literal["anthropic", "none"] = "anthropic"
    anthropic_api_key: SecretStr | None = None
    anthropic_model: str = "claude-sonnet-5-5"
    # Optional: an API gateway or proxy that speaks the Anthropic Messages API.
    anthropic_base_url: str | None = None
    ai_max_output_tokens: int = Field(default=2000, ge=256, le=16_000)  # per analysis
    ai_max_input_chars: int = Field(default=60_000, ge=4_000, le=600_000)  # context size
    # Send (masked) evidence to the provider. Off: findings' fields only.
    ai_include_evidence: bool = True
    ai_timeout_seconds: float = Field(default=60.0, ge=5, le=600)
    ai_max_retries: int = Field(default=1, ge=0, le=5)
    # Cost controls. Tokens (input + output) per workspace per UTC day; 0 = no limit.
    ai_daily_token_budget: int = Field(default=1_000_000, ge=0)
    ai_requests_per_user_per_minute: int = Field(default=6, ge=1, le=600)
    # Optional prices (USD per million tokens) to show a cost estimate; unset = no estimate.
    ai_price_input_per_mtok: float | None = Field(default=None, ge=0)
    ai_price_output_per_mtok: float | None = Field(default=None, ge=0)
    # Identical analyses (same type, subject and data) are reused for this long.
    ai_reuse_hours: int = Field(default=24, ge=0, le=720)

    # --- Evidence Library (Phase 9) -------------------------------------
    # Uploaded files live here under random names (never the uploaded name).
    # Keep it outside any web root and back it up with the database.
    evidence_storage_dir: str = "./data/evidence"
    evidence_max_bytes: int = Field(default=100_000_000, ge=10_000, le=1_000_000_000)  # per file
    # Text evidence (uploaded or pasted) is kept as text so it can be masked.
    evidence_max_text_chars: int = Field(default=10_000_000, ge=10_000, le=50_000_000)
    # Stored file bytes per assessment, all versions included; 0 = no limit (default).
    evidence_assessment_quota_bytes: int = Field(default=0, ge=0)

    # --- ReportForge (Phase 10) -----------------------------------------
    # Issued report files (PDF, DOCX, XLSX) live here under random names.
    report_storage_dir: str = "./data/reports"
    # A folder holding DejaVuSans.ttf, DejaVuSans-Bold.ttf and DejaVuSansMono.ttf;
    # unset = the system DejaVu folder, else ReportLab's bundled Vera (Latin only).
    report_font_dir: str | None = None
    # Renders at the same time per worker process; more wait, then get a 429.
    report_concurrent_renders: int = Field(default=2, ge=1, le=16)
    # Issued files kept per report (the oldest must be deleted to issue more).
    report_max_artifacts: int = Field(default=50, ge=1, le=1000)

    @property
    def cors_origin_list(self) -> list[str]:
        raw = self.cors_origins.strip()
        if raw.startswith("["):
            return [str(o) for o in json.loads(raw)]
        return [o.strip() for o in raw.split(",") if o.strip()]

    # --- Hardening (Phase 12) ------------------------------------------
    # Host names the API answers to (comma-separated). Empty = any (development
    # only); production requires it, so a forged Host header can't be used for
    # cache poisoning or links built from it.
    allowed_hosts: str = ""
    # Fernet key (urlsafe base64, 32 bytes) that encrypts two-step sign-in
    # secrets at rest. Generate: python -m app.cli generate-key. Required in
    # production; without it two-step sign-in can't be set up.
    data_encryption_key: SecretStr | None = None
    # Previous keys, comma-separated, still accepted for reading (key rotation).
    data_encryption_old_keys: str = ""

    @property
    def allowed_host_list(self) -> list[str]:
        return [h.strip() for h in self.allowed_hosts.split(",") if h.strip()]

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")


@lru_cache
def get_settings() -> Settings:
    return Settings()
