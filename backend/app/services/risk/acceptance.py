"""Risk acceptance expiry (Phase 8).

An acceptance may carry an expiry date. VULNEX does not change a finding's
status when it passes: an expired acceptance is shown as "expired" everywhere
and listed for review, and a person renews it (a new acceptance with a new
justification, the old one kept as history) or reopens the finding.
"""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta

from app.core.errors import ValidationFailed

EXPIRING_DAYS = 30
MAX_EXPIRY_DAYS = 730


def expiry_from(day: date | None, field: str = "expires_on") -> datetime | None:
    """The end of the chosen day (UTC); must be today or later, within two years."""
    if day is None:
        return None
    today = datetime.now(UTC).date()
    msg = None
    if day < today:
        msg = "The expiry date can't be in the past."
    elif day > today + timedelta(days=MAX_EXPIRY_DAYS):
        msg = f"An acceptance can run for at most {MAX_EXPIRY_DAYS // 365} years."
    if msg:
        raise ValidationFailed(msg, details=[{"loc": ["body", field], "msg": msg}])
    return datetime(day.year, day.month, day.day, 23, 59, 59, tzinfo=UTC)


def state_of(expires_at: datetime | None, now: datetime | None = None) -> tuple[str, int | None]:
    """(active | expiring | expired, whole days left)."""
    if expires_at is None:
        return "active", None
    now = now or datetime.now(UTC)
    exp = expires_at if expires_at.tzinfo else expires_at.replace(tzinfo=UTC)
    left = (exp - now).total_seconds()
    if left <= 0:
        return "expired", 0
    days = int(left // 86400)
    return ("expiring" if left <= EXPIRING_DAYS * 86400 else "active"), days
