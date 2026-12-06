"""Shared throttles for sign-in and other guessable secrets (Phase 12).

Failures are counted in the database, so every API worker (and every API
server behind one database) sees the same count. Before Phase 12 the per-IP
sign-in limit was kept in each worker's memory, so N workers allowed N times
the limit; the account lockout was the only shared backstop.

Counting uses two fixed windows weighted into a sliding estimate (the usual
"sliding window counter"): the previous window's count is weighted by how much
of it still overlaps the sliding window. It never lets more than the limit
through in any window, and costs one upsert per failure plus one read per
attempt. Only failures are written, so normal use adds no writes.
"""

from __future__ import annotations

import math
import random
import time

from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from app.models.security import RateCounter

KEY_MAX = 200
PRUNE_AFTER_SECONDS = 2 * 86_400
PRUNE_PROBABILITY = 0.02


class DbThrottle:
    """`limit` failures per `window` seconds per key, shared through the database."""

    def __init__(self, limit: int, window_seconds: int) -> None:
        self.limit = limit
        self.window = int(window_seconds)

    def _windows(self, now: float) -> tuple[int, int, float]:
        current = int(now // self.window) * self.window
        elapsed = (now - current) / self.window
        return current, current - self.window, elapsed

    def _counts(self, db: Session, key: str, now: float) -> tuple[float, int, int]:
        current, previous, elapsed = self._windows(now)
        rows = dict(
            db.execute(
                select(RateCounter.window_start, RateCounter.count).where(
                    RateCounter.key == key[:KEY_MAX],
                    RateCounter.window_start.in_((current, previous)),
                )
            ).all()
        )
        cur, prev = rows.get(current, 0), rows.get(previous, 0)
        return prev * (1 - elapsed) + cur, cur, prev

    def blocked(self, db: Session, key: str, now: float | None = None) -> bool:
        estimate, _, _ = self._counts(db, key, time.time() if now is None else now)
        return estimate >= self.limit

    def retry_after(self, db: Session, key: str, now: float | None = None) -> int:
        """Seconds until the estimate drops below the limit (at least 1)."""
        now = time.time() if now is None else now
        estimate, cur, prev = self._counts(db, key, now)
        if estimate < self.limit:
            return 0
        current, _, elapsed = self._windows(now)
        if cur >= self.limit:  # the current window alone is full: wait for the next
            return max(1, math.ceil(current + self.window - now))
        # Wait until the previous window's weight has faded enough.
        needed = 1 - (self.limit - cur) / prev if prev else 1
        return max(1, math.ceil((needed - elapsed) * self.window))

    def hit(self, db: Session, key: str, now: float | None = None) -> None:
        """Record one failure. The caller commits."""
        now = time.time() if now is None else now
        current, _, _ = self._windows(now)
        dialect = db.get_bind().dialect.name
        insert = pg_insert if dialect == "postgresql" else sqlite_insert
        stmt = insert(RateCounter).values(key=key[:KEY_MAX], window_start=current, count=1)
        db.execute(
            stmt.on_conflict_do_update(
                index_elements=[RateCounter.key, RateCounter.window_start],
                set_={"count": RateCounter.count + 1},
            )
        )
        if random.random() < PRUNE_PROBABILITY:  # noqa: S311 - housekeeping, not security
            db.execute(
                delete(RateCounter).where(RateCounter.window_start < now - PRUNE_AFTER_SECONDS)
            )

    def reset(self, db: Session, key: str) -> None:
        db.execute(delete(RateCounter).where(RateCounter.key == key[:KEY_MAX]))
