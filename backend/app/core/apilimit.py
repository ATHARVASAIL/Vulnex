"""General API rate limiting (Phase 12, Module L).

Every /api/ request counts against its caller: the session (a digest of the
session cookie, so no database read is needed) or, without one, the client IP.
Requests carrying a session cookie also count against a per-address ceiling
(`SESSIONS_PER_ADDRESS` sessions' worth), because the cookie is only checked
later: without the ceiling, a client could send a different made-up cookie
with every request and never reach any limit (Phase 12 review). Over a limit
the API answers 429 with Retry-After before any work is done.

The counters live in each worker's memory (a sliding-window estimate from two
fixed windows: constant memory per key, at most `max_keys` keys). With N
workers a caller can therefore make up to N times the limit; the deployment's
reverse proxy enforces a shared per-IP limit in front of all workers
(deploy/nginx/vulnex.conf). Security-sensitive failures (sign-in, password
and two-step codes) are counted in the database instead (services/throttle.py).
"""

from __future__ import annotations

import hashlib
import json
import math
import threading
import time

from starlette.types import ASGIApp, Receive, Scope, Send

EXEMPT_PREFIXES = ("/api/v1/health",)
# How many people at full rate one address may carry (an office behind NAT).
SESSIONS_PER_ADDRESS = 10


class WindowCounter:
    """`limit` hits per `window` seconds per key; O(1) memory per key."""

    def __init__(self, limit: int, window_seconds: float = 60.0, max_keys: int = 100_000) -> None:
        self.limit = limit
        self.window = window_seconds
        self.max_keys = max_keys
        # key -> [window_start, count, previous_count]
        self._data: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def hit(self, key: str, now: float | None = None) -> int:
        """Count one request. Returns 0 if allowed, else seconds to wait."""
        now = time.monotonic() if now is None else now
        start = (now // self.window) * self.window
        with self._lock:
            entry = self._data.get(key)
            if entry is None:
                if len(self._data) >= self.max_keys:
                    self._evict(start)
                entry = self._data[key] = [start, 0, 0]
            if entry[0] != start:
                entry[2] = entry[1] if entry[0] == start - self.window else 0
                entry[0], entry[1] = start, 0
            elapsed = (now - start) / self.window
            estimate = entry[2] * (1 - elapsed) + entry[1]
            if estimate >= self.limit:
                if entry[1] >= self.limit:
                    return max(1, math.ceil(start + self.window - now))
                needed = 1 - (self.limit - entry[1]) / entry[2] if entry[2] else 1
                return max(1, math.ceil((needed - elapsed) * self.window))
            entry[1] += 1
            return 0

    def _evict(self, start: float) -> None:
        stale = [k for k, e in self._data.items() if e[0] < start - self.window]
        for k in stale:
            del self._data[k]
        if len(self._data) >= self.max_keys:
            for k in list(self._data)[: self.max_keys // 10]:
                del self._data[k]

    def reset(self) -> None:
        with self._lock:
            self._data.clear()


class ApiRateLimitMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        *,
        per_session: int,
        per_ip: int,
        session_cookie: str,
        window_seconds: float = 60.0,
    ) -> None:
        self.app = app
        self.session_cookie = session_cookie
        self.sessions = WindowCounter(per_session, window_seconds) if per_session > 0 else None
        self.ips = WindowCounter(per_ip, window_seconds) if per_ip > 0 else None
        self.addresses = (
            WindowCounter(per_session * SESSIONS_PER_ADDRESS, window_seconds)
            if per_session > 0
            else None
        )

    def _session_key(self, scope: Scope) -> str | None:
        for name, value in scope.get("headers", ()):
            if name != b"cookie":
                continue
            for part in value.decode("latin-1").split(";"):
                k, _, v = part.strip().partition("=")
                if k == self.session_cookie and v:
                    return hashlib.sha256(v.encode()).hexdigest()[:32]
        return None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        path = scope.get("path", "")
        if (
            scope["type"] != "http"
            or not path.startswith("/api/")
            or path.startswith(EXEMPT_PREFIXES)
            or scope.get("method") == "OPTIONS"
        ):
            await self.app(scope, receive, send)
            return
        session = self._session_key(scope)
        client = scope.get("client")
        address = client[0] if client else "unknown"
        wait = 0
        if session is not None:
            if self.sessions is not None:
                wait = self.sessions.hit("s:" + session)
            if not wait and self.addresses is not None:
                wait = self.addresses.hit("a:" + address)
        elif self.ips is not None:
            wait = self.ips.hit("ip:" + address)
        if wait:
            body = json.dumps(
                {
                    "error": {
                        "code": "rate_limited",
                        "message": "Too many requests. Slow down and try again shortly.",
                    }
                }
            ).encode()
            await send(
                {
                    "type": "http.response.start",
                    "status": 429,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"retry-after", str(wait).encode()),
                        (b"content-length", str(len(body)).encode()),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return
        await self.app(scope, receive, send)
