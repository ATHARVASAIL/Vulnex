"""Request body size limit that also covers chunked uploads.

Checking Content-Length alone is not enough: a client can omit it and send
`Transfer-Encoding: chunked`, and the framework would buffer the whole body to
parse JSON. This ASGI middleware rejects declared oversize bodies up front and
counts streamed bytes for chunked ones, replaying the buffered body to the app
only if it stays under the limit.

Phase 4/9 upload routes will need a larger, per-route limit; they must be
added to `overrides` rather than raising the global cap.
"""

from __future__ import annotations

import json
import re
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]


class BodySizeLimitMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        max_bytes: int,
        overrides: dict[str | re.Pattern[str], int] | None = None,
    ):
        """`overrides`: a path prefix, or a compiled pattern that must match the
        whole path (for routes with an id in them), mapped to its limit."""
        self.app = app
        self.max_bytes = max_bytes
        self.overrides = overrides or {}

    def _limit_for(self, path: str) -> int:
        for key, limit in self.overrides.items():
            if isinstance(key, re.Pattern):
                if key.fullmatch(path):
                    return limit
            elif path.startswith(key):
                return limit
        return self.max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        limit = self._limit_for(scope.get("path", ""))
        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        declared = headers.get(b"content-length")
        if declared is not None:
            if not declared.isdigit():
                await self._reject(
                    scope, send, 400, "bad_request", "Invalid Content-Length header."
                )
                return
            if int(declared) > limit:
                await self._reject(
                    scope, send, 413, "payload_too_large", "Request body is too large."
                )
                return
            await self.app(scope, receive, send)  # the server enforces Content-Length
            return
        if b"transfer-encoding" not in headers:
            await self.app(scope, receive, send)
            return

        chunks: list[bytes] = []
        total = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body = message.get("body", b"")
            total += len(body)
            if total > limit:
                await self._reject(
                    scope, send, 413, "payload_too_large", "Request body is too large."
                )
                return
            chunks.append(body)
            if not message.get("more_body", False):
                break

        replay: list[Message] = [
            {"type": "http.request", "body": b"".join(chunks), "more_body": False}
        ]

        async def replay_receive() -> Message:
            if replay:
                return replay.pop()
            return await receive()

        await self.app(scope, replay_receive, send)

    @staticmethod
    async def _reject(scope: Scope, send: Send, status: int, code: str, message: str) -> None:
        request_id = (scope.get("state") or {}).get("request_id")
        payload = json.dumps(
            {"error": {"code": code, "message": message, "request_id": request_id}}
        ).encode()
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(payload)).encode()),
                    (b"connection", b"close"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": payload})
