"""AI provider seam (ported from Kompromap, extended for structured output).

Rules this module enforces:

* **Only this module imports a vendor SDK.** The rest of VULNEX talks to
  `AIProvider`.
* **Providers never raise.** Every call returns an `AIResult` with either
  structured data or a failure category. An AI feature failing degrades the
  product; it never breaks it.
* **The API key stays server-side.** It is read from settings here, passed
  to the SDK and never put into a result, a log line or a response.
* **Structured output.** The model answers through one forced tool call
  whose input schema is the analysis schema, so the reply is JSON by
  construction; `services/ai/validate.py` still checks every field.
"""

from __future__ import annotations

import json
import logging
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

logger = logging.getLogger(__name__)


class AIFailure(StrEnum):
    NOT_CONFIGURED = "not_configured"
    AUTH = "auth"  # the key was rejected
    TIMEOUT = "timeout"
    RATE_LIMITED = "rate_limited"
    UNAVAILABLE = "unavailable"  # connection failed, overloaded, 5xx
    REQUEST_REJECTED = "request_rejected"  # 400/404/413: e.g. unknown model
    TRUNCATED = "truncated"  # stopped at max_tokens: the answer is incomplete
    REFUSED = "refused"
    EMPTY_RESPONSE = "empty_response"
    # Set by VULNEX itself, not the provider:
    INTERRUPTED = "interrupted"  # the server stopped while the call was in progress
    INTERNAL = "internal_error"  # VULNEX failed while storing the answer


FAILURE_MESSAGES: dict[AIFailure, str] = {
    AIFailure.NOT_CONFIGURED: (
        "No AI provider is configured. An administrator can set ANTHROPIC_API_KEY on the "
        "server; everything else in VULNEX works without it."
    ),
    AIFailure.AUTH: "The AI provider rejected the server's API key.",
    AIFailure.TIMEOUT: "The AI provider did not answer in time. Try again.",
    AIFailure.RATE_LIMITED: "The AI provider is rate limiting requests. Try again shortly.",
    AIFailure.UNAVAILABLE: "The AI provider could not be reached or is overloaded. Try again.",
    AIFailure.REQUEST_REJECTED: (
        "The AI provider rejected the request (check the configured model name)."
    ),
    AIFailure.TRUNCATED: (
        "The analysis was cut off at the output token limit and was discarded. "
        "Try a smaller selection, or raise AI_MAX_OUTPUT_TOKENS."
    ),
    AIFailure.REFUSED: "The AI model declined to answer this request.",
    AIFailure.EMPTY_RESPONSE: "The AI provider returned nothing usable.",
    AIFailure.INTERRUPTED: (
        "The analysis did not finish: the server stopped while waiting for the AI provider. "
        "The tokens reserved for it still count towards today's budget."
    ),
    AIFailure.INTERNAL: "VULNEX could not process the AI's answer. Try again.",
}


@dataclass(frozen=True)
class AIResult:
    data: dict[str, Any] | None = None
    failure: AIFailure | None = None
    model: str | None = None
    input_tokens: int = 0
    output_tokens: int = 0
    stop_reason: str | None = None

    @property
    def ok(self) -> bool:
        return self.data is not None and self.failure is None

    @property
    def failure_message(self) -> str:
        return FAILURE_MESSAGES.get(self.failure or AIFailure.EMPTY_RESPONSE, "AI is unavailable.")


class AIProvider(ABC):
    name: str = "abstract"
    model: str = ""

    @property
    def is_configured(self) -> bool:
        return True

    @abstractmethod
    def complete(
        self, system: str, user: str, *, tool: dict[str, Any], max_tokens: int
    ) -> AIResult:
        """Never raises."""


class NullProvider(AIProvider):
    """No key configured: same code path as a failed call, which is tested."""

    name = "none"

    @property
    def is_configured(self) -> bool:
        return False

    def complete(
        self, system: str, user: str, *, tool: dict[str, Any], max_tokens: int
    ) -> AIResult:
        return AIResult(failure=AIFailure.NOT_CONFIGURED)


_JSON_BLOCK = re.compile(r"\{.*\}", re.DOTALL)


def _json_from_text(text: str) -> dict[str, Any] | None:
    """Fallback when a model answers in text: the first JSON object in it."""
    m = _JSON_BLOCK.search(text)
    if not m:
        return None
    try:
        value = json.loads(m.group(0))
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


class AnthropicProvider(AIProvider):
    name = "anthropic"

    def __init__(
        self,
        api_key: str,
        model: str,
        *,
        base_url: str | None = None,
        timeout: float = 60.0,
        max_retries: int = 1,
        http_client: Any = None,  # tests inject an httpx client with a mock transport
    ) -> None:
        self._api_key = api_key
        self.model = model
        self._base_url = base_url
        self._timeout = timeout
        self._max_retries = max_retries
        self._http_client = http_client

    def __repr__(self) -> str:  # never show the key
        return f"AnthropicProvider(model={self.model!r})"

    def complete(
        self, system: str, user: str, *, tool: dict[str, Any], max_tokens: int
    ) -> AIResult:
        try:
            import anthropic
        except ImportError:  # pragma: no cover - the SDK is a runtime requirement
            logger.warning("anthropic SDK not installed; AI features disabled")
            return AIResult(failure=AIFailure.NOT_CONFIGURED)
        try:
            kwargs: dict[str, Any] = dict(
                api_key=self._api_key, timeout=self._timeout, max_retries=self._max_retries
            )
            if self._base_url:
                kwargs["base_url"] = self._base_url
            if self._http_client is not None:
                kwargs["http_client"] = self._http_client
            client = anthropic.Anthropic(**kwargs)
            response = client.messages.create(
                model=self.model,
                max_tokens=max_tokens,
                system=system,
                messages=[{"role": "user", "content": user}],
                tools=[tool],
                tool_choice={"type": "tool", "name": tool["name"]},
            )
        except Exception as exc:  # noqa: BLE001 — providers never raise
            failure = _classify(exc)
            # Server-side detail only; the analyst sees the category's message.
            logger.warning("AI provider call failed (%s): %s", failure.value, type(exc).__name__)
            return AIResult(failure=failure, model=self.model)

        usage = getattr(response, "usage", None)
        tokens_in = int(getattr(usage, "input_tokens", 0) or 0)
        tokens_out = int(getattr(usage, "output_tokens", 0) or 0)
        stop = getattr(response, "stop_reason", None)
        base = dict(
            model=getattr(response, "model", None) or self.model,
            input_tokens=tokens_in,
            output_tokens=tokens_out,
            stop_reason=stop,
        )
        if stop == "max_tokens":
            return AIResult(failure=AIFailure.TRUNCATED, **base)
        if stop == "refusal":
            return AIResult(failure=AIFailure.REFUSED, **base)
        data = None
        texts: list[str] = []
        for block in getattr(response, "content", None) or []:
            kind = getattr(block, "type", None)
            if kind == "tool_use" and getattr(block, "name", None) == tool["name"]:
                raw = getattr(block, "input", None)
                data = raw if isinstance(raw, dict) else None
                break
            if kind == "text":
                texts.append(getattr(block, "text", "") or "")
        if data is None and texts:
            data = _json_from_text("\n".join(texts))
        if not data:
            return AIResult(failure=AIFailure.EMPTY_RESPONSE, **base)
        return AIResult(data=data, **base)


def _classify(exc: Exception) -> AIFailure:
    try:
        import anthropic
    except ImportError:  # pragma: no cover
        return AIFailure.UNAVAILABLE
    if isinstance(exc, anthropic.APITimeoutError):
        return AIFailure.TIMEOUT
    if isinstance(exc, anthropic.APIConnectionError):
        return AIFailure.UNAVAILABLE
    if isinstance(exc, anthropic.RateLimitError):
        return AIFailure.RATE_LIMITED
    if isinstance(exc, (anthropic.AuthenticationError, anthropic.PermissionDeniedError)):
        return AIFailure.AUTH
    if isinstance(exc, anthropic.APIStatusError):
        status = getattr(exc, "status_code", 0) or 0
        if status >= 500:
            return AIFailure.UNAVAILABLE
        return AIFailure.REQUEST_REJECTED
    return AIFailure.UNAVAILABLE


def get_provider() -> AIProvider:
    """The configured provider; built per call so settings changes and test
    overrides take effect without reloading modules."""
    from app.core.config import get_settings

    s = get_settings()
    if s.ai_provider == "none" or s.anthropic_api_key is None:
        return NullProvider()
    key = s.anthropic_api_key.get_secret_value().strip()
    if not key:
        return NullProvider()
    return AnthropicProvider(
        api_key=key,
        model=s.anthropic_model,
        base_url=(s.anthropic_base_url or "").strip() or None,
        timeout=s.ai_timeout_seconds,
        max_retries=s.ai_max_retries,
    )
