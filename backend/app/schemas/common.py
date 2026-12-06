from __future__ import annotations

import re
from typing import Annotated, Generic, TypeVar

from pydantic import BaseModel, StringConstraints

T = TypeVar("T")

# Single-line fields: no control characters at all (they break exports,
# logs and PostgreSQL, which cannot store NUL).
SINGLE_LINE = r"^[^\x00-\x1F\x7F]*$"
# Multi-line fields: tab, newline and carriage return allowed; other control
# characters (NUL, form feed, …) are rejected — python-docx/XML exports in
# Phase 10 cannot represent them either.
MULTI_LINE = r"^[^\x00-\x08\x0B\x0C\x0E-\x1F\x7F]*$"
_SINGLE_LINE_RE = re.compile(SINGLE_LINE)
EMAIL_RE = re.compile(r"^[^@\s\x00-\x1F\x7F]+@[^@\s\x00-\x1F\x7F]+\.[^@\s\x00-\x1F\x7F]+$")

Name = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200, pattern=SINGLE_LINE)
]
OptionalName = Annotated[
    str, StringConstraints(strip_whitespace=True, max_length=200, pattern=SINGLE_LINE)
]
LongText = Annotated[str, StringConstraints(max_length=20_000, pattern=MULTI_LINE)]
Email = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True, to_lower=True, min_length=3, max_length=320, pattern=EMAIL_RE.pattern
    ),
]
# Passwords may contain anything printable; NUL is rejected so every layer
# (Argon2, logs, future SSO bridges) handles them identically.
Password = Annotated[str, StringConstraints(min_length=1, max_length=128, pattern=r"^[^\x00]*$")]


def is_single_line(value: str) -> bool:
    return bool(_SINGLE_LINE_RE.match(value))


class Page(BaseModel, Generic[T]):
    items: list[T]
    total: int
    page: int
    page_size: int
