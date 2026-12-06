"""Password hashing, password policy and token helpers.

* Argon2id (argon2-cffi defaults follow RFC 9106's low-memory profile).
* Session/CSRF tokens are 256-bit random values; only their SHA-256 is stored,
  so a database leak does not yield usable sessions.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

_hasher = PasswordHasher()

# Each Argon2 operation uses ~64 MiB. Bound how many run at once so a burst of
# sign-in requests (even with unknown emails) cannot exhaust server memory.
_HASH_SLOTS = threading.BoundedSemaphore(4)

# Pre-computed hash used to spend the same time verifying a password for an
# unknown email as for a real one (prevents user enumeration by timing).
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))

MAX_PASSWORD_LENGTH = 128


def hash_password(password: str) -> str:
    with _HASH_SLOTS:
        return _hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    try:
        with _HASH_SLOTS:
            ok = _hasher.verify(password_hash or _DUMMY_HASH, password)
        return ok and password_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)


def password_policy_errors(password: str, *, email: str, min_length: int) -> list[str]:
    """Length-based policy (NIST SP 800-63B style): no composition rules."""
    errors: list[str] = []
    if len(password) < min_length:
        errors.append(f"Password must be at least {min_length} characters.")
    if len(password) > MAX_PASSWORD_LENGTH:
        errors.append(f"Password must be at most {MAX_PASSWORD_LENGTH} characters.")
    if password.strip() != password:
        errors.append("Password must not start or end with whitespace.")
    if len(set(password)) < 4:
        errors.append("Password is too repetitive.")
    local = email.split("@", 1)[0].lower()
    if len(local) >= 4 and local in password.lower():
        errors.append("Password must not contain your email name.")
    return errors


def new_token() -> str:
    return secrets.token_urlsafe(32)


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def tokens_match(token: str | None, digest: str | None) -> bool:
    if not token or not digest:
        return False
    return hmac.compare_digest(token_digest(token), digest)
