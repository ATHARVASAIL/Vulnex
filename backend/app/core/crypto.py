"""Encryption of secrets at rest (Phase 12).

Only secrets VULNEX must be able to read back are encrypted (two-step sign-in
seeds); passwords, session tokens and recovery codes are hashed instead. The
key comes from DATA_ENCRYPTION_KEY and never from the database, so a copy of
the database alone doesn't reveal the seeds. Fernet = AES-128-CBC + HMAC-SHA256
with a timestamp, from the `cryptography` library.

Rotation: set DATA_ENCRYPTION_KEY to the new key and DATA_ENCRYPTION_OLD_KEYS
to the previous ones (comma-separated); values encrypted with any of them are
read, and `python -m app.cli rotate-key` re-encrypts everything with the new one.
"""

from __future__ import annotations

import base64
import binascii

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

from app.core.config import get_settings


class EncryptionUnavailable(RuntimeError):
    """No DATA_ENCRYPTION_KEY is configured."""


class DecryptionFailed(RuntimeError):
    """The value wasn't encrypted with any configured key."""


def valid_key(key: str) -> bool:
    try:
        return len(base64.urlsafe_b64decode(key.encode())) == 32
    except (binascii.Error, ValueError):
        return False


def generate_key() -> str:
    return Fernet.generate_key().decode()


def _fernet() -> MultiFernet:
    s = get_settings()
    key = s.data_encryption_key.get_secret_value() if s.data_encryption_key else ""
    if not key:
        raise EncryptionUnavailable("DATA_ENCRYPTION_KEY is not set.")
    old = old_keys(s.data_encryption_old_keys)
    bad = [i for i, k in enumerate([key, *old]) if not valid_key(k)]
    if bad:
        # A malformed key would otherwise surface as a 500 at sign-in.
        raise EncryptionUnavailable(
            "DATA_ENCRYPTION_KEY or DATA_ENCRYPTION_OLD_KEYS holds an invalid key."
        )
    return MultiFernet([Fernet(k.encode()) for k in [key, *old]])


def old_keys(value: str | None) -> list[str]:
    return [k.strip() for k in (value or "").split(",") if k.strip()]


def available() -> bool:
    s = get_settings()
    key = s.data_encryption_key.get_secret_value() if s.data_encryption_key else ""
    return (
        bool(key)
        and valid_key(key)
        and all(valid_key(k) for k in old_keys(s.data_encryption_old_keys))
    )


def encrypt(plaintext: str) -> str:
    return _fernet().encrypt(plaintext.encode()).decode()


def decrypt(token: str) -> str:
    try:
        return _fernet().decrypt(token.encode()).decode()
    except InvalidToken as exc:
        raise DecryptionFailed("Encrypted value can't be read with the configured keys.") from exc


def rotate(token: str) -> str:
    """Re-encrypt with the current key (reads values made with an old key)."""
    try:
        return _fernet().rotate(token.encode()).decode()
    except InvalidToken as exc:
        raise DecryptionFailed("Encrypted value can't be read with the configured keys.") from exc
