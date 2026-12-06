"""Local file storage for evidence (Phase 9).

* Files are stored under a random key (`ab/<32 hex>`), never under a name taken
  from the upload, so a crafted filename can't choose a path.
* Every key is checked against its strict format and the resolved path must stay
  inside the storage root (defence in depth against path traversal).
* Writes go to a temporary file in the same directory and are renamed into place,
  so a reader never sees half a file; files are created with owner-only access.
* Deleting a file that is already gone is not an error.

The interface (`put`, `read`, `delete`, `exists`) is small so an object store
can replace it later.
"""

from __future__ import annotations

import os
import re
import secrets
import tempfile
from pathlib import Path

from app.core.config import get_settings

_KEY = re.compile(r"^[0-9a-f]{2}/[0-9a-f]{32}$")


class StorageError(Exception):
    pass


class LocalStorage:
    def __init__(self, root: str | os.PathLike[str]) -> None:
        self.root = Path(root).resolve()

    def _path(self, key: str) -> Path:
        if not isinstance(key, str) or not _KEY.match(key):
            raise StorageError("Invalid storage key.")
        path = (self.root / key).resolve()
        if self.root not in path.parents:
            raise StorageError("Storage key outside the storage root.")
        return path

    def put(self, data: bytes) -> str:
        token = secrets.token_hex(16)
        key = f"{token[:2]}/{token}"
        path = self._path(key)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".upload-")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
        return key

    def read(self, key: str) -> bytes:
        try:
            return self._path(key).read_bytes()
        except FileNotFoundError as exc:
            raise StorageError("The stored file is missing.") from exc

    def head(self, key: str, size: int) -> bytes:
        """The first `size` bytes (enough to read an image header)."""
        try:
            with self._path(key).open("rb") as fh:
                return fh.read(size)
        except FileNotFoundError as exc:
            raise StorageError("The stored file is missing.") from exc

    def exists(self, key: str) -> bool:
        return self._path(key).is_file()

    def delete(self, key: str) -> None:
        self._path(key).unlink(missing_ok=True)

    def keys(self):
        """Every stored key (for the orphan clean-up command)."""
        for key, _ in self.entries():
            yield key

    def entries(self):
        """(key, modification time) of every stored file."""
        for key, path in self._walk():
            if _KEY.match(key):
                yield key, path.stat().st_mtime

    def stale_temporaries(self, older_than: float) -> list[Path]:
        """Temporary files of writes that never finished (a crash mid-upload)."""
        return [
            path
            for key, path in self._walk()
            if key.split("/", 1)[1].startswith(".upload-") and path.stat().st_mtime < older_than
        ]

    def _walk(self):
        if not self.root.is_dir():
            return
        for sub in sorted(self.root.iterdir()):
            if sub.is_dir() and re.fullmatch(r"[0-9a-f]{2}", sub.name):
                for f in sorted(sub.iterdir()):
                    if f.is_file():
                        yield f"{sub.name}/{f.name}", f


def get_storage() -> LocalStorage:
    return LocalStorage(get_settings().evidence_storage_dir)
