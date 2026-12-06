"""What may be uploaded as evidence, decided from the bytes (Phase 9).

The browser's content type is never trusted. A file is accepted only when its
signature is one VULNEX knows **and** its extension agrees with it:

* PNG, JPEG, GIF, WebP images (magic bytes; .png .jpg .jpeg .gif .webp):
  previewed as the image type.
* PDF (`%PDF-`; .pdf): download only.
* Text, UTF-8 (BOM optional) or UTF-16 with a BOM and no NUL (.txt .log .http
  .req .res .json .xml .har .md .csv .yaml .yml): kept as text, masked on read.

Everything else is refused: SVG and HTML (they can carry script), archives,
office files, executables. Text is kept as text so credential-like values can
be masked on every read. Images are not decoded on the server; their header
dimensions (PNG, GIF, JPEG, WebP) are checked to refuse decompression bombs
aimed at browsers.
"""

from __future__ import annotations

import hashlib
import re
import struct
import unicodedata
from dataclasses import dataclass

from app.models.enums import EvidenceType

IMAGE_EXT = {
    "image/png": (".png",),
    "image/jpeg": (".jpg", ".jpeg"),
    "image/gif": (".gif",),
    "image/webp": (".webp",),
}
TEXT_EXT = (
    ".txt", ".log", ".http", ".req", ".res", ".json", ".xml", ".har", ".md", ".csv",
    ".yaml", ".yml",
)  # fmt: skip
PDF_EXT = (".pdf",)
ALLOWED_EXTENSIONS = sorted(
    {e for v in IMAGE_EXT.values() for e in v} | set(TEXT_EXT) | set(PDF_EXT)
)
KIND_EXTENSIONS: dict[str, list[str]] = {
    "image": sorted(e for v in IMAGE_EXT.values() for e in v),
    "pdf": list(PDF_EXT),
    "text": sorted(TEXT_EXT),
}
MAX_SIDE = 65_535  # JPEG's maximum side; full-page screenshots run tall
MAX_PIXELS = 100_000_000

# Which kinds each evidence type may hold.
TYPE_KINDS: dict[EvidenceType, tuple[str, ...]] = {
    EvidenceType.SCREENSHOT: ("image",),
    EvidenceType.DOCUMENT: ("pdf", "image", "text"),
    EvidenceType.HTTP_REQUEST: ("text",),
    EvidenceType.HTTP_RESPONSE: ("text",),
    EvidenceType.NOTE: ("text",),
    EvidenceType.LOG: ("text",),
    EvidenceType.SCANNER_OUTPUT: ("text",),
    EvidenceType.REPRODUCTION_STEPS: ("text",),
}
KIND_LABEL = {"image": "an image", "pdf": "a PDF", "text": "text"}


class EvidenceFileError(ValueError):
    pass


@dataclass(frozen=True)
class Detected:
    kind: str  # image | pdf | text
    mime: str
    text: str | None
    sha256: str
    size: int


def safe_filename(name: str | None) -> str | None:
    """The last path segment, without control characters, at most 255 characters
    (extension kept). Stored as metadata only; never used as a path."""
    if not name:
        return None
    base = re.split(r"[\\/]", name)[-1]
    base = "".join(ch for ch in base if unicodedata.category(ch)[0] != "C").strip().strip(".")
    if not base:
        return None
    if len(base) > 255:
        stem, dot, ext = base.rpartition(".")
        base = (stem[: 255 - len(ext) - 1] + "." + ext) if dot and len(ext) <= 16 else base[:255]
    return base


def _extension(name: str | None) -> str:
    if not name or "." not in name:
        return ""
    return "." + name.rsplit(".", 1)[1].lower()


def _image_type(data: bytes) -> str | None:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


def _dimensions(mime: str, data: bytes) -> tuple[int, int] | None:
    """Width and height from the header, without decoding the image."""
    try:
        if mime == "image/png" and data[12:16] == b"IHDR":
            return struct.unpack(">II", data[16:24])
        if mime == "image/gif":
            return struct.unpack("<HH", data[6:10])
        if mime == "image/webp":
            chunk = data[12:16]
            if chunk == b"VP8X" and len(data) >= 30:  # extended: 24-bit width-1, height-1
                w = int.from_bytes(data[24:27], "little") + 1
                h = int.from_bytes(data[27:30], "little") + 1
                return w, h
            if (
                chunk == b"VP8L" and len(data) >= 25
            ):  # lossless: 14-bit width-1, height-1 after a 0x2F signature
                bits = int.from_bytes(data[21:25], "little")
                return (bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1
            if (
                chunk == b"VP8 " and len(data) >= 30
            ):  # lossy: 14-bit sizes after the frame tag and start code
                w, h = struct.unpack("<HH", data[26:30])
                return w & 0x3FFF, h & 0x3FFF
        if mime == "image/jpeg":
            i = 2
            while i + 9 < len(data):
                if data[i] != 0xFF:
                    i += 1
                    continue
                marker = data[i + 1]
                if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
                    i += 2
                    continue
                length = struct.unpack(">H", data[i + 2 : i + 4])[0]
                if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
                    h, w = struct.unpack(">HH", data[i + 5 : i + 9])
                    return w, h
                i += 2 + length
    except struct.error:
        return None
    return None


def decode_text(data: bytes) -> str:
    """UTF-8 (BOM optional) or UTF-16 with a BOM; anything else is refused."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            text = data.decode("utf-16")
        except UnicodeDecodeError as exc:
            raise EvidenceFileError("The file is not valid UTF-16 text.") from exc
    else:
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise EvidenceFileError(
                "The file is not text (UTF-8 or UTF-16), and not a supported image or PDF."
            ) from exc
    if "\x00" in text:
        raise EvidenceFileError("The file contains binary data (NUL characters); it isn't text.")
    return text


def detect(data: bytes, filename: str | None, *, max_text_chars: int) -> Detected:
    if not data:
        raise EvidenceFileError("The file is empty.")
    ext = _extension(filename)
    if ext not in ALLOWED_EXTENSIONS:
        raise EvidenceFileError(
            f"Files ending in {ext or '(no extension)'} can't be uploaded. Allowed: "
            + ", ".join(ALLOWED_EXTENSIONS)
            + "."
        )
    digest = hashlib.sha256(data).hexdigest()
    image = _image_type(data)
    if image:
        if ext not in IMAGE_EXT[image]:
            raise EvidenceFileError(
                f"The file is {image.split('/')[1].upper()} but is named {ext}."
            )
        dims = _dimensions(image, data)
        if dims and (max(dims) > MAX_SIDE or dims[0] * dims[1] > MAX_PIXELS):
            raise EvidenceFileError(f"The image is too large ({dims[0]} × {dims[1]} pixels).")
        return Detected("image", image, None, digest, len(data))
    if data.startswith(b"%PDF-"):
        if ext not in PDF_EXT:
            raise EvidenceFileError(f"The file is a PDF but is named {ext}.")
        return Detected("pdf", "application/pdf", None, digest, len(data))
    if ext in PDF_EXT or ext in {e for v in IMAGE_EXT.values() for e in v}:
        raise EvidenceFileError(f"The file is named {ext} but its content is not that format.")
    text = decode_text(data)
    if len(text) > max_text_chars:
        raise EvidenceFileError(
            f"The text is {len(text):,} characters; at most {max_text_chars:,} can be stored."
        )
    return Detected("text", "text/plain", text, digest, len(data))


def check_kind(evidence_type: EvidenceType, kind: str) -> None:
    allowed = TYPE_KINDS[evidence_type]
    if kind not in allowed:
        need = " or ".join(KIND_LABEL[k] for k in allowed)
        raise EvidenceFileError(
            f"{evidence_type.value.replace('_', ' ').capitalize()} evidence must be {need}."
        )
