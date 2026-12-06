"""Importer framework: the common record schema, safe loaders and text hygiene.

Every parser turns an uploaded file into a `ParseResult` of normalised asset
and finding records. Parsers never touch the database; `vulniq.ingest` does.

Uploaded files are untrusted (they are produced by tools pointed at systems
under test), so the loaders here are the security boundary:

* XML goes through defusedxml: entity declarations (billion laughs) and
  external references (XXE) are refused. Internal DTDs that only declare
  elements, as Burp's export does, are allowed.
* YAML is loaded safely and without aliases, so "alias bombs" cannot expand.
* JSON rejects NaN/Infinity and over-deep nesting.
* Text must be UTF-8 (or UTF-16 with a BOM); binary content is refused.
* Every string that reaches the database is cleaned: NUL and other control
  characters removed, lone surrogates replaced, lengths capped.
"""

from __future__ import annotations

import codecs
import hashlib
import html
import io
import json
import math
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from html.parser import HTMLParser
from typing import Any, BinaryIO
from xml.etree.ElementTree import Element, ParseError

import yaml
from defusedxml import ElementTree as DET
from defusedxml.common import DefusedXmlException

from app.models.enums import (
    AssetRelationshipType,
    AssetType,
    EvidenceType,
    FindingSource,
    FindingStatus,
    Severity,
)

MAX_EVIDENCE_CHARS = 100_000  # per evidence item; longer content is truncated
MAX_EVIDENCE_PER_FINDING = 6
MAX_RAW_STRING = 4_000
MAX_RAW_JSON = 32_000
MAX_ISSUES_KEPT = 200  # errors/warnings listed in the import report (all are counted)

# Column limits of the vulnerabilities/assets tables.
LIMITS = {
    "title": 512,
    "category": 200,
    "endpoint": 2048,
    "parameter": 512,
    "owasp_category": 128,
    "scanner_ref": 256,
    "asset_name": 512,
    "evidence_title": 300,
    "reference": 2048,
    "long": 50_000,
}


class ImportFormatError(ValueError):
    """The file cannot be imported at all: wrong format, unsafe or malformed.

    The message is shown to the user, so it must say what to do."""


# ------------------------------------------------------------------ records
@dataclass
class AssetRecord:
    name: str
    asset_type: AssetType
    url: str | None = None
    ip_address: str | None = None
    technology: list[str] = field(default_factory=list)
    description: str | None = None


@dataclass
class EvidenceRecord:
    evidence_type: EvidenceType
    title: str
    content: str


@dataclass
class FindingRecord:
    record: int  # 1-based position in the file, for error messages
    title: str
    severity: Severity | None  # None only when a CVSS score/vector can supply it
    asset: str | None = None  # key into ParseResult.assets
    category: str | None = None
    endpoint: str | None = None
    http_method: str | None = None
    parameter: str | None = None
    cvss_version: str | None = None
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cwe: str | None = None
    owasp_category: str | None = None
    description: str | None = None
    reproduction_steps: str | None = None
    business_impact: str | None = None
    remediation: str | None = None
    references: list[str] = field(default_factory=list)
    status: FindingStatus = FindingStatus.OPEN
    first_seen_at: datetime | None = None
    scanner_ref: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)
    evidence: list[EvidenceRecord] = field(default_factory=list)


@dataclass
class Issue:
    record: int | None
    message: str


@dataclass
class ParseResult:
    scanner: FindingSource
    assets: dict[str, AssetRecord] = field(default_factory=dict)
    findings: list[FindingRecord] = field(default_factory=list)
    relationships: list[tuple[str, str, AssetRelationshipType]] = field(default_factory=list)
    records: int = 0  # records read from the file (findings, hosts or paths)
    errors: list[Issue] = field(default_factory=list)  # records that were skipped
    warnings: list[Issue] = field(default_factory=list)  # imported, with a caveat

    def add_asset(self, asset: AssetRecord) -> str:
        """Add (or merge into) an asset; returns its key for findings to reference."""
        key = "|".join(
            [asset.asset_type.value, asset.name.lower(), asset.url or "", asset.ip_address or ""]
        )
        existing = self.assets.get(key)
        if existing is None:
            self.assets[key] = asset
        else:
            for t in asset.technology:
                if t not in existing.technology:
                    existing.technology.append(t)
            existing.description = existing.description or asset.description
        return key

    def error(self, record: int | None, message: str) -> None:
        self.errors.append(Issue(record, message))

    def warn(self, record: int | None, message: str) -> None:
        self.warnings.append(Issue(record, message))


# ------------------------------------------------------------ text hygiene
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_ANY_BREAK = re.compile(r"[\x00-\x1f\x7f]+")


def _valid_unicode(s: str) -> str:
    # Lone surrogates (possible in JSON "\ud800") cannot be stored as UTF-8.
    return s.encode("utf-8", "replace").decode("utf-8")


def clean_line(value: Any, limit: int) -> str | None:
    """One line of text: no control characters, collapsed spaces, capped."""
    if value is None:
        return None
    s = " ".join(_ANY_BREAK.sub(" ", _valid_unicode(str(value))).split())
    return s[:limit] or None


def clean_text(value: Any, limit: int = LIMITS["long"]) -> str | None:
    """Multi-line text: tabs and newlines kept, other control characters removed."""
    if value is None:
        return None
    s = _valid_unicode(str(value)).replace("\r\n", "\n").replace("\r", "\n")
    s = _CONTROL.sub("", s).strip()
    if len(s) > limit:
        s = s[: limit - 40].rstrip() + "\n… [truncated on import]"
    return s or None


class _HtmlText(HTMLParser):
    BLOCK = {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "pre", "ul", "ol"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in self.BLOCK:
            self.parts.append("\n")
        if tag == "li":
            self.parts.append("- ")
        if tag == "a":
            href = dict(attrs).get("href")
            if href:
                self.links.append(href.strip())

    def handle_endtag(self, tag: str) -> None:
        if tag in self.BLOCK:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        self.parts.append(data)


def html_to_text(value: str | None) -> tuple[str | None, list[str]]:
    """Scanner HTML (Burp descriptions) → plain text plus the links it contains.

    Nothing is rendered as HTML anywhere in VULNEX; this only keeps the text
    readable."""
    if not value:
        return None, []
    p = _HtmlText()
    try:
        p.feed(value)
        p.close()
    except Exception:  # noqa: BLE001 — malformed HTML: fall back to the escaped text
        return clean_text(html.unescape(re.sub(r"<[^>]+>", " ", value))), []
    text = "".join(p.parts)
    text = re.sub(r"[ \t]+\n", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    text = re.sub(r"\n\n(?=- )", "\n", text)  # list items on consecutive lines
    return clean_text(text), p.links


def http_links(links: list[str]) -> list[str]:
    return [lk for lk in links if lk.lower().startswith(("http://", "https://"))]


# ---------------------------------------------------------- import source
# Formats that must be read as one document (Burp REST JSON, a Nuclei JSON
# array, OpenAPI) are held in memory whole; everything else is streamed.
DOCUMENT_MAX_BYTES_DEFAULT = 300_000_000
_CHUNK = 1 << 20


class ImportSource:
    """The uploaded file, read from disk as a stream.

    Large exports (a Burp Suite XML with request/response evidence is often
    hundreds of MB) are never loaded into memory whole: XML is parsed element
    by element, JSON Lines and CSV line by line. `data=` wraps bytes (tests,
    small files)."""

    def __init__(self, fileobj: BinaryIO | None = None, *, data: bytes | None = None) -> None:
        if data is not None:
            fileobj = io.BytesIO(data)
        if fileobj is None:
            raise ValueError("ImportSource needs a file or data")
        self._f = fileobj
        self._f.seek(0, io.SEEK_END)
        self.size = self._f.tell()
        self._f.seek(0)

    def open(self) -> BinaryIO:
        self._f.seek(0)
        return self._f

    def head(self, n: int = 65_536) -> bytes:
        f = self.open()
        chunk = f.read(n)
        f.seek(0)
        return chunk

    def sha256(self) -> str:
        digest = hashlib.sha256()
        f = self.open()
        while chunk := f.read(_CHUNK):
            digest.update(chunk)
        f.seek(0)
        return digest.hexdigest()

    def read_document(self, label: str) -> bytes:
        """The whole file, for formats that can only be parsed as one document."""
        from app.core.config import get_settings

        cap = get_settings().import_max_document_bytes
        if cap and self.size > cap:
            raise ImportFormatError(
                f"This {label} file is {self.size // 1_000_000} MB; files in this format are "
                f"read as one document and can be at most {cap // 1_000_000} MB "
                "(IMPORT_MAX_DOCUMENT_BYTES). Export a format that is read in parts instead "
                "(Burp Suite XML, Nuclei JSON Lines), or split the file."
            )
        return self.open().read()


def as_source(data: bytes | ImportSource) -> ImportSource:
    return data if isinstance(data, ImportSource) else ImportSource(data=data)


def iter_text_lines(src: ImportSource, label: str) -> Iterator[str]:
    """Lines of a UTF-8 (BOM optional) or BOM-marked UTF-16 file, decoded as
    they are read; anything else is refused, as by decode_text."""
    utf16 = src.head(2) in (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)
    wrapper = io.TextIOWrapper(
        src.open(), encoding="utf-16" if utf16 else "utf-8-sig", errors="strict", newline=""
    )
    try:
        for line in wrapper:
            if not utf16 and "\x00" in line:
                raise ImportFormatError(f"This is not a {label} file: it contains binary data.")
            yield line
    except UnicodeDecodeError as exc:
        if utf16:
            raise ImportFormatError(f"This {label} file is not valid UTF-16 text.") from exc
        raise ImportFormatError(
            f"This {label} file is not UTF-8 text. "
            "Export it again as UTF-8, or save it as 'CSV UTF-8' for spreadsheets."
        ) from exc
    finally:
        wrapper.detach()  # leave the upload open for the caller


class XmlStream:
    """An XML document read element by element (defusedxml iterparse).

    `root` is the document element with its attributes; `items(tag)` yields
    each complete child element with that tag and then drops it, so memory
    stays at one element however large the file. Entity declarations, external
    references and excessive nesting are refused, as by load_xml."""

    MAX_DEPTH = 200

    def __init__(self, src: ImportSource, roots: tuple[str, ...], label: str) -> None:
        if not _strip_bom(src.head(4096)).lstrip().startswith(b"<"):
            raise ImportFormatError(f"This is not a {label} file: it is not XML.")
        self._label = label
        self._depth = 0
        self._events = self._guarded(
            DET.iterparse(
                src.open(),
                events=("start", "end"),
                forbid_dtd=False,
                forbid_entities=True,
                forbid_external=True,
            )
        )
        root: Element | None = None
        for _event, el in self._events:
            root = el
            break
        if root is None:
            raise ImportFormatError("The XML is malformed (empty document).")
        if root.tag not in roots:
            expected = " or ".join(f"<{r}>" for r in roots)
            raise ImportFormatError(
                f"This is not a {label} file: the root element is <{root.tag}>, "
                f"expected {expected}."
            )
        self.root = root

    def _guarded(self, events: Iterator[tuple[str, Element]]) -> Iterator[tuple[str, Element]]:
        try:
            for event, el in events:
                if event == "start":
                    self._depth += 1
                    if self._depth > self.MAX_DEPTH:
                        raise ImportFormatError(f"The {self._label} XML is nested too deeply.")
                else:
                    self._depth -= 1
                yield event, el
        except DefusedXmlException as exc:
            raise ImportFormatError(
                "The XML declares entities or external references, which are refused to "
                "prevent XXE and entity-expansion attacks. Upload the report as exported "
                "by the scanner."
            ) from exc
        except ParseError as exc:
            raise ImportFormatError(f"The XML is malformed ({exc}).") from exc

    def items(self, tag: str) -> Iterator[Element]:
        for event, el in self._events:
            if event != "end" or self._depth != 1:
                continue
            # A direct child of the root is complete: hand it over, then drop it.
            if el.tag == tag:
                yield el
            self.root.remove(el)


# ---------------------------------------------------------------- loaders
def _strip_bom(data: bytes) -> bytes:
    return data[3:] if data.startswith(codecs.BOM_UTF8) else data


def decode_text(data: bytes, label: str) -> str:
    """UTF-8 (BOM optional) or UTF-16 with a BOM; anything else is refused."""
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        try:
            return data.decode("utf-16")
        except UnicodeDecodeError as exc:
            raise ImportFormatError(f"This {label} file is not valid UTF-16 text.") from exc
    data = _strip_bom(data)
    if b"\x00" in data:
        raise ImportFormatError(f"This is not a {label} file: it contains binary data.")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ImportFormatError(
            f"This {label} file is not UTF-8 text (byte {exc.start}). "
            "Export it again as UTF-8, or save it as 'CSV UTF-8' for spreadsheets."
        ) from exc


def load_xml(data: bytes, roots: tuple[str, ...], label: str) -> Element:
    body = _strip_bom(data).lstrip()
    if not body.startswith(b"<"):
        raise ImportFormatError(f"This is not a {label} file: it is not XML.")
    try:
        root = DET.fromstring(body, forbid_dtd=False, forbid_entities=True, forbid_external=True)
    except DefusedXmlException as exc:
        raise ImportFormatError(
            "The XML declares entities or external references, which are refused to "
            "prevent XXE and entity-expansion attacks. Upload the report as exported "
            "by the scanner."
        ) from exc
    except ParseError as exc:
        raise ImportFormatError(f"The XML is malformed ({exc}).") from exc
    if root.tag not in roots:
        expected = " or ".join(f"<{r}>" for r in roots)
        raise ImportFormatError(
            f"This is not a {label} file: the root element is <{root.tag}>, expected {expected}."
        )
    return root


def _no_constants(name: str) -> Any:
    raise ImportFormatError(f"The JSON contains {name}, which is not valid JSON.")


def load_json(text: str, label: str) -> Any:
    try:
        return json.loads(text, parse_constant=_no_constants)
    except RecursionError as exc:
        raise ImportFormatError(f"The {label} JSON is nested too deeply.") from exc
    except json.JSONDecodeError as exc:
        raise ImportFormatError(
            f"The {label} JSON is malformed at line {exc.lineno}, column {exc.colno}: {exc.msg}."
        ) from exc


class _NoAliasLoader(yaml.SafeLoader):
    """Safe YAML without aliases: `*ref` expansion is how YAML bombs work."""

    def compose_node(self, parent: Any, index: Any) -> Any:  # type: ignore[override]
        if self.check_event(yaml.AliasEvent):
            raise ImportFormatError(
                "The YAML uses aliases (*name), which are refused to prevent "
                "expansion attacks. Export the specification without anchors."
            )
        return super().compose_node(parent, index)


def load_yaml(text: str, label: str) -> Any:
    try:
        return yaml.load(text, Loader=_NoAliasLoader)  # noqa: S506 — SafeLoader subclass
    except ImportFormatError:
        raise
    except RecursionError as exc:
        raise ImportFormatError(f"The {label} YAML is nested too deeply.") from exc
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        raise ImportFormatError(f"The {label} YAML is malformed{where}.") from exc


# ------------------------------------------------------------------ helpers
def safe_raw(obj: Any) -> dict[str, Any]:
    """The scanner's own record, kept as evidence of what was imported.

    Strings are cleaned and capped; the whole record is capped so one huge
    record cannot bloat the database. Non-finite floats become strings
    (PostgreSQL JSONB rejects them)."""

    def walk(o: Any, cap: int, depth: int = 0) -> Any:
        if depth > 20:
            return "[nested too deeply]"
        if isinstance(o, str):
            s = _valid_unicode(o).replace("\x00", "")
            return s if len(s) <= cap else s[:cap] + "…[truncated]"
        if isinstance(o, bool) or o is None or isinstance(o, int):
            return o
        if isinstance(o, float):
            return o if math.isfinite(o) else str(o)
        if isinstance(o, datetime):
            return o.isoformat()
        if isinstance(o, dict):
            return {str(k)[:200]: walk(v, cap, depth + 1) for k, v in list(o.items())[:200]}
        if isinstance(o, (list, tuple)):
            return [walk(v, cap, depth + 1) for v in list(o)[:200]]
        return walk(str(o), cap, depth + 1)

    for cap in (MAX_RAW_STRING, 500, 100):
        out = walk(obj if isinstance(obj, dict) else {"value": obj}, cap)
        if len(json.dumps(out)) <= MAX_RAW_JSON:
            return out
    return (
        {"_truncated": True, "keys": sorted(str(k) for k in obj)[:50]}
        if isinstance(obj, dict)
        else {"_truncated": True}
    )


def evidence(kind: EvidenceType, title: str, content: Any) -> EvidenceRecord | None:
    text = clean_text(content, MAX_EVIDENCE_CHARS)
    if not text:
        return None
    return EvidenceRecord(kind, clean_line(title, LIMITS["evidence_title"]) or kind.value, text)


def parse_iso(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    v = value.strip().replace("Z", "+00:00")
    # Go/Nuclei timestamps carry nanoseconds; Python accepts up to microseconds.
    v = re.sub(r"(\.\d{6})\d+", r"\1", v)
    try:
        dt = datetime.fromisoformat(v)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def parse_epoch(value: Any) -> datetime | None:
    try:
        return datetime.fromtimestamp(int(str(value).strip()), tz=UTC)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
CWE_RE = re.compile(r"\bCWE-(\d{1,5})\b", re.IGNORECASE)


def first_cwe(*texts: str | None) -> str | None:
    for t in texts:
        if t:
            m = CWE_RE.search(t)
            if m:
                return f"CWE-{int(m.group(1))}"
    return None


def dedupe(items: list[str], limit: int = 25) -> list[str]:
    out: list[str] = []
    for i in items:
        s = clean_line(i, LIMITS["reference"])
        if s and s not in out:
            out.append(s)
    return out[:limit]
