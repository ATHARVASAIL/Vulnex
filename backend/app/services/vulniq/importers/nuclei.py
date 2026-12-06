"""Nuclei importer: JSON Lines (`-jsonl`, one result per line) or a JSON
array (`-json-export`).

* `matcher-status: false` records (emitted with `-mts` for templates that did
  **not** match) are skipped and counted, never imported as findings.
* HTTP results link to a web-application asset (the origin); DNS results to a
  domain; network/SSL results to a host with the port as endpoint.
* Severity comes from the template; `unknown` becomes informational with a
  warning. CVSS comes from `classification.cvss-metrics`/`cvss-score`.
* The request, response, curl command and extracted values are kept as
  evidence; the rest of the record is kept as the raw source.
"""

from __future__ import annotations

import codecs
import re
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlsplit

from app.models.enums import AssetType, EvidenceType, FindingSource, Severity
from app.services.normalize import is_ip
from app.services.vulniq.importers.base import (
    LIMITS,
    AssetRecord,
    FindingRecord,
    ImportFormatError,
    ImportSource,
    ParseResult,
    as_source,
    clean_line,
    clean_text,
    decode_text,
    dedupe,
    evidence,
    iter_text_lines,
    load_json,
    parse_iso,
    safe_raw,
)
from app.services.vulniq.redact import MASK, mask_value

SEVERITY = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}
_EVIDENCE_KEYS = ("request", "response", "curl-command")
# Templates whose extracted values are secrets (token/key/credential exposure).
_SECRET_TEMPLATE = re.compile(r"(?i)token|secret|api[-_]?key|keys?\b|passw|credential|jwt|session")


def _as_list(value: Any) -> list[str]:
    """Nuclei's StringOrSlice: a bare string or a list of strings."""
    if isinstance(value, str):
        return [v.strip() for v in value.split(",") if v.strip()]
    if isinstance(value, list):
        return [str(v).strip() for v in value if isinstance(v, (str, int)) and str(v).strip()]
    return []


def _records(src: ImportSource) -> Iterator[tuple[int, Any]]:
    """(line or position, record) pairs; None for a line that isn't JSON.

    JSON Lines are read from disk one line at a time, so a file of any size
    is never held in memory; a JSON array (-json-export) is one document."""
    head = src.head(4096)
    if head.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        head = head.decode("utf-16", errors="ignore").encode()
    if head.lstrip(codecs.BOM_UTF8 + b" \t\r\n").startswith(b"["):
        text = decode_text(src.read_document("Nuclei JSON"), "Nuclei JSON")
        yield from enumerate(load_json(text.lstrip(), "Nuclei"), start=1)
        return
    good = bad = 0
    for line_no, line in enumerate(iter_text_lines(src, "Nuclei JSON"), start=1):
        if not line.strip():
            continue
        try:
            record = load_json(line, "Nuclei")
            good += 1
        except ImportFormatError:
            record = None
            bad += 1
        yield line_no, record
    if bad and not good:
        raise ImportFormatError(
            "No line of this file is valid JSON. Upload Nuclei output written with "
            "-jsonl (one JSON object per line) or -json-export (a JSON array)."
        )


def _host_parts(record: dict[str, Any]) -> tuple[str | None, str | None, str | None, str | None]:
    """(scheme, hostname, port, path) from matched-at/url/host."""
    for key in ("matched-at", "url", "host"):
        value = record.get(key)
        if not isinstance(value, str) or not value.strip():
            continue
        v = value.strip()
        if "://" in v:
            p = urlsplit(v)
            try:
                port = str(p.port) if p.port else None
            except ValueError:
                port = None
            return p.scheme.lower(), p.hostname, port, p.path or "/"
        host, _, port = v.rpartition(":") if v.count(":") == 1 else (v, "", "")
        return None, host or v, port or None, None
    return None, None, None, None


def _asset(result: ParseResult, record: dict[str, Any], n: int) -> tuple[str | None, str | None]:
    """Returns (asset key, endpoint)."""
    scheme, host, port, path = _host_parts(record)
    if not host:
        return None, None
    ip = record.get("ip") if isinstance(record.get("ip"), str) else None
    kind = str(record.get("type") or "").lower()
    if scheme in ("http", "https"):
        origin = f"{scheme}://{host}{':' + port if port else ''}/"
        key = result.add_asset(
            AssetRecord(name=host, asset_type=AssetType.WEB_APPLICATION, url=origin, ip_address=ip)
        )
        return key, clean_line(path, LIMITS["endpoint"])
    if kind == "dns" and not is_ip(host):
        return result.add_asset(AssetRecord(name=host, asset_type=AssetType.DOMAIN)), None
    key = result.add_asset(
        AssetRecord(
            name=host, asset_type=AssetType.HOST, ip_address=ip or (host if is_ip(host) else None)
        )
    )
    protocol = "udp" if kind == "udp" else "tcp"
    return key, f"{port}/{protocol}" if port else None


def parse_nuclei(data: bytes | ImportSource, filename: str) -> ParseResult:
    src = as_source(data)
    result = ParseResult(scanner=FindingSource.NUCLEI)
    not_matched = 0
    for n, record in _records(src):
        result.records += 1
        if not isinstance(record, dict):
            result.error(n, "Not a JSON object (or not valid JSON); skipped.")
            continue
        if record.get("matcher-status") is False:
            not_matched += 1
            continue
        info = record.get("info") if isinstance(record.get("info"), dict) else {}
        template = clean_line(record.get("template-id") or record.get("templateID"), 200)
        title = clean_line(info.get("name") or template, LIMITS["title"])
        if not title:
            result.error(n, "Record has no template name or id; skipped.")
            continue
        raw_sev = str(info.get("severity") or "").lower()
        severity = SEVERITY.get(raw_sev)
        if severity is None:
            result.warn(
                n, f"Severity '{clean_line(raw_sev, 20) or 'missing'}' recorded as informational."
            )
            severity = Severity.INFO
        cls = info.get("classification") if isinstance(info.get("classification"), dict) else {}
        vector = clean_line(cls.get("cvss-metrics"), 256)
        score = cls.get("cvss-score")
        try:
            score = float(score) if score not in (None, "") else None
        except (TypeError, ValueError):
            result.warn(n, "Ignored a non-numeric cvss-score.")
            score = None
        version = None
        if vector and vector.upper().startswith("CVSS:"):
            version = vector.split("/", 1)[0][5:]
        elif score is not None:
            version = "3.1"  # Nuclei templates use CVSS 3.1 metadata
        asset, endpoint = _asset(result, record, n)
        request = record.get("request") if isinstance(record.get("request"), str) else None
        method = request.split(" ", 1)[0].upper() if request else None
        extracted = _as_list(record.get("extracted-results"))
        matched = clean_line(record.get("matched-at"), 2048)
        description_parts = [clean_text(info.get("description"))]
        if matched:
            description_parts.append(f"Matched at: {matched}")
        if record.get("matcher-name"):
            description_parts.append(f"Matcher: {clean_line(record.get('matcher-name'), 200)}")
        if extracted:
            # Extracted values are often the secret a template found (keys,
            # tokens). All of them are masked for templates about secrets, and
            # token-like ones otherwise; the raw record keeps them.
            secret_template = bool(_SECRET_TEMPLATE.search(f"{template} {info.get('tags')}"))
            shown = [
                MASK if secret_template else mask_value(clean_line(x, 200) or "")[0]
                for x in extracted[:10]
            ]
            more = f" (and {len(extracted) - 10} more)" if len(extracted) > 10 else ""
            description_parts.append("Extracted: " + ", ".join(shown) + more)
        ev = [
            evidence(EvidenceType.HTTP_REQUEST, "Nuclei request", request),
            evidence(EvidenceType.HTTP_RESPONSE, "Nuclei response", record.get("response")),
            evidence(
                EvidenceType.SCANNER_OUTPUT, "Nuclei curl command", record.get("curl-command")
            ),
        ]
        fuzz = record.get("fuzzing_parameter") or record.get("fuzzing-parameter")
        result.findings.append(
            FindingRecord(
                record=n,
                title=title,
                severity=severity,
                asset=asset,
                category=clean_line(", ".join(_as_list(info.get("tags"))[:3]), LIMITS["category"]),
                endpoint=endpoint,
                http_method=method if method and method.isalpha() and len(method) <= 10 else None,
                parameter=clean_line(fuzz, LIMITS["parameter"]),
                cvss_version=version,
                cvss_score=score,
                cvss_vector=vector,
                cwe=next(iter(_as_list(cls.get("cwe-id"))), None),
                description="\n\n".join(p for p in description_parts if p) or None,
                remediation=clean_text(info.get("remediation")),
                references=dedupe(
                    [c.upper() for c in _as_list(cls.get("cve-id"))]
                    + _as_list(info.get("reference"))
                ),
                first_seen_at=parse_iso(record.get("timestamp")),
                scanner_ref=f"nuclei:{template}" if template else None,
                raw=safe_raw({k: v for k, v in record.items() if k not in _EVIDENCE_KEYS}),
                evidence=[e for e in ev if e],
            )
        )
    if result.records == 0:
        raise ImportFormatError("The Nuclei file contains no results.")
    if not_matched:
        result.warn(
            None,
            f"{not_matched} record(s) had matcher-status false (the template did not match) "
            "and were not imported.",
        )
    return result
