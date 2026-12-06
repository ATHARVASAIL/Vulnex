"""CSV importer for vulnerability reports from other tools or spreadsheets.

Column names are matched case-insensitively (spaces/dashes = underscores) and
common aliases are accepted (`name` for title, `url` for asset_url, …). Only
`title` is required, plus a severity or a CVSS score/vector. Rows with
problems are skipped and listed; the rest are imported.

Values are imported as text. A cell that starts with `=`, `+`, `-` or `@` is
kept verbatim; exports (Phase 10) must neutralise such cells for spreadsheets.
"""

from __future__ import annotations

import csv
import itertools
import re
from datetime import UTC, datetime

from app.models.enums import AssetType, FindingSource, FindingStatus, Severity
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
    dedupe,
    iter_text_lines,
    parse_iso,
    safe_raw,
)

COLUMNS = (
    "title",
    "severity",
    "cvss_vector",
    "cvss_score",
    "cvss_version",
    "cwe",
    "owasp_category",
    "category",
    "asset_name",
    "asset_type",
    "asset_url",
    "asset_ip",
    "endpoint",
    "http_method",
    "parameter",
    "description",
    "reproduction_steps",
    "business_impact",
    "remediation",
    "references",
    "status",
    "first_seen",
)
ALIASES = {
    "name": "title",
    "vulnerability": "title",
    "finding": "title",
    "risk": "severity",
    "cvss": "cvss_score",
    "vector": "cvss_vector",
    "owasp": "owasp_category",
    "asset": "asset_name",
    "host": "asset_name",
    "url": "asset_url",
    "ip": "asset_ip",
    "ip_address": "asset_ip",
    "path": "endpoint",
    "method": "http_method",
    "param": "parameter",
    "impact": "business_impact",
    "solution": "remediation",
    "recommendation": "remediation",
    "steps_to_reproduce": "reproduction_steps",
    "reproduction": "reproduction_steps",
    "reference": "references",
    "date": "first_seen",
}
SEVERITY = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "moderate": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
    "informational": Severity.INFO,
    "information": Severity.INFO,
    "none": Severity.INFO,
}
STATUS = {"open": FindingStatus.OPEN, "": FindingStatus.OPEN, "confirmed": FindingStatus.CONFIRMED}
MAX_ROWS = 20_000
# Python's csv module refuses cells over 128 KB by default, which would reject
# the whole file. Long cells are accepted and cut by the text limits instead
# (the upload itself is capped at 25 MB).
csv.field_size_limit(max(csv.field_size_limit(), 32 * 1024 * 1024))

TEMPLATE_HEADER = ",".join(COLUMNS)
TEMPLATE_EXAMPLE = (
    "SQL injection in login,high,CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H,,,CWE-89,"
    '"A03:2021 Injection",Injection,portal.example.com,web_application,https://portal.example.com/,,'
    '/login,POST,username,"The username parameter is concatenated into a SQL query.",'
    '"1. POST /login with username=\'\n2. Observe the database error.",'
    '"Full read access to customer data.","Use parameterised queries.",'
    '"https://owasp.org/www-community/attacks/SQL_Injection; CVE-2024-0001",open,2026-11-30'
)


def template_csv() -> str:
    return f"{TEMPLATE_HEADER}\r\n{TEMPLATE_EXAMPLE}\r\n"


def _key(header: str) -> str:
    k = re.sub(r"[\s\-]+", "_", header.strip().lower())
    return ALIASES.get(k, k)


def _date(value: str | None):
    if not value:
        return None
    dt = parse_iso(value)
    if dt:
        return dt
    try:
        return datetime.strptime(value.strip(), "%Y-%m-%d").replace(tzinfo=UTC)
    except ValueError:
        return None


def _asset(result: ParseResult, row: dict[str, str], n: int) -> str | None:
    name = clean_line(row.get("asset_name"), LIMITS["asset_name"])
    url = clean_line(row.get("asset_url"), 2048)
    ip = clean_line(row.get("asset_ip"), 64)
    if not (name or url or ip):
        return None
    raw_type = (row.get("asset_type") or "").strip().lower().replace(" ", "_")
    try:
        asset_type = AssetType(raw_type) if raw_type else None
    except ValueError:
        result.warn(
            n, f"Unknown asset_type '{clean_line(raw_type, 40)}'; inferred from the other columns."
        )
        asset_type = None
    if asset_type is None:
        asset_type = (
            AssetType.WEB_APPLICATION
            if url
            else AssetType.IP_ADDRESS
            if ip and not name
            else AssetType.HOST
        )
    if not name:
        name = url or ip
    return result.add_asset(
        AssetRecord(name=name, asset_type=asset_type, url=url, ip_address=ip)  # type: ignore[arg-type]
    )


def parse_csv(data: bytes | ImportSource, filename: str) -> ParseResult:
    lines = iter_text_lines(as_source(data), "CSV")  # read from disk row by row
    first_line = next(lines, "")
    delimiter = max((",", ";", "\t"), key=first_line.count)
    reader = csv.reader(
        itertools.chain([first_line] if first_line else [], lines), delimiter=delimiter
    )
    try:
        header = next(reader)
    except StopIteration as exc:
        raise ImportFormatError("The CSV file is empty.") from exc
    except csv.Error as exc:
        raise ImportFormatError(f"The CSV header could not be read ({exc}).") from exc
    keys = [_key(h) for h in header]
    if "title" not in keys:
        raise ImportFormatError(
            "The CSV has no 'title' column. Download the template to see the expected columns."
        )
    unknown = sorted(
        {h.strip() for h, k in zip(header, keys, strict=True) if k not in COLUMNS and h.strip()}
    )
    result = ParseResult(scanner=FindingSource.CSV)
    if unknown:
        result.warn(
            None, f"Ignored column(s): {', '.join(clean_line(u, 40) or '' for u in unknown[:20])}."
        )

    n = 1  # the header is line 1; data rows are reported by their line number
    while True:
        try:
            cells = next(reader)
        except StopIteration:
            break
        except csv.Error as exc:
            raise ImportFormatError(
                f"Line {reader.line_num}: the CSV is malformed ({exc})."
            ) from exc
        n = reader.line_num
        if not any(c.strip() for c in cells):
            continue
        result.records += 1
        if result.records > MAX_ROWS:
            raise ImportFormatError(
                f"The CSV has more than {MAX_ROWS} rows; split it into smaller files."
            )
        row = {k: v for k, v in zip(keys, cells, strict=False) if k in COLUMNS}
        title = clean_line(row.get("title"), LIMITS["title"])
        if not title:
            result.error(n, "Missing title; row skipped.")
            continue
        raw_sev = (row.get("severity") or "").strip().lower()
        severity = SEVERITY.get(raw_sev) if raw_sev else None
        if raw_sev and severity is None:
            result.error(n, f"Unknown severity '{clean_line(raw_sev, 30)}'; row skipped.")
            continue
        score_text = (row.get("cvss_score") or "").strip()
        try:
            score = float(score_text) if score_text else None
        except ValueError:
            result.error(
                n, f"CVSS score '{clean_line(score_text, 20)}' is not a number; row skipped."
            )
            continue
        vector = clean_line(row.get("cvss_vector"), 256)
        if severity is None and score is None and not vector:
            result.error(n, "Give a severity or a CVSS score/vector; row skipped.")
            continue
        status = STATUS.get((row.get("status") or "").strip().lower())
        if status is None:
            result.warn(n, "Only open/confirmed can be imported; status set to open.")
            status = FindingStatus.OPEN
        first_seen = _date(row.get("first_seen"))
        if row.get("first_seen") and first_seen is None:
            result.warn(n, "first_seen is not a date (use YYYY-MM-DD); the import time is used.")
        method = clean_line(row.get("http_method"), 16)
        refs = re.split(r"[;\n|]+", row.get("references") or "")
        version = clean_line(row.get("cvss_version"), 8)
        result.findings.append(
            FindingRecord(
                record=n,
                title=title,
                severity=severity,  # None → derived from the CVSS score on ingest
                asset=_asset(result, row, n),
                category=clean_line(row.get("category"), LIMITS["category"]),
                endpoint=clean_line(row.get("endpoint"), LIMITS["endpoint"]),
                http_method=method.upper() if method else None,
                parameter=clean_line(row.get("parameter"), LIMITS["parameter"]),
                cvss_version=version.removeprefix("v") if version else None,
                cvss_score=score,
                cvss_vector=vector,
                cwe=clean_line(row.get("cwe"), 16),
                owasp_category=clean_line(row.get("owasp_category"), LIMITS["owasp_category"]),
                description=clean_text(row.get("description")),
                reproduction_steps=clean_text(row.get("reproduction_steps")),
                business_impact=clean_text(row.get("business_impact")),
                remediation=clean_text(row.get("remediation")),
                references=dedupe(refs),
                status=status,
                first_seen_at=first_seen,
                scanner_ref=None,
                raw=safe_raw(dict(zip(header, cells, strict=False))),
            )
        )
    if result.records == 0:
        raise ImportFormatError("The CSV has a header but no data rows.")
    return result
