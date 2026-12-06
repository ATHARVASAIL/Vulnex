"""Burp Suite importers.

* **Burp XML** — Burp Suite Professional "Report issues → XML" export
  (`<issues><issue>…`). Request/response pairs (base64 or plain) become
  evidence; HTML descriptions become plain text; the first CWE in the
  vulnerability classifications is kept.
* **Burp JSON** — Burp has no single JSON export format. Supported shapes:
  the Burp Suite REST API scan result (`GET /v0.1/scan/{task_id}`, with
  `issue_events[].issue`), an object with an `issues` array, or a bare array
  of issue objects using the same field names.

Burp reports no CVSS score, so none is invented: severity comes from Burp's
own rating (High/Medium/Low/Information) and Burp's confidence is recorded.
"""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any
from urllib.parse import urlsplit

from app.models.enums import AssetType, EvidenceType, FindingSource, Severity
from app.services.vulniq.importers.base import (
    LIMITS,
    MAX_EVIDENCE_PER_FINDING,
    AssetRecord,
    FindingRecord,
    ImportFormatError,
    ImportSource,
    ParseResult,
    XmlStream,
    as_source,
    clean_line,
    decode_text,
    dedupe,
    evidence,
    first_cwe,
    html_to_text,
    http_links,
    load_json,
    safe_raw,
)

SEVERITY = {
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "information": Severity.INFO,
    "info": Severity.INFO,
}
# "/search [q parameter]", "/ [session cookie]", "/api [JSON parameter id]"
_LOCATION_PARAM = re.compile(r"\[(?:[A-Za-z]+ )?([^\]\s][^\]]*?) (?:parameter|cookie|header)\]\s*$")


def _text(el: Any, tag: str) -> str | None:
    child = el.find(tag)
    return child.text if child is not None and child.text else None


def _decode_message(raw: str | None, is_b64: bool) -> str | None:
    if not raw:
        return None
    if is_b64:
        try:
            data = base64.b64decode(raw.strip(), validate=False)
        except (binascii.Error, ValueError):
            return None
        # HTTP messages are bytes; undecodable bytes are shown as U+FFFD.
        return data.decode("utf-8", errors="replace")
    return raw


def _parameter(location: str | None) -> str | None:
    if not location:
        return None
    m = _LOCATION_PARAM.search(location)
    return clean_line(m.group(1), LIMITS["parameter"]) if m else None


def _asset_for(result: ParseResult, origin: str | None, ip: str | None, record: int) -> str | None:
    """Burp's <host> is an origin URL (https://portal.example.com)."""
    if not origin:
        return None
    parts = urlsplit(origin.strip())
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        result.warn(
            record, f"Host '{clean_line(origin, 100)}' is not an http(s) origin; no asset linked."
        )
        return None
    port = f":{parts.port}" if parts.port else ""
    return result.add_asset(
        AssetRecord(
            name=parts.hostname,
            asset_type=AssetType.WEB_APPLICATION,
            url=f"{parts.scheme.lower()}://{parts.hostname}{port}/",
            ip_address=clean_line(ip, 64),
        )
    )


def _severity(value: str | None, result: ParseResult, record: int) -> Severity:
    sev = SEVERITY.get((value or "").strip().lower())
    if sev is None:
        result.warn(
            record, f"Unknown Burp severity '{clean_line(value, 30)}'; recorded as informational."
        )
        return Severity.INFO
    return sev


def _describe(
    detail: str | None, background: str | None, confidence: str | None
) -> tuple[str | None, list[str]]:
    d_text, d_links = html_to_text(detail)
    b_text, b_links = html_to_text(background)
    parts = [p for p in (d_text, b_text) if p]
    if confidence:
        parts.append(f"Burp confidence: {confidence}.")
    return ("\n\n".join(parts) or None), d_links + b_links


# ------------------------------------------------------------------- XML
def parse_burp_xml(data: bytes | ImportSource, filename: str) -> ParseResult:
    # Read issue by issue: exports with requests and responses run to hundreds of MB.
    doc = XmlStream(as_source(data), ("issues",), "Burp Suite XML")
    result = ParseResult(scanner=FindingSource.BURP)
    for n, issue in enumerate(doc.items("issue"), start=1):
        result.records += 1
        title = clean_line(_text(issue, "name"), LIMITS["title"])
        if not title:
            result.error(n, "Issue has no <name>; skipped.")
            continue
        host_el = issue.find("host")
        asset = _asset_for(
            result,
            host_el.text if host_el is not None else None,
            host_el.get("ip") if host_el is not None else None,
            n,
        )
        confidence = clean_line(_text(issue, "confidence"), 30)
        description, links = _describe(
            _text(issue, "issueDetail"), _text(issue, "issueBackground"), confidence
        )
        remediation, r_links = _describe(
            _text(issue, "remediationDetail"), _text(issue, "remediationBackground"), None
        )
        classifications = _text(issue, "vulnerabilityClassifications")
        _, c_links = html_to_text(classifications)
        refs_text, ref_links = html_to_text(_text(issue, "references"))

        method = None
        ev = []
        for i, rr in enumerate(
            issue.findall("requestresponse")[: MAX_EVIDENCE_PER_FINDING // 2], 1
        ):
            req_el, resp_el = rr.find("request"), rr.find("response")
            if req_el is not None:
                method = method or clean_line(req_el.get("method"), 16)
                ev.append(
                    evidence(
                        EvidenceType.HTTP_REQUEST,
                        f"Burp request {i}",
                        _decode_message(req_el.text, req_el.get("base64") == "true"),
                    )
                )
            if resp_el is not None:
                ev.append(
                    evidence(
                        EvidenceType.HTTP_RESPONSE,
                        f"Burp response {i}",
                        _decode_message(resp_el.text, resp_el.get("base64") == "true"),
                    )
                )
        location = _text(issue, "location")
        type_id = clean_line(_text(issue, "type"), 40)
        result.findings.append(
            FindingRecord(
                record=n,
                title=title,
                severity=_severity(_text(issue, "severity"), result, n),
                asset=asset,
                endpoint=clean_line(_text(issue, "path"), LIMITS["endpoint"]),
                http_method=method.upper() if method else None,
                parameter=_parameter(location),
                cwe=first_cwe(classifications),
                description=description,
                remediation=remediation,
                references=dedupe(http_links(links + r_links + ref_links + c_links)),
                scanner_ref=f"burp:{type_id}" if type_id else None,
                raw=safe_raw(
                    {
                        "serialNumber": _text(issue, "serialNumber"),
                        "type": type_id,
                        "name": _text(issue, "name"),
                        "host": host_el.text if host_el is not None else None,
                        "ip": host_el.get("ip") if host_el is not None else None,
                        "path": _text(issue, "path"),
                        "location": location,
                        "severity": _text(issue, "severity"),
                        "confidence": confidence,
                        "issueDetail": _text(issue, "issueDetail"),
                        "remediationDetail": _text(issue, "remediationDetail"),
                        "references": refs_text,
                    }
                ),
                evidence=[e for e in ev if e],
            )
        )
    if result.records == 0:
        raise ImportFormatError("The Burp XML contains no <issue> elements.")
    return result


# ------------------------------------------------------------------ JSON
def _segments(value: Any) -> str | None:
    """REST API messages are lists of segments with base64 `data`."""
    if isinstance(value, str):
        return value
    if not isinstance(value, list):
        return None
    out = []
    for seg in value:
        if isinstance(seg, dict) and isinstance(seg.get("data"), str):
            decoded = _decode_message(seg["data"], True)
            if decoded:
                out.append(decoded)
    return "".join(out) or None


def _issues(doc: Any) -> list[Any]:
    if isinstance(doc, list):
        return doc
    if isinstance(doc, dict):
        if isinstance(doc.get("issue_events"), list):
            return [e.get("issue") if isinstance(e, dict) else e for e in doc["issue_events"]]
        if isinstance(doc.get("issues"), list):
            return doc["issues"]
    raise ImportFormatError(
        "Not a supported Burp JSON file. Upload a Burp REST API scan result "
        "(with issue_events), an object with an 'issues' array, or an array of issues."
    )


def parse_burp_json(data: bytes | ImportSource, filename: str) -> ParseResult:
    raw = as_source(data).read_document("Burp JSON")
    doc = load_json(decode_text(raw, "Burp JSON"), "Burp")
    result = ParseResult(scanner=FindingSource.BURP)
    for n, issue in enumerate(_issues(doc), start=1):
        result.records += 1
        if not isinstance(issue, dict):
            result.error(n, "Issue is not a JSON object; skipped.")
            continue
        issue_type = issue.get("issue_type") if isinstance(issue.get("issue_type"), dict) else {}
        title = clean_line(issue.get("name") or issue_type.get("name"), LIMITS["title"])
        if not title:
            result.error(n, "Issue has no name; skipped.")
            continue
        asset = _asset_for(result, issue.get("origin"), None, n)
        confidence = clean_line(issue.get("confidence"), 30)
        description, links = _describe(
            issue.get("description") or issue_type.get("description"),
            issue_type.get("background"),
            confidence,
        )
        remediation, r_links = _describe(
            issue.get("remediation") or issue_type.get("remediation"), None, None
        )
        classifications = issue.get("vulnerability_classifications") or issue_type.get(
            "vulnerability_classifications"
        )
        ev = []
        method = None
        for i, item in enumerate(
            [e for e in issue.get("evidence") or [] if isinstance(e, dict)][
                : MAX_EVIDENCE_PER_FINDING // 2
            ],
            1,
        ):
            rr = (
                item.get("request_response")
                if isinstance(item.get("request_response"), dict)
                else {}
            )
            req = _segments(rr.get("request"))
            if req:
                method = method or clean_line(req.split(" ", 1)[0], 16)
            ev.append(evidence(EvidenceType.HTTP_REQUEST, f"Burp request {i}", req))
            ev.append(
                evidence(
                    EvidenceType.HTTP_RESPONSE, f"Burp response {i}", _segments(rr.get("response"))
                )
            )
        type_index = issue.get("type_index") or issue_type.get("type_index")
        caption = issue.get("caption") if isinstance(issue.get("caption"), str) else None
        raw = {k: v for k, v in issue.items() if k not in ("evidence", "internal_data")}
        result.findings.append(
            FindingRecord(
                record=n,
                title=title,
                severity=_severity(issue.get("severity"), result, n),
                asset=asset,
                endpoint=clean_line(issue.get("path"), LIMITS["endpoint"]),
                http_method=method.upper() if method and method.isalpha() else None,
                parameter=_parameter(caption),
                cwe=first_cwe(classifications if isinstance(classifications, str) else None),
                description=description,
                remediation=remediation,
                references=dedupe(http_links(links + r_links)),
                scanner_ref=f"burp:{type_index}" if type_index else None,
                raw=safe_raw(raw),
                evidence=[e for e in ev if e],
            )
        )
    if result.records == 0:
        raise ImportFormatError("The Burp JSON contains no issues.")
    return result
