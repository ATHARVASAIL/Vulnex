"""Nmap XML importer (`nmap -oX`).

* Every host reported **up** becomes an asset (host name when Nmap resolved
  one, otherwise the IP), with the products/versions it saw as technology.
* Every **open** port becomes an informational "Exposed service" finding
  (endpoint `443/tcp`), so the attack surface is visible in VulnIQ.
* NSE scripts whose output says `State: VULNERABLE` (or `LIKELY VULNERABLE`)
  become findings, with the script's CVE IDs as references. Nmap's own
  "Risk factor" sets the severity; when it gives none, medium is used and
  the finding says so, for an analyst to triage.
* The `vulners`/`vulscan` scripts list CVEs that merely *match a version
  string*. They are kept as evidence on the port, not imported as findings:
  a version match is not a confirmed vulnerability.

Closed and filtered ports, and hosts that are down, are counted but not imported.
"""

from __future__ import annotations

import re
from typing import Any

from app.models.enums import AssetType, EvidenceType, FindingSource, Severity
from app.services.vulniq.importers.base import (
    LIMITS,
    AssetRecord,
    FindingRecord,
    ImportFormatError,
    ImportSource,
    ParseResult,
    XmlStream,
    as_source,
    clean_line,
    dedupe,
    evidence,
    parse_epoch,
    safe_raw,
)

_VERSION_MATCH_SCRIPTS = {"vulners", "vulscan"}
_STATE = re.compile(r"State:\s*(LIKELY VULNERABLE|VULNERABLE)\b", re.IGNORECASE)
_RISK = re.compile(r"Risk factor:\s*(critical|high|medium|low|none)", re.IGNORECASE)
_CVE_ID = re.compile(r"CVE[:-]?\s*(CVE-\d{4}-\d{4,7}|\d{4}-\d{4,7})", re.IGNORECASE)
RISK = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "none": Severity.INFO,
}


def _service_label(svc: Any) -> tuple[str, str | None]:
    if svc is None:
        return "unknown", None
    name = svc.get("name") or "unknown"
    if svc.get("tunnel") == "ssl" and not name.startswith(("ssl", "https")):
        name = f"ssl/{name}"
    product = " ".join(x for x in (svc.get("product"), svc.get("version")) if x)
    return name, clean_line(product, 60)


def _vuln_title(script_id: str, output: str) -> str:
    """The line after "VULNERABLE:" is the vulnerability's name in NSE output."""
    lines = [ln.strip() for ln in output.splitlines() if ln.strip()]
    for i, line in enumerate(lines):
        if line.upper().rstrip(":") in ("VULNERABLE", "LIKELY VULNERABLE") and i + 1 < len(lines):
            return lines[i + 1]
    return f"Nmap script {script_id} reports a vulnerability"


def _script_finding(
    result: ParseResult, n: int, asset: str, script: Any, endpoint: str | None, seen: Any
) -> None:
    script_id = script.get("id") or "unknown"
    output = script.get("output") or ""
    if script_id in _VERSION_MATCH_SCRIPTS or not _STATE.search(output):
        return
    risk = _RISK.search(output)
    severity = RISK[risk.group(1).lower()] if risk else Severity.MEDIUM
    cves = [m if m.upper().startswith("CVE-") else f"CVE-{m}" for m in _CVE_ID.findall(output)]
    note = (
        ""
        if risk
        else "\n\nNmap gave no risk factor; severity was set to medium on import. Triage it."
    )
    result.findings.append(
        FindingRecord(
            record=n,
            title=clean_line(_vuln_title(script_id, output), LIMITS["title"]) or script_id,
            severity=severity,
            asset=asset,
            category=f"Nmap NSE: {script_id}"[: LIMITS["category"]],
            endpoint=endpoint,
            description=(
                f"Nmap script '{script_id}' reported this host"
                f"{' port ' + endpoint if endpoint else ''} as vulnerable.{note}"
            ),
            references=dedupe([c.upper() for c in cves]),
            first_seen_at=seen,
            scanner_ref=f"nmap:{script_id}",
            raw=safe_raw({"script": script_id, "port": endpoint, "output": output}),
            evidence=[
                e for e in [evidence(EvidenceType.SCANNER_OUTPUT, f"Nmap {script_id}", output)] if e
            ],
        )
    )


def parse_nmap_xml(data: bytes | ImportSource, filename: str) -> ParseResult:
    # Read host by host, so a scan of a large network needn't fit in memory.
    doc = XmlStream(as_source(data), ("nmaprun",), "Nmap XML")
    result = ParseResult(scanner=FindingSource.NMAP)
    scan_start = parse_epoch(doc.root.get("start"))
    hosts = 0
    down = 0
    for n, host in enumerate(doc.items("host"), start=1):
        hosts += 1
        result.records += 1
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            down += 1
            continue
        addrs = {a.get("addrtype"): a.get("addr") for a in host.findall("address")}
        ip = addrs.get("ipv4") or addrs.get("ipv6")
        names = [h for h in host.findall("hostnames/hostname") if h.get("name")]
        preferred = next((h for h in names if h.get("type") == "user"), names[0] if names else None)
        hostname = preferred.get("name") if preferred is not None else None
        if not ip and not hostname:
            result.error(n, "Host has no IP address or host name; skipped.")
            continue
        seen = parse_epoch(host.get("starttime")) or scan_start

        open_ports = []
        technology: list[str] = []
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            service, product = _service_label(port.find("service"))
            open_ports.append((port, service, product))
            if product and product not in technology:
                technology.append(product)
        summary = ", ".join(f"{p.get('portid')}/{p.get('protocol')} {s}" for p, s, _ in open_ports)
        asset = result.add_asset(
            AssetRecord(
                name=hostname or ip,  # type: ignore[arg-type]
                asset_type=AssetType.HOST,
                ip_address=ip,
                technology=technology[:25],
                description=f"Open ports seen by Nmap: {summary}." if summary else None,
            )
        )
        for port, service, product in open_ports:
            endpoint = f"{port.get('portid')}/{port.get('protocol')}"
            state = port.find("state")
            scripts = port.findall("script")
            ev = [
                evidence(EvidenceType.SCANNER_OUTPUT, f"Nmap {s.get('id')}", s.get("output"))
                for s in scripts
            ]
            detail = f"{service}{f', {product}' if product else ''}"
            version_match = [s.get("id") for s in scripts if s.get("id") in _VERSION_MATCH_SCRIPTS]
            result.findings.append(
                FindingRecord(
                    record=n,
                    title=f"Open port {endpoint} ({service})"[: LIMITS["title"]],
                    severity=Severity.INFO,
                    asset=asset,
                    category="Exposed service",
                    endpoint=endpoint,
                    description=(
                        f"Nmap reported {endpoint} open ({detail}); reason: "
                        f"{state.get('reason') if state is not None else 'not given'}."
                        + (
                            f"\n\nThe {', '.join(version_match)} output attached as evidence lists "
                            "CVEs matching the detected version string. They were not imported as "
                            "findings: a version match is not a confirmed vulnerability."
                            if version_match
                            else ""
                        )
                    ),
                    first_seen_at=seen,
                    scanner_ref="nmap:open-port",
                    raw=safe_raw(
                        {
                            "address": ip,
                            "hostname": hostname,
                            "port": endpoint,
                            "state": state.attrib if state is not None else None,
                            "service": port.find("service").attrib
                            if port.find("service") is not None
                            else None,
                        }
                    ),
                    evidence=[e for e in ev if e][:6],
                )
            )
            for script in scripts:
                _script_finding(result, n, asset, script, endpoint, seen)
        for script in host.findall("hostscript/script"):
            _script_finding(result, n, asset, script, None, seen)
    if not hosts:
        raise ImportFormatError("The Nmap XML contains no <host> elements.")
    if down:
        result.warn(None, f"{down} host(s) were reported down and were not imported.")
    return result
