"""Importer registry. Adding a format = one parser module + one entry here.

Every importer is a *file import*: VULNEX never connects to a scanner or a
target. The `instructions` are shown on the import page.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from app.models.enums import FindingSource, ImporterKind
from app.services.vulniq.importers.base import ImportFormatError, ImportSource, ParseResult
from app.services.vulniq.importers.burp import parse_burp_json, parse_burp_xml
from app.services.vulniq.importers.csv_import import parse_csv
from app.services.vulniq.importers.nmap import parse_nmap_xml
from app.services.vulniq.importers.nuclei import parse_nuclei
from app.services.vulniq.importers.openapi import parse_openapi


@dataclass(frozen=True)
class ImporterSpec:
    kind: ImporterKind
    scanner: FindingSource
    label: str
    extensions: tuple[str, ...]
    creates: str
    instructions: tuple[str, ...]
    parse: Callable[[bytes | ImportSource, str], ParseResult]


IMPORTERS: dict[ImporterKind, ImporterSpec] = {
    spec.kind: spec
    for spec in (
        ImporterSpec(
            ImporterKind.BURP_XML,
            FindingSource.BURP,
            "Burp Suite XML",
            (".xml",),
            "Findings with request/response evidence; web-application assets",
            (
                "In Burp Suite Professional, open Target → Site map or Dashboard → Issues.",
                "Select the issues, right-click and choose Report selected issues.",
                "Choose XML, keep 'Base64-encode requests and responses' on, and save.",
            ),
            parse_burp_xml,
        ),
        ImporterSpec(
            ImporterKind.BURP_JSON,
            FindingSource.BURP,
            "Burp Suite JSON",
            (".json",),
            "Findings with request/response evidence; web-application assets",
            (
                "Save the result of the Burp REST API call GET /v0.1/scan/{task_id} "
                "(the JSON with issue_events).",
                "An object with an 'issues' array, or an array of issue objects with the same "
                "field names (name, severity, confidence, origin, path, …), is also accepted.",
            ),
            parse_burp_json,
        ),
        ImporterSpec(
            ImporterKind.NMAP_XML,
            FindingSource.NMAP,
            "Nmap XML",
            (".xml",),
            "Host assets; open ports as informational findings; NSE 'VULNERABLE' results",
            (
                "Scan authorized targets only, with XML output: nmap -sV -oX scan.xml <hosts>.",
                "Version-matching scripts (vulners, vulscan) are kept as evidence, not findings.",
            ),
            parse_nmap_xml,
        ),
        ImporterSpec(
            ImporterKind.NUCLEI_JSON,
            FindingSource.NUCLEI,
            "Nuclei JSON / JSONL",
            (".json", ".jsonl"),
            "Findings with request/response evidence; web, domain and host assets",
            (
                "Run Nuclei against authorized targets with -jsonl -o results.jsonl "
                "(one result per line) or -json-export results.json.",
                "Results with matcher-status false (from -mts) are skipped.",
            ),
            parse_nuclei,
        ),
        ImporterSpec(
            ImporterKind.OPENAPI,
            FindingSource.OPENAPI,
            "OpenAPI (JSON or YAML)",
            (".json", ".yaml", ".yml"),
            "An API asset and one endpoint asset per path — no findings",
            (
                "Upload an OpenAPI 3.x or Swagger 2.0 document in JSON or YAML.",
                "YAML anchors/aliases are not accepted; export the specification without them.",
            ),
            parse_openapi,
        ),
        ImporterSpec(
            ImporterKind.CSV,
            FindingSource.CSV,
            "CSV vulnerability report",
            (".csv", ".txt"),
            "Findings and their assets, one row per finding",
            (
                "Download the template for the expected columns; only 'title' plus a severity or "
                "CVSS score/vector is required.",
                "Save as UTF-8 ('CSV UTF-8' in spreadsheet apps). Comma, semicolon and tab "
                "separators are detected.",
            ),
            parse_csv,
        ),
    )
}

__all__ = ["IMPORTERS", "ImportFormatError", "ImporterSpec", "ParseResult"]
