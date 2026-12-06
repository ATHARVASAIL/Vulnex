"""XLSX rendering with OpenPyXL.

Every text cell is written as a string (never a formula, even when it starts
with "=", "+", "-" or "@") and is marked with a quote prefix, so spreadsheet
programs show it as text. Excel holds at most 32,767 characters in a cell.
"""

from __future__ import annotations

import io
from datetime import UTC, datetime

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

from app.services.reportforge.document import ReportDoc, clean

CELL_MAX = 32_767
_RISKY = ("=", "+", "-", "@", "\t", "\r", "|", "%")
HEAD_FILL = PatternFill("solid", fgColor="0B1F3A")
HEAD_FONT = Font(bold=True, color="FFFFFF")
SEV_FILL = {
    "critical": PatternFill("solid", fgColor="EF4444"),
    "high": PatternFill("solid", fgColor="F97316"),
    "medium": PatternFill("solid", fgColor="EAB308"),
    "low": PatternFill("solid", fgColor="22C55E"),
    "info": PatternFill("solid", fgColor="3B82F6"),
}
THIN = Side(style="thin", color="CBD5E1")
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)
WRAP = Alignment(wrap_text=True, vertical="top")


def _put(ws, row: int, col: int, value):
    c = ws.cell(row=row, column=col)
    if value is None:
        return c
    if isinstance(value, bool):
        value = "Yes" if value else "No"
    if isinstance(value, int | float):
        c.value = value
        return c
    text = clean(str(value))
    if len(text) > CELL_MAX:
        text = text[: CELL_MAX - 20] + " … [shortened]"
    c.value = text
    c.data_type = "s"  # never a formula
    if text.startswith(_RISKY):
        c.quotePrefix = True
    return c


def _sheet(
    wb: Workbook,
    title: str,
    header: list[str],
    rows: list[list],
    widths: list[int],
    *,
    sev_col: int | None = None,
    sev_keys: list[str] | None = None,
):
    ws = wb.create_sheet(title)
    for i, h in enumerate(header, start=1):
        c = _put(ws, 1, i, h)
        c.fill, c.font, c.border, c.alignment = HEAD_FILL, HEAD_FONT, BORDER, WRAP
    for r, row in enumerate(rows, start=2):
        for i, v in enumerate(row, start=1):
            c = _put(ws, r, i, v)
            c.border, c.alignment = BORDER, WRAP
            if sev_col is not None and sev_keys and i == sev_col + 1:
                fill = SEV_FILL.get(sev_keys[r - 2])
                if fill is not None:
                    c.fill, c.font = fill, Font(bold=True, color="FFFFFF")
    for i, w in enumerate(widths, start=1):
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.freeze_panes = "A2"
    if rows:
        ws.auto_filter.ref = f"A1:{get_column_letter(len(header))}{len(rows) + 1}"
    return ws


def _join(blocks) -> str:
    out = []
    for b in blocks:
        out.append(("• " if b.kind == "li" else "") + b.text)
    return "\n".join(out)


def render(doc: ReportDoc) -> bytes:
    m = doc.meta
    wb = Workbook()
    ws = wb.active
    ws.title = "Summary"
    rows: list[tuple[str, object]] = [
        ("Report", m["title"]),
        ("Report type", m["type_label"]),
        ("Status", m.get("status_note") or m["status_label"]),
        ("Classification", m["classification"]),
        ("Client", m["client"]),
        ("Application", m.get("application") or ""),
        ("Assessment", m["assessment"]),
        ("Testing window", m.get("window") or "Not recorded"),
        ("Report date", m["report_date"]),
        ("Document version", m["document_version"]),
        ("Prepared for", m.get("prepared_for") or ""),
        ("Prepared by", m.get("prepared_by") or ""),
        ("Generated", f"{m['generated_at']} (report version {m['report_version']})"),
        ("", ""),
        ("Summary", doc.key_figures),
        ("", ""),
        ("Findings by official severity (CVSS)", ""),
    ]
    for k, label in doc.stats["severity_labels"].items():
        rows.append((label, doc.stats["by_severity"][k]))
    rows.append(("Total", doc.stats["total"]))
    rows += [("", ""), ("Contextual priority (saved)", "")]
    names = {
        "P1": "P1 Immediate",
        "P2": "P2 High",
        "P3": "P3 Medium",
        "P4": "P4 Low",
        "unscored": "Not scored yet",
    }
    for k, label in names.items():
        rows.append((label, doc.risk["by_priority"].get(k, 0)))
    rows += [("", ""), ("Note", doc.risk["note"])]
    if doc.ai_note:
        rows.append(("About this report", doc.ai_note))
    for i, (k, v) in enumerate(rows, start=1):
        a = _put(ws, i, 1, k)
        a.font = Font(bold=True)
        b = _put(ws, i, 2, v)
        b.alignment = WRAP
        sev = next((s for s, lbl in doc.stats["severity_labels"].items() if lbl == k), None)
        if sev and isinstance(v, int):
            a.fill, a.font = SEV_FILL[sev], Font(bold=True, color="FFFFFF")
    ws.column_dimensions["A"].width = 34
    ws.column_dimensions["B"].width = 100

    findings = doc.findings
    _sheet(
        wb,
        "Findings",
        [
            "ID",
            "Title",
            "Severity",
            "CVSS score",
            "CVSS version",
            "CVSS vector",
            "Severity set by analyst",
            "CWE",
            "OWASP",
            "Status",
            "Asset",
            "Method",
            "Endpoint",
            "Parameter",
            "Contextual priority",
            "Description",
            "Reproduction steps",
            "Business impact",
            "Remediation",
            "References",
            "Reported by",
            "First seen",
            "Last seen",
            "Owner",
            "Merged duplicates",
            "AI-drafted fields",
        ],
        [
            [
                f.ref,
                f.title,
                f.severity,
                f.cvss_score,
                f.cvss_version,
                f.cvss_vector,
                f.severity_override,
                f.cwe,
                f.owasp,
                f.status,
                f.asset,
                f.method,
                f.endpoint,
                f.parameter,
                f.priority,
                _join(f.description),
                _join(f.reproduction) if "reproduction" in doc.parts else "",
                _join(f.impact) if "business_impact" in doc.parts else "",
                _join(f.remediation),
                "\n".join(f.references),
                ", ".join(f.sources),
                f.first_seen,
                f.last_seen,
                f.owner,
                ", ".join(f.merged),
                ", ".join(f.ai_fields),
            ]
            for f in findings
        ],
        [
            12,
            40,
            12,
            10,
            10,
            30,
            12,
            12,
            24,
            14,
            30,
            8,
            40,
            16,
            26,
            60,
            60,
            50,
            60,
            40,
            20,
            12,
            12,
            18,
            18,
            18,
        ],
        sev_col=2,
        sev_keys=[f.severity_key for f in findings],
    )
    if "evidence" in doc.parts:
        ev_rows = []
        for f in findings:
            for e in f.evidence:
                ev_rows.append(
                    [
                        f.ref,
                        e.title,
                        e.type_label,
                        e.via_ref or "",
                        e.restricted,
                        e.captured_at,
                        e.filename,
                        e.text if e.text is not None else "",
                        e.truncated,
                        e.note or "",
                    ]
                )
        _sheet(
            wb,
            "Evidence",
            [
                "Finding",
                "Evidence",
                "Type",
                "From merged duplicate",
                "Restricted (masked)",
                "Captured",
                "File name",
                "Excerpt (masked)",
                "Shortened",
                "Note",
            ],
            ev_rows,
            [12, 36, 18, 14, 12, 12, 24, 90, 10, 40],
        )
    _sheet(
        wb,
        "Assets",
        ["Asset", "Type", "Address", "Environment", "Criticality", "Exposure", "Findings"],
        [
            [
                a["name"],
                a["type"],
                a["address"],
                a["environment"],
                a["criticality"],
                a["exposure"],
                a["findings"],
            ]
            for a in doc.assets
        ],
        [32, 14, 40, 14, 12, 14, 10],
    )
    _sheet(
        wb,
        "Remediation",
        ["Rank", "ID", "Finding", "Severity", "Priority", "Status", "Owner", "Remediation"],
        [
            [
                r["rank"],
                r["ref"],
                r["title"],
                r["severity"],
                r["priority"],
                r["status"],
                r["owner"],
                r["remediation"],
            ]
            for r in doc.remediation
        ],
        [8, 12, 40, 12, 16, 14, 18, 90],
    )
    if any(s.key == "attack_paths" for s in doc.sections):
        _sheet(
            wb,
            "Attack paths",
            ["Path", "Validation", "Highest severity", "Steps"],
            [
                [i, p["status"], p["max_severity"] or "", "\n".join(p["steps"])]
                for i, p in enumerate(doc.paths["items"], start=1)
            ],
            [8, 26, 16, 120],
        )
    if doc.retest:
        _sheet(
            wb,
            "Retest",
            [
                "ID",
                "Finding",
                "Severity",
                "Current status",
                "Changed",
                "By",
                "Previous status",
                "Note",
            ],
            [
                [
                    r["ref"],
                    r["title"],
                    r["severity"],
                    r["status"],
                    r["changed"],
                    r["by"],
                    r["previous"],
                    r["note"],
                ]
                for r in doc.retest
            ],
            [12, 40, 12, 16, 12, 20, 16, 60],
        )

    p = wb.properties
    p.title = clean(m["title"])[:250]
    p.subject = m["type_label"]
    p.creator = "VULNEX ReportForge"
    p.keywords = clean(m["classification"])[:250]
    p.created = p.modified = datetime.now(UTC).replace(tzinfo=None, microsecond=0)
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()
