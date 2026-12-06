"""DOCX rendering with python-docx.

Text goes into runs (never parsed as markup), and `clean()` has already removed
the characters XML can't hold. Page numbers and the table of contents are Word
fields: Word fills in the page numbers when the fields are updated (F9); the
contents list is pre-filled with the section names so it reads correctly
before that.
"""

from __future__ import annotations

import io

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

from app.services.reportforge.document import (
    TEXT,
    Block,
    EvidenceDoc,
    FindingDoc,
    ReportDoc,
    clean,
    evidence_label,
    generated_line,
    paths_shown,
    shortened,
)

NAVY = RGBColor(0x0B, 0x1F, 0x3A)
ACCENT = RGBColor(0x1D, 0x4E, 0xD8)
MUTED = RGBColor(0x47, 0x55, 0x69)
RED = RGBColor(0xB9, 0x1C, 0x1C)
SEVERITY_HEX = {
    "critical": "EF4444",
    "high": "F97316",
    "medium": "EAB308",
    "low": "22C55E",
    "info": "3B82F6",
}
FONT = "Calibri"
MONO = "Consolas"


def t(x) -> str:
    return clean("" if x is None else str(x))


def _shade(cell, hex_color: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_color)
    tc_pr.append(shd)


def _field(paragraph, instr: str, placeholder: str = "") -> None:
    """A complex field (PAGE, NUMPAGES, TOC) with a cached result."""

    def r(child):
        run = paragraph.add_run()
        run._r.append(child)
        return run

    begin = OxmlElement("w:fldChar")
    begin.set(qn("w:fldCharType"), "begin")
    begin.set(qn("w:dirty"), "true")
    r(begin)
    code = OxmlElement("w:instrText")
    code.set(qn("xml:space"), "preserve")
    code.text = f" {instr} "
    r(code)
    sep = OxmlElement("w:fldChar")
    sep.set(qn("w:fldCharType"), "separate")
    r(sep)
    paragraph.add_run(placeholder)
    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    r(end)


def _toc(d: Document, names: list[str]) -> None:
    """A TOC field whose cached result is the list of section names, so the
    contents read correctly before Word updates the field (which replaces it)."""
    paras = [d.add_paragraph() for _ in names] or [d.add_paragraph()]

    def fld(p, kind: str):
        el = OxmlElement("w:fldChar")
        el.set(qn("w:fldCharType"), kind)
        if kind == "begin":
            el.set(qn("w:dirty"), "true")
        p.add_run()._r.append(el)

    fld(paras[0], "begin")
    code = OxmlElement("w:instrText")
    code.set(qn("xml:space"), "preserve")
    code.text = ' TOC \\o "1-1" \\h \\z \\u '
    paras[0].add_run()._r.append(code)
    fld(paras[0], "separate")
    for p, n in zip(paras, names, strict=False):
        p.add_run(n).font.size = Pt(10)
    fld(paras[-1], "end")


def _styles(d: Document) -> None:
    st = d.styles
    normal = st["Normal"]
    normal.font.name = FONT
    normal.font.size = Pt(10)
    normal.element.rPr.rFonts.set(qn("w:eastAsia"), FONT)
    normal.paragraph_format.space_after = Pt(4)
    for name, size, color in (
        ("Heading 1", 16, NAVY),
        ("Heading 2", 12.5, NAVY),
        ("Heading 3", 10.5, ACCENT),
    ):
        h = st[name]
        h.font.name = FONT
        h.font.size = Pt(size)
        h.font.bold = True
        h.font.color.rgb = color
        h.paragraph_format.space_before = Pt(10 if name != "Heading 3" else 6)
        h.paragraph_format.space_after = Pt(4)
        h.paragraph_format.keep_with_next = True


def _para(d, text: str, *, size=None, bold=False, color=None, italic=False, align=None, style=None):
    p = d.add_paragraph(style=style)
    run = p.add_run(t(text))
    run.bold = bold
    run.italic = italic
    if size:
        run.font.size = Pt(size)
    if color is not None:
        run.font.color.rgb = color
    if align is not None:
        p.alignment = align
    return p


def _blocks(d, bl: list[Block]) -> None:
    for b in bl:
        if b.kind == "li":
            _bullet(d, b.text)
        else:
            d.add_paragraph(t(b.text))


def _new_table(d, rows: int, cols: int, widths_cm: list[float]):
    """A grid table with all its rows at once (adding rows one by one copies
    the row each time), the style set by ID, and fixed column widths."""
    tb = d.add_table(rows=rows, cols=cols)
    tb._tbl.tblStyle_val = "TableGrid"
    tb.autofit = False
    for i, w in enumerate(widths_cm):  # LibreOffice reads the grid...
        tb.columns[i].width = Cm(w)
    cells = tb._cells  # ...Word the cells; the grid is read once here
    for n, cell in enumerate(cells):
        cell.width = Cm(widths_cm[n % cols])
    return tb, cells


def _cell_text(cell, text, *, size: float = 8.5, bold: bool = False, color: RGBColor | None = None):
    run = cell.paragraphs[0].add_run(t(text))
    run.font.size = Pt(size)
    if bold:
        run.bold = True
    if color is not None:
        run.font.color.rgb = color
    return run


def _table(
    d,
    header: list[str],
    rows: list[list],
    widths_cm: list[float],
    *,
    sev_col: int | None = None,
    sev_keys: list[str] | None = None,
):
    cols = len(header)
    tb, cells = _new_table(d, len(rows) + 1, cols, widths_cm)
    tb.alignment = WD_TABLE_ALIGNMENT.CENTER
    white = RGBColor(0xFF, 0xFF, 0xFF)
    for i, h in enumerate(header):
        _cell_text(cells[i], h, bold=True, color=white)
        _shade(cells[i], "0B1F3A")
    # repeat the header row on each page
    tr_pr = tb.rows[0]._tr.get_or_add_trPr()
    rh = OxmlElement("w:tblHeader")
    rh.set(qn("w:val"), "true")
    tr_pr.append(rh)
    for ri, row in enumerate(rows):
        for i, v in enumerate(row):
            cell = cells[(ri + 1) * cols + i]
            if sev_col is not None and i == sev_col and sev_keys:
                _cell_text(cell, v, bold=True, color=white)
                _shade(cell, SEVERITY_HEX.get(sev_keys[ri], "475569"))
            else:
                _cell_text(cell, v)
                if ri % 2 == 1:
                    _shade(cell, "F1F5F9")
    d.add_paragraph()
    return tb


# Style IDs of the built-in styles used. Setting the ID directly avoids
# python-docx's lookup by name, which scans every style on each paragraph
# (most of the time on a large report).
_STYLE_ID = {1: "Heading1", 2: "Heading2", 3: "Heading3", "li": "ListBullet"}


def _styled(d, text: str, style: int | str):
    p = d.add_paragraph(text)
    p._p.get_or_add_pPr().get_or_add_pStyle().val = _STYLE_ID[style]
    return p


def _heading(d, text: str, level: int):
    return _styled(d, t(text), level)


def _bullet(d, text: str):
    return _styled(d, t(text), "li")


def _kv(d, rows: list[tuple[str, str]]):
    tb, cells = _new_table(d, len(rows), 2, [4.5, 12.5])
    for n, (k, v) in enumerate(rows):
        _cell_text(cells[2 * n], k, size=9, bold=True)
        _shade(cells[2 * n], "F1F5F9")
        _cell_text(cells[2 * n + 1], v, size=9)
    d.add_paragraph()
    return tb, cells


def _header_footer(d: Document, doc: ReportDoc, section) -> None:
    m = doc.meta
    section.different_first_page_header_footer = True
    hp = section.header.paragraphs[0]
    hp.text = ""
    r = hp.add_run(t(m["title"])[:95])
    r.font.size = Pt(8)
    r.font.color.rgb = MUTED
    hp.add_run("\t\t")
    r = hp.add_run(t(m["classification"]).upper()[:40])
    r.font.size = Pt(8)
    r.bold = True
    r.font.color.rgb = RED
    if m["watermark"]:
        wp = section.header.add_paragraph()
        wp.alignment = WD_ALIGN_PARAGRAPH.CENTER
        tail = "NOT THE APPROVED VERSION" if m.get("changed_since_final") else "NOT FINAL"
        r = wp.add_run(f"{m.get('watermark_text') or m['status_label'].upper()} — {tail}")
        r.bold = True
        r.font.size = Pt(9)
        r.font.color.rgb = RED
    fp = section.footer.paragraphs[0]
    fp.text = ""
    r = fp.add_run(f"{t(m['client'])[:60]} · version {t(m['document_version'])}\t\tPage ")
    r.font.size = Pt(8)
    r.font.color.rgb = MUTED
    _field(fp, "PAGE", "1")
    fp.add_run(" of ").font.size = Pt(8)
    _field(fp, "NUMPAGES", "1")


def _cover(d: Document, doc: ReportDoc) -> None:
    m = doc.meta
    _para(d, "VULNEX · REPORTFORGE", size=9, bold=True, color=ACCENT)
    _para(d, m["classification"].upper(), size=9, bold=True, color=RED)
    for _ in range(4):
        d.add_paragraph()
    _para(d, m["title"], size=26, bold=True, color=NAVY)
    _para(d, m["type_label"], size=13, color=MUTED)
    d.add_paragraph()
    rows = [
        ("Client", m["client"]),
        ("Application", m.get("application") or "—"),
        ("Assessment", m["assessment"]),
        ("Testing window", m.get("window") or "Not recorded"),
        ("Report date", m["report_date"]),
        ("Document version", m["document_version"]),
        ("Status", m["status_label"]),
        ("Classification", m["classification"]),
    ]
    if m.get("prepared_for"):
        rows.append(("Prepared for", m["prepared_for"]))
    if m.get("prepared_by"):
        rows.append(("Prepared by", m["prepared_by"]))
    _kv(d, rows)
    if m.get("status_note"):
        _para(d, m["status_note"], size=9, color=RED)
    _para(
        d,
        generated_line(m),
        size=8,
        color=MUTED,
    )


def _evidence(d, e: EvidenceDoc) -> None:
    label = evidence_label(e)
    _para(d, label, size=9, bold=True)
    if e.captured_at:
        _para(d, f"Captured {e.captured_at}", size=8, color=MUTED)
    if e.text is not None:
        _tb, (c,) = _new_table(d, 1, 1, [16.5])
        _shade(c, "F1F5F9")
        p = c.paragraphs[0]
        for i, line in enumerate(t(e.text).split("\n")):
            if i:
                p.add_run().add_break(WD_BREAK.LINE)
            run = p.add_run(line)
            run.font.name = MONO
            run.font.size = Pt(7.5)
        if e.truncated:
            _para(
                d,
                shortened(e.chars),
                size=8,
                color=MUTED,
            )
    if e.image:
        w, h = e.width or 1, e.height or 1
        # Fit 16.5 x 12 cm; never enlarge beyond the image's size at 96 dpi.
        d.add_picture(io.BytesIO(e.image), width=Cm(min(16.5, 12 * w / h, w * 2.54 / 96)))
    if e.note:
        _para(d, e.note, size=8, color=MUTED, italic=True)


def _finding(d, f: FindingDoc, doc: ReportDoc) -> None:
    _heading(d, t(f"{f.ref} · {f.title}"), 2)
    cvss = "—"
    if f.cvss_score is not None:
        cvss = f"{f.cvss_score:g} (CVSS {f.cvss_version or ''})".replace(" )", ")")
    endpoint = " ".join(x for x in (f.method or "", f.endpoint or "") if x) or "—"
    rows = [
        (
            "Severity",
            f.severity
            + (
                " (set by the analyst; differs from the CVSS rating)" if f.severity_override else ""
            ),
        ),
        ("CVSS score", cvss),
        ("CVSS vector", f.cvss_vector or "—"),
        ("CWE", f.cwe or "—"),
        ("OWASP category", f.owasp or "—"),
        ("Status", f.status),
        ("Asset", f.asset or "—"),
        ("Affected endpoint", endpoint),
        ("Parameter", f.parameter or "—"),
        ("Contextual priority", f.priority or "Not scored"),
        ("Reported by", ", ".join(f.sources)),
        ("First / last seen", f"{f.first_seen} / {f.last_seen}"),
    ]
    if f.owner:
        rows.append(("Owner", f.owner))
    if f.merged:
        rows.append(("Merged duplicates", ", ".join(f.merged)))
    _tb, cells = _kv(d, rows)
    _shade(cells[1], SEVERITY_HEX.get(f.severity_key, "475569"))  # the severity value

    def part(title: str, bl: list[Block], empty: str):
        _heading(d, title, 3)
        if bl:
            _blocks(d, bl)
        else:
            _para(d, empty, size=8.5, color=MUTED)

    part("Description", f.description, "No description recorded.")
    if "reproduction" in doc.parts:
        part("Reproduction steps", f.reproduction, "No reproduction steps recorded.")
    if "business_impact" in doc.parts:
        part("Business impact", f.impact, "No business impact recorded.")
    part("Remediation", f.remediation, "No remediation recorded.")
    _heading(d, "References", 3)
    if f.references:
        for ref in f.references:
            _bullet(d, ref)
    else:
        _para(d, "None recorded.", size=8.5, color=MUTED)
    if "evidence" in doc.parts:
        _heading(d, "Technical evidence", 3)
        if f.evidence:
            for e in f.evidence:
                _evidence(d, e)
        else:
            _para(d, "No evidence was chosen for this finding.", size=8.5, color=MUTED)


def _section_body(d, doc: ReportDoc, key: str) -> None:
    if key == "scope":
        _kv(d, doc.meta["scope_summary"])
    elif key == "assets":
        if not doc.assets:
            _para(d, "No assets are linked to the findings in this report.")
        else:
            _table(
                d,
                ["Asset", "Type", "Address", "Criticality", "Exposure", "Findings"],
                [
                    [
                        a["name"],
                        a["type"],
                        a["address"],
                        a["criticality"],
                        a["exposure"],
                        a["findings"],
                    ]
                    for a in doc.assets
                ],
                [4, 2.4, 4.6, 2, 2, 2],
            )
    elif key == "statistics":
        st = doc.stats
        statuses = [k for k in st["status_labels"] if st["by_status"].get(k)]
        rows = []
        for sev, label in st["severity_labels"].items():
            rows.append(
                [label] + [st["matrix"][sev].get(k, 0) for k in statuses] + [st["by_severity"][sev]]
            )
        rows.append(["Total"] + [st["by_status"].get(k, 0) for k in statuses] + [st["total"]])
        n = len(statuses) + 2
        _table(
            d,
            ["Severity"] + [st["status_labels"][k] for k in statuses] + ["Total"],
            rows,
            [3.4] + [(17 - 3.4) / (n - 1)] * (n - 1),
            sev_col=0,
            sev_keys=list(st["severity_labels"]) + ["total"],
        )
    elif key == "risk_distribution":
        r = doc.risk
        _table(
            d,
            ["Official severity (CVSS)", "Findings"],
            [[lbl, r["by_severity"][k]] for k, lbl in doc.stats["severity_labels"].items()],
            [8, 3],
            sev_col=0,
            sev_keys=list(doc.stats["severity_labels"]),
        )
        names = {
            "P1": "P1 Immediate",
            "P2": "P2 High",
            "P3": "P3 Medium",
            "P4": "P4 Low",
            "unscored": "Not scored yet",
        }
        _table(
            d,
            ["Contextual priority (saved)", "Findings"],
            [[v, r["by_priority"].get(k, 0)] for k, v in names.items()],
            [8, 3],
        )
        _para(d, r["note"] + f" Model {r['model_version']}.", size=8, color=MUTED)
    elif key == "findings_summary":
        if not doc.findings:
            _para(d, "No findings are included in this report.")
        else:
            _table(
                d,
                ["ID", "Finding", "Severity", "CVSS", "Status", "Asset"],
                [
                    [
                        f.ref,
                        f.title,
                        f.severity,
                        f"{f.cvss_score:g}" if f.cvss_score is not None else "—",
                        f.status,
                        f.asset or "—",
                    ]
                    for f in doc.findings
                ],
                [1.8, 6.2, 2.1, 1.3, 2.2, 3.4],
                sev_col=2,
                sev_keys=[f.severity_key for f in doc.findings],
            )
    elif key == "findings":
        if not doc.findings:
            _para(d, "No findings are included in this report.")
        for f in doc.findings:
            _finding(d, f, doc)
    elif key == "remediation":
        if doc.remediation:
            _para(
                d,
                TEXT["remediation_intro"],
                size=8.5,
                color=MUTED,
            )
            _table(
                d,
                ["#", "Finding", "Severity", "Priority", "Remediation"],
                [
                    [
                        r["rank"],
                        f"{r['ref']} · {r['title']}",
                        r["severity"],
                        r["priority"] or "—",
                        r["remediation"],
                    ]
                    for r in doc.remediation
                ],
                [0.8, 5.2, 2, 2.2, 6.8],
            )
        else:
            _para(d, "No findings to remediate in this report.")
    elif key == "attack_paths":
        p = doc.paths
        _para(
            d,
            TEXT["paths_intro"],
            size=8.5,
            color=MUTED,
        )
        if not p["items"]:
            _para(
                d,
                TEXT["no_paths"],
            )
        for i, item in enumerate(p["items"], start=1):
            _heading(
                d,
                f"Path {i}: {item['status']}"
                + (f", highest severity {item['max_severity']}" if item["max_severity"] else ""),
                3,
            )
            for stp in item["steps"]:
                _bullet(d, stp)
        if p["total"] > len(p["items"]):
            _para(
                d,
                paths_shown(len(p["items"]), p["total"]),
                size=8,
                color=MUTED,
            )
    elif key == "retest_results":
        if doc.retest:
            rows = []
            for r in doc.retest:
                changed = " ".join(
                    x
                    for x in (
                        r["changed"],
                        f"by {r['by']}" if r["by"] else "",
                        f"(was {r['previous']})" if r["previous"] else "",
                    )
                    if x
                )
                rows.append(
                    [
                        f"{r['ref']} · {r['title']}",
                        r["severity"],
                        r["status"],
                        changed or "—",
                        r["note"],
                    ]
                )
            _table(
                d,
                ["Finding", "Severity", "Current status", "Changed", "Note"],
                rows,
                [5, 2, 2.6, 3.6, 3.8],
            )
        else:
            _para(d, "No findings in this report.")


def render(doc: ReportDoc) -> bytes:
    d = Document()
    _styles(d)
    m = doc.meta
    cp = d.core_properties
    cp.title = t(m["title"])[:250]
    cp.subject = m["type_label"]
    cp.author = t(m.get("prepared_by") or "VULNEX")[:250]
    cp.comments = "Generated by VULNEX ReportForge"
    cp.keywords = t(m["classification"])[:250]
    sec = d.sections[0]
    sec.page_width, sec.page_height = Cm(21), Cm(29.7)
    for side in ("left_margin", "right_margin"):
        setattr(sec, side, Cm(2))
    sec.top_margin, sec.bottom_margin = Cm(2.2), Cm(2)
    _header_footer(d, doc, sec)

    _cover(d, doc)
    d.add_page_break()
    _heading(d, "Contents", 1)
    _toc(d, [t(s.title) for s in doc.sections if s.key != "cover"])
    _para(
        d,
        "Page numbers appear when the fields are updated (in Word: select all, then F9).",
        size=8,
        color=MUTED,
        italic=True,
    )
    first = True
    for s in doc.sections:
        if s.key == "cover":
            continue
        if first:
            d.add_section(WD_SECTION.NEW_PAGE).different_first_page_header_footer = False
            first = False
        elif s.key in ("findings", "attack_paths"):
            d.add_page_break()
        _heading(d, t(s.title), 1)
        if s.key == "executive_summary":
            _para(d, doc.key_figures)
        if s.key == "conclusion" and not s.blocks:
            _para(d, doc.conclusion_figures)
        _blocks(d, s.blocks)
        _section_body(d, doc, s.key)
    if doc.ai_note:
        _heading(d, "About this report", 3)
        _para(d, doc.ai_note, size=8.5, color=MUTED)
    buf = io.BytesIO()
    d.save(buf)
    return buf.getvalue()
