"""PDF rendering with ReportLab (platypus).

Every piece of text from the database goes through `esc()`: ReportLab's
Paragraph understands a small markup language (including <img src=...>, which
would read files from the server), so nothing user-supplied may reach it raw.
"""

from __future__ import annotations

import io
import os
from xml.sax.saxutils import escape

from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.shapes import Drawing, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm, mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas as rl_canvas
from reportlab.platypus import (
    BaseDocTemplate,
    CondPageBreak,
    Frame,
    Image,
    KeepTogether,
    NextPageTemplate,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.tableofcontents import TableOfContents

from app.core.config import get_settings
from app.services.reportforge.document import (
    TEXT,
    Block,
    EvidenceDoc,
    FindingDoc,
    ReportDoc,
    evidence_label,
    generated_line,
    paths_shown,
    shortened,
)

NAVY = colors.HexColor("#0B1F3A")
ACCENT = colors.HexColor("#1D4ED8")
MUTED = colors.HexColor("#475569")
LINE = colors.HexColor("#CBD5E1")
SOFT = colors.HexColor("#F1F5F9")
SEVERITY = {
    "critical": colors.HexColor("#EF4444"),
    "high": colors.HexColor("#F97316"),
    "medium": colors.HexColor("#EAB308"),
    "low": colors.HexColor("#22C55E"),
    "info": colors.HexColor("#3B82F6"),
}
_FONTS: dict[str, str] = {}
_EXCERPT_LINES = 60  # lines per excerpt paragraph


def _fonts() -> dict[str, str]:
    """A Unicode TrueType font when one is available (DejaVu: Docker installs it),
    else ReportLab's bundled Vera. Registered once per process."""
    if _FONTS:
        return _FONTS
    configured = get_settings().report_font_dir
    candidates = [configured] if configured else []
    candidates += ["/usr/share/fonts/truetype/dejavu", "/usr/share/fonts/dejavu"]
    for d in candidates:
        files = {
            "regular": os.path.join(d, "DejaVuSans.ttf"),
            "bold": os.path.join(d, "DejaVuSans-Bold.ttf"),
            "mono": os.path.join(d, "DejaVuSansMono.ttf"),
        }
        if all(os.path.isfile(f) for f in files.values()):
            pdfmetrics.registerFont(TTFont("VX", files["regular"]))
            pdfmetrics.registerFont(TTFont("VX-Bold", files["bold"]))
            pdfmetrics.registerFont(TTFont("VX-Mono", files["mono"]))
            break
    else:
        import reportlab

        base = os.path.join(os.path.dirname(reportlab.__file__), "fonts")
        pdfmetrics.registerFont(TTFont("VX", os.path.join(base, "Vera.ttf")))
        pdfmetrics.registerFont(TTFont("VX-Bold", os.path.join(base, "VeraBd.ttf")))
        pdfmetrics.registerFont(TTFont("VX-Mono", os.path.join(base, "Vera.ttf")))
    pdfmetrics.registerFontFamily(
        "VX", normal="VX", bold="VX-Bold", italic="VX", boldItalic="VX-Bold"
    )
    _FONTS.update(regular="VX", bold="VX-Bold", mono="VX-Mono")
    return _FONTS


def esc(text: str | None) -> str:
    return escape(text or "")


def _styles():
    f = _fonts()
    base = getSampleStyleSheet()
    s = {
        "body": ParagraphStyle(
            "body",
            parent=base["BodyText"],
            fontName=f["regular"],
            fontSize=9.5,
            leading=13.5,
            spaceAfter=5,
            textColor=colors.HexColor("#0F172A"),
        ),
        "bullet": ParagraphStyle(
            "bullet",
            fontName=f["regular"],
            fontSize=9.5,
            leading=13.5,
            leftIndent=12,
            bulletIndent=2,
            spaceAfter=2,
        ),
        "h1": ParagraphStyle(
            "h1",
            fontName=f["bold"],
            fontSize=16,
            leading=20,
            textColor=NAVY,
            spaceBefore=6,
            spaceAfter=10,
        ),
        "h2": ParagraphStyle(
            "h2",
            fontName=f["bold"],
            fontSize=12.5,
            leading=16,
            textColor=NAVY,
            spaceBefore=10,
            spaceAfter=6,
        ),
        "h3": ParagraphStyle(
            "h3",
            fontName=f["bold"],
            fontSize=10,
            leading=13,
            textColor=ACCENT,
            spaceBefore=8,
            spaceAfter=3,
        ),
        "small": ParagraphStyle(
            "small", fontName=f["regular"], fontSize=8, leading=10.5, textColor=MUTED
        ),
        "cell": ParagraphStyle("cell", fontName=f["regular"], fontSize=8.5, leading=11),
        "cellb": ParagraphStyle("cellb", fontName=f["bold"], fontSize=8.5, leading=11),
        "cellw": ParagraphStyle(
            "cellw", fontName=f["bold"], fontSize=8.5, leading=11, textColor=colors.white
        ),
        "mono": ParagraphStyle(
            "mono", fontName=f["mono"], fontSize=7.5, leading=9.5, wordWrap="CJK"
        ),
        "excerpt": ParagraphStyle(
            "excerpt",
            fontName=f["mono"],
            fontSize=7.5,
            leading=9.5,
            wordWrap="CJK",
            backColor=SOFT,
            borderColor=LINE,
            borderWidth=0.4,
            borderPadding=5,
            leftIndent=5,
            rightIndent=5,
            spaceBefore=4,
            spaceAfter=6,
        ),
        "toc0": ParagraphStyle("toc0", fontName=f["regular"], fontSize=10, leading=15),
        "toc1": ParagraphStyle(
            "toc1", fontName=f["regular"], fontSize=8.5, leading=12, leftIndent=14, textColor=MUTED
        ),
        "cover_title": ParagraphStyle(
            "ct", fontName=f["bold"], fontSize=26, leading=31, textColor=colors.white
        ),
        "cover_sub": ParagraphStyle(
            "cs",
            fontName=f["regular"],
            fontSize=13,
            leading=17,
            textColor=colors.HexColor("#CBD5E1"),
        ),
        "center": ParagraphStyle(
            "center",
            fontName=f["regular"],
            fontSize=9,
            leading=12,
            alignment=TA_CENTER,
            textColor=MUTED,
        ),
    }
    return s


class _NumberedCanvas(rl_canvas.Canvas):
    """Writes "Page x of y" once the page count is known."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved: list[dict] = []

    def showPage(self):  # noqa: N802 - ReportLab API
        self._saved.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._saved)
        for state in self._saved:
            self.__dict__.update(state)
            if self._pageNumber > 1:
                self.setFont(_fonts()["regular"], 7.5)
                self.setFillColor(MUTED)
                self.drawRightString(
                    A4[0] - 2 * cm, 1.2 * cm, f"Page {self._pageNumber} of {total}"
                )
            super().showPage()
        super().save()


class _Doc(BaseDocTemplate):
    def __init__(self, buf, doc: ReportDoc):
        super().__init__(
            buf,
            pagesize=A4,
            leftMargin=2 * cm,
            rightMargin=2 * cm,
            topMargin=2.2 * cm,
            bottomMargin=2 * cm,
            title=doc.meta["title"],
            author=doc.meta.get("prepared_by") or "VULNEX",
            subject=doc.meta["type_label"],
            creator="VULNEX ReportForge",
            invariant=1,
        )
        self.report = doc
        frame = Frame(self.leftMargin, self.bottomMargin, self.width, self.height, id="body")
        self.addPageTemplates(
            [
                PageTemplate(id="cover", frames=[frame], onPage=self._cover_page),
                PageTemplate(id="body", frames=[frame], onPage=self._body_page),
            ]
        )

    def afterFlowable(self, flowable):  # noqa: N802 - ReportLab API
        level = getattr(flowable, "_toc_level", None)
        if level is not None:
            # getPlainText() undoes the escaping, and the contents page parses
            # its entries as markup again: escape once more (else a finding
            # titled <img src=...> would make ReportLab open a server file).
            text = esc(flowable.getPlainText())
            key = f"h{id(flowable)}"
            self.canv.bookmarkPage(key)
            self.notify("TOCEntry", (level, text, self.page, key))

    def _watermark(self, c):
        if not self.report.meta["watermark"]:
            return
        c.saveState()
        c.setFont(_fonts()["bold"], 70)
        c.setFillColor(colors.HexColor("#94A3B8"))
        c.setFillAlpha(0.13)
        c.translate(A4[0] / 2, A4[1] / 2)
        c.rotate(40)
        text = self.report.meta.get("watermark_text") or self.report.meta["status_label"].upper()
        c.setFont(_fonts()["bold"], min(70, int(1100 / max(len(text), 1))))
        c.drawCentredString(0, 0, text)
        c.restoreState()

    def _cover_page(self, c, _doc):
        m = self.report.meta
        c.saveState()
        c.setFillColor(NAVY)
        c.rect(0, A4[1] - 11 * cm, A4[0], 11 * cm, stroke=0, fill=1)
        c.setFillColor(ACCENT)
        c.rect(0, A4[1] - 11.25 * cm, A4[0], 0.25 * cm, stroke=0, fill=1)
        c.setFillColor(colors.HexColor("#93C5FD"))
        c.setFont(_fonts()["bold"], 9)
        c.drawString(2 * cm, A4[1] - 2 * cm, "VULNEX · REPORTFORGE")
        c.setFillColor(colors.HexColor("#FCA5A5"))
        c.drawRightString(A4[0] - 2 * cm, A4[1] - 2 * cm, m["classification"].upper())
        c.restoreState()
        self._watermark(c)

    def _body_page(self, c, _doc):
        m = self.report.meta
        c.saveState()
        f = _fonts()
        c.setStrokeColor(LINE)
        c.setLineWidth(0.5)
        c.line(2 * cm, A4[1] - 1.5 * cm, A4[0] - 2 * cm, A4[1] - 1.5 * cm)
        c.setFont(f["regular"], 7.5)
        c.setFillColor(MUTED)
        c.drawString(2 * cm, A4[1] - 1.3 * cm, m["title"][:95])
        c.setFillColor(colors.HexColor("#B91C1C"))
        c.drawRightString(A4[0] - 2 * cm, A4[1] - 1.3 * cm, m["classification"].upper()[:40])
        c.setFillColor(MUTED)
        c.drawString(
            2 * cm,
            1.2 * cm,
            f"{m['client'][:60]} · version {m['document_version']}"
            + (
                ""
                if not m["watermark"]
                else " · changed since approval, not the approved version"
                if m.get("changed_since_final")
                else f" · {m['status_label']}, not final"
            ),
        )
        c.restoreState()
        self._watermark(c)


def _heading(text: str, style, level: int | None):
    p = Paragraph(esc(text), style)
    if level is not None:
        p._toc_level = level  # type: ignore[attr-defined]
    return p


def _blocks(bl: list[Block], s) -> list:
    out = []
    for b in bl:
        if b.kind == "li":
            out.append(Paragraph(esc(b.text), s["bullet"], bulletText="•"))
        else:
            out.append(Paragraph(esc(b.text), s["body"]))
    return out


def _table(rows, widths, s, *, header=True, zebra=True, extra=()):
    t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    style = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.4, LINE),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]
    if header:
        style.append(("BACKGROUND", (0, 0), (-1, 0), NAVY))
    if zebra:
        for i in range(1 if header else 0, len(rows)):
            if i % 2 == 0:
                style.append(("BACKGROUND", (0, i), (-1, i), SOFT))
    style.extend(extra)
    t.setStyle(TableStyle(style))
    return t


def _p(text, style) -> Paragraph:
    return Paragraph(esc(str(text) if text is not None else ""), style)


def _sev_cell(f_key: str, label: str, s) -> tuple[Paragraph, tuple]:
    return _p(label, s["cellw"]), SEVERITY.get(f_key, MUTED)


# --------------------------------------------------------------- sections
def _cover(doc: ReportDoc, s) -> list:
    m = doc.meta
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
    meta = Table(
        [[_p(k, s["cellb"]), _p(v, s["cell"])] for k, v in rows],
        colWidths=[4.2 * cm, 12.8 * cm],
    )
    meta.setStyle(
        TableStyle(
            [
                ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    out = [
        Spacer(1, 2.6 * cm),
        Paragraph(esc(m["title"]), s["cover_title"]),
        Spacer(1, 0.4 * cm),
        Paragraph(esc(m["type_label"]), s["cover_sub"]),
        Spacer(1, 5.2 * cm),
        meta,
        Spacer(1, 0.8 * cm),
    ]
    if m.get("status_note"):
        out.append(
            _p(
                m["status_note"],
                ParagraphStyle("w", parent=s["center"], textColor=colors.HexColor("#B91C1C")),
            )
        )
    out.append(
        _p(
            generated_line(m),
            s["center"],
        )
    )
    return out


def _key_values(rows: list[tuple[str, str]], s) -> Table:
    t = Table(
        [[_p(k, s["cellb"]), _p(v, s["cell"])] for k, v in rows], colWidths=[4.5 * cm, 12.5 * cm]
    )
    t.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.4, LINE),
                ("BACKGROUND", (0, 0), (0, -1), SOFT),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    return t


def _stats(doc: ReportDoc, s) -> list:
    st = doc.stats
    statuses = [k for k in st["status_labels"] if st["by_status"].get(k)]
    head = (
        [_p("Severity", s["cellw"])]
        + [_p(st["status_labels"][k], s["cellw"]) for k in statuses]
        + [_p("Total", s["cellw"])]
    )
    rows = [head]
    extra = []
    for i, (sev, label) in enumerate(st["severity_labels"].items(), start=1):
        rows.append(
            [_p(label, s["cellw"])]
            + [_p(st["matrix"][sev].get(k, 0), s["cell"]) for k in statuses]
            + [_p(st["by_severity"][sev], s["cellb"])]
        )
        extra.append(("BACKGROUND", (0, i), (0, i), SEVERITY[sev]))
    rows.append(
        [_p("Total", s["cellb"])]
        + [_p(st["by_status"].get(k, 0), s["cellb"]) for k in statuses]
        + [_p(st["total"], s["cellb"])]
    )
    n = len(head)
    widths = [3.4 * cm] + [(17 * cm - 3.4 * cm) / (n - 1)] * (n - 1)
    return [_table(rows, widths, s, zebra=False, extra=extra)]


def _risk(doc: ReportDoc, s) -> list:
    r = doc.risk
    labels = list(doc.stats["severity_labels"].values())
    values = [r["by_severity"][k] for k in doc.stats["severity_labels"]]
    d = Drawing(17 * cm, 6 * cm)
    ch = VerticalBarChart()
    ch.x, ch.y, ch.width, ch.height = 1.2 * cm, 1 * cm, 15 * cm, 4.4 * cm
    ch.data = [values]
    ch.categoryAxis.categoryNames = labels
    ch.categoryAxis.labels.fontName = _fonts()["regular"]
    ch.categoryAxis.labels.fontSize = 8
    ch.valueAxis.labels.fontName = _fonts()["regular"]
    ch.valueAxis.labels.fontSize = 8
    ch.valueAxis.valueMin = 0
    top = max(values or [0])
    ch.valueAxis.valueMax = max(top + 1, 4)
    ch.valueAxis.valueStep = max(1, round((top + 1) / 4))
    ch.barWidth = 0.9 * cm
    ch.strokeColor = colors.white
    for i, key in enumerate(doc.stats["severity_labels"]):
        ch.bars[(0, i)].fillColor = SEVERITY[key]
        ch.bars[(0, i)].strokeColor = SEVERITY[key]
    d.add(ch)
    d.add(
        String(
            1.2 * cm,
            5.6 * cm,
            "Findings by official severity (CVSS)",
            fontName=_fonts()["bold"],
            fontSize=9,
            fillColor=NAVY,
        )
    )
    pr = r["by_priority"]
    prio_rows = [[_p("Contextual priority (saved)", s["cellw"]), _p("Findings", s["cellw"])]]
    names = {
        "P1": "P1 Immediate",
        "P2": "P2 High",
        "P3": "P3 Medium",
        "P4": "P4 Low",
        "unscored": "Not scored yet",
    }
    for k, label in names.items():
        prio_rows.append([_p(label, s["cell"]), _p(pr.get(k, 0), s["cell"])])
    return [
        d,
        Spacer(1, 0.3 * cm),
        _table(prio_rows, [8 * cm, 3 * cm], s),
        Spacer(1, 0.2 * cm),
        _p(r["note"] + f" Model {r['model_version']}.", s["small"]),
    ]


def _assets(doc: ReportDoc, s) -> list:
    if not doc.assets:
        return [_p("No assets are linked to the findings in this report.", s["body"])]
    rows = [
        [
            _p(h, s["cellw"])
            for h in ("Asset", "Type", "Address", "Criticality", "Exposure", "Findings")
        ]
    ]
    for a in doc.assets:
        rows.append(
            [
                _p(a["name"], s["cell"]),
                _p(a["type"], s["cell"]),
                _p(a["address"], s["mono"]),
                _p(a["criticality"], s["cell"]),
                _p(a["exposure"], s["cell"]),
                _p(a["findings"], s["cell"]),
            ]
        )
    return [_table(rows, [4 * cm, 2.4 * cm, 4.6 * cm, 2 * cm, 2 * cm, 2 * cm], s)]


def _summary(doc: ReportDoc, s) -> list:
    if not doc.findings:
        return [_p("No findings are included in this report.", s["body"])]
    rows = [[_p(h, s["cellw"]) for h in ("ID", "Finding", "Severity", "CVSS", "Status", "Asset")]]
    extra = []
    for i, f in enumerate(doc.findings, start=1):
        cell, color = _sev_cell(f.severity_key, f.severity, s)
        rows.append(
            [
                _p(f.ref, s["cellb"]),
                _p(f.title, s["cell"]),
                cell,
                _p(f"{f.cvss_score:g}" if f.cvss_score is not None else "—", s["cell"]),
                _p(f.status, s["cell"]),
                _p(f.asset or "—", s["cell"]),
            ]
        )
        extra.append(("BACKGROUND", (2, i), (2, i), color))
    return [
        _table(rows, [1.8 * cm, 6.2 * cm, 2.1 * cm, 1.3 * cm, 2.2 * cm, 3.4 * cm], s, extra=extra)
    ]


def _evidence(e: EvidenceDoc, s) -> list:
    label = evidence_label(e)
    out: list = [_p(label, s["cellb"])]
    if e.captured_at:
        out.append(_p(f"Captured {e.captured_at}", s["small"]))
    if e.text is not None:
        # Paragraphs, not a table cell: a cell can't continue on the next page,
        # so a long log in one cell made the whole export fail.
        lines = e.text.split("\n") or [""]
        for i in range(0, len(lines), _EXCERPT_LINES):
            chunk = "\n".join(lines[i : i + _EXCERPT_LINES])
            text = esc(chunk).replace("\n", "<br/>").replace("  ", "&nbsp; ")
            out.append(Paragraph(text or "&nbsp;", s["excerpt"]))
        if e.truncated:
            out.append(
                _p(
                    shortened(e.chars),
                    s["small"],
                )
            )
    if e.image and e.width and e.height:
        # Fit 17 x 12 cm; never enlarge beyond the image's size at 96 dpi.
        scale = min(17 * cm / e.width, 12 * cm / e.height, 0.75)
        img = Image(io.BytesIO(e.image), width=e.width * scale, height=e.height * scale)
        img.hAlign = "LEFT"
        out = [KeepTogether([*out, img])]
    if e.note:
        out.append(_p(e.note, s["small"]))
    out.append(Spacer(1, 2 * mm))
    return out


def _finding(f: FindingDoc, doc: ReportDoc, s) -> list:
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
    head = _heading(f"{f.ref} · {f.title}", s["h2"], 1)
    sev = Table([[_p(f.severity.upper(), s["cellw"])]], colWidths=[3 * cm])
    sev.setStyle(
        TableStyle([("BACKGROUND", (0, 0), (-1, -1), SEVERITY.get(f.severity_key, MUTED))])
    )
    out: list = [
        CondPageBreak(6 * cm),
        KeepTogether([head, sev, Spacer(1, 2 * mm)]),
        _key_values(rows, s),
    ]

    def part(title: str, bl: list[Block], empty: str):
        out.append(_p(title, s["h3"]))
        out.extend(_blocks(bl, s) or [_p(empty, s["small"])])

    part("Description", f.description, "No description recorded.")
    if "reproduction" in doc.parts:
        part("Reproduction steps", f.reproduction, "No reproduction steps recorded.")
    if "business_impact" in doc.parts:
        part("Business impact", f.impact, "No business impact recorded.")
    part("Remediation", f.remediation, "No remediation recorded.")
    out.append(_p("References", s["h3"]))
    if f.references:
        out.extend(Paragraph(esc(r), s["bullet"], bulletText="•") for r in f.references)
    else:
        out.append(_p("None recorded.", s["small"]))
    if "evidence" in doc.parts:
        out.append(_p("Technical evidence", s["h3"]))
        if f.evidence:
            for e in f.evidence:
                out.extend(_evidence(e, s))
        else:
            out.append(_p("No evidence was chosen for this finding.", s["small"]))
    out.append(Spacer(1, 4 * mm))
    return out


def _paths(doc: ReportDoc, s) -> list:
    p = doc.paths
    out = [
        _p(
            TEXT["paths_intro"],
            s["small"],
        ),
        Spacer(1, 2 * mm),
    ]
    if not p["items"]:
        out.append(
            _p(
                TEXT["no_paths"],
                s["body"],
            )
        )
        return out
    for i, item in enumerate(p["items"], start=1):
        out.append(
            _p(
                f"Path {i}: {item['status']}"
                + (f", highest severity {item['max_severity']}" if item["max_severity"] else ""),
                s["h3"],
            )
        )
        out.extend(Paragraph(esc(st), s["bullet"], bulletText="•") for st in item["steps"])
    if p["total"] > len(p["items"]):
        out.append(
            _p(
                paths_shown(len(p["items"]), p["total"]),
                s["small"],
            )
        )
    return out


def _remediation(doc: ReportDoc, s) -> list:
    if not doc.remediation:
        return [_p("No findings to remediate in this report.", s["body"])]
    rows = [[_p(h, s["cellw"]) for h in ("#", "Finding", "Severity", "Priority", "Remediation")]]
    for r in doc.remediation:
        rows.append(
            [
                _p(r["rank"], s["cell"]),
                _p(f"{r['ref']} · {r['title']}", s["cell"]),
                _p(r["severity"], s["cell"]),
                _p(r["priority"] or "—", s["cell"]),
                _p(r["remediation"], s["cell"]),
            ]
        )
    return [
        _p(
            TEXT["remediation_intro"],
            s["small"],
        ),
        Spacer(1, 2 * mm),
        _table(rows, [0.8 * cm, 5.2 * cm, 2 * cm, 2.2 * cm, 6.8 * cm], s),
    ]


def _retest(doc: ReportDoc, s) -> list:
    if not doc.retest:
        return [_p("No findings in this report.", s["body"])]
    rows = [
        [_p(h, s["cellw"]) for h in ("Finding", "Severity", "Current status", "Changed", "Note")]
    ]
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
                _p(f"{r['ref']} · {r['title']}", s["cell"]),
                _p(r["severity"], s["cell"]),
                _p(r["status"], s["cellb"]),
                _p(changed or "—", s["cell"]),
                _p(r["note"] or "", s["cell"]),
            ]
        )
    return [_table(rows, [5 * cm, 2 * cm, 2.6 * cm, 3.6 * cm, 3.8 * cm], s)]


def render(doc: ReportDoc) -> bytes:
    s = _styles()
    buf = io.BytesIO()
    pdf = _Doc(buf, doc)
    story: list = [NextPageTemplate("body")]
    story += _cover(doc, s)
    story.append(PageBreak())
    toc = TableOfContents()
    toc.levelStyles = [s["toc0"], s["toc1"]]
    story += [Paragraph("Contents", s["h1"]), toc, PageBreak()]
    for sec in doc.sections:
        if sec.key == "cover":
            continue
        story.append(CondPageBreak(5 * cm))
        story.append(_heading(sec.title, s["h1"], 0))
        if sec.key == "executive_summary":
            story.append(_p(doc.key_figures, s["body"]))
        if sec.key == "conclusion" and not sec.blocks:
            story.append(_p(doc.conclusion_figures, s["body"]))
        story += _blocks(sec.blocks, s)
        if sec.key == "scope":
            story += [Spacer(1, 2 * mm), _key_values(doc.meta["scope_summary"], s)]
        elif sec.key == "assets":
            story += _assets(doc, s)
        elif sec.key == "statistics":
            story += _stats(doc, s)
        elif sec.key == "risk_distribution":
            story += _risk(doc, s)
        elif sec.key == "findings_summary":
            story += _summary(doc, s)
        elif sec.key == "findings":
            if not doc.findings:
                story.append(_p("No findings are included in this report.", s["body"]))
            for f in doc.findings:
                story += _finding(f, doc, s)
        elif sec.key == "remediation":
            story += _remediation(doc, s)
        elif sec.key == "attack_paths":
            story += _paths(doc, s)
        elif sec.key == "retest_results":
            story += _retest(doc, s)
        story.append(Spacer(1, 4 * mm))
    if doc.ai_note:
        story += [_p("About this report", s["h3"]), _p(doc.ai_note, s["small"])]
    pdf.multiBuild(story, canvasmaker=_NumberedCanvas)
    return buf.getvalue()
