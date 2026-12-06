"""Phase 10 review: regression tests for the defects found and fixed (D1–D11 in
DEVELOPMENT_STATUS.md)."""

# ruff: noqa: F811 - `team` is a pytest fixture imported from test_reports

from __future__ import annotations

import io
import struct
import uuid
import zlib

import pytest
from pypdf import PdfReader

from app.models import AIAnalysis, Report
from app.models.enums import AIAnalysisStatus, AIAnalysisType, EvidenceType
from app.services.evidence.storage import get_storage
from app.services.reportforge.document import EMBED_MAX_PIXELS, _image
from tests.test_reports import (  # noqa: F401 - `team` is a fixture
    API,
    analysis,
    new_report,
    patch,
    pdf_text,
    render,
    sections_in,
    status,
    team,
    xlsx_text,
)


def _flat(text: str) -> str:
    return " ".join(text.split())


def _section(d: dict, key: str) -> dict:
    return next(s for s in d["sections"] if s["key"] == key)


def _preview_text(c, d: dict, key: str) -> str:
    p = c.get(f"{API}/reports/{d['id']}/preview").json()
    sec = next(s for s in p["sections"] if s["key"] == key)
    return " ".join(b.get("text") or " ".join(b.get("items") or []) for b in sec["blocks"])


def _png_header(w: int, h: int) -> bytes:
    """A PNG whose header claims w×h pixels; the pixel data is never complete."""

    def chunk(kind: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + kind
            + data
            + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
        )

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(b"\0" * 64))
        + chunk(b"IEND", b"")
    )


# ------------------------------------------------- D1: template text semantics
def test_a_cleared_section_prints_the_template_which_follows_the_settings(as_user, team):
    a, people, _v, _ev = team
    c = as_user(people["tester"])
    d = new_report(c, a)
    conf = _section(d, "confidentiality")
    assert conf["body"] is None and conf["source"] == "template"
    template = conf["default_body"]
    assert "Globex Bank" in template

    # Sending the template text back unchanged keeps the template (not a copy).
    d = patch(c, d, sections=sections_in(d, confidentiality={"body": template})).json()
    assert _section(d, "confidentiality")["source"] == "template"
    # The template follows the settings.
    d = patch(c, d, settings={**d["settings"], "prepared_for": "Globex SOC"}).json()
    assert "Globex SOC" in _section(d, "confidentiality")["default_body"]
    assert "Globex SOC" in _preview_text(c, d, "confidentiality")

    # Own text replaces it; clearing it prints the template again, not nothing.
    d = patch(c, d, sections=sections_in(d, confidentiality={"body": "Our own words."})).json()
    assert _section(d, "confidentiality")["source"] == "analyst"
    assert "Our own words." in _preview_text(c, d, "confidentiality")
    d = patch(c, d, sections=sections_in(d, confidentiality={"body": ""})).json()
    conf = _section(d, "confidentiality")
    assert conf["body"] is None and conf["source"] == "template"
    text = _preview_text(c, d, "confidentiality")
    assert "Globex SOC" in text and "Our own words." not in text
    assert "Globex SOC" in _flat(pdf_text(render(c, d, "pdf")))


# --------------------------------------------- D2: long evidence text in a PDF
@pytest.mark.parametrize(
    "text",
    [
        "\n".join(f"line {i}: GET /api/orders/{i} 200" for i in range(600)),  # many short lines
        "A" * 30_000,  # one long line without spaces
    ],
    ids=["600-lines", "one-long-line"],
)
def test_long_text_evidence_renders_as_pdf(as_user, team, f, db, text):
    a, people, v, _ev = team
    log = f.evidence(a, "Server log", evidence_type=EvidenceType.LOG,
                     vulnerability_id=v["idor"].id, content_text=text)  # fmt: skip
    db.commit()
    c = as_user(people["tester"])
    d = new_report(c, a)
    idor = next(x for x in d["findings"] if x["id"] == str(v["idor"].id))
    assert any(e["id"] == str(log.id) and e["selected"] for e in idor["evidence"])
    for chars in (3000, 20_000):
        d = patch(c, d, settings={**d["settings"], "evidence_chars": chars}).json()
        pdf = render(c, d, "pdf")  # used to fail: one table cell taller than a page
        assert len(PdfReader(io.BytesIO(pdf)).pages) >= 3


# ------------------------------------------------- D3: huge images, previews
def test_images_over_the_pixel_cap_are_not_decoded(as_user, team, f, db, monkeypatch):
    a, people, v, _ev = team
    huge = f.evidence(a, "Huge screenshot", evidence_type=EvidenceType.SCREENSHOT,
                      vulnerability_id=v["sqli"].id, content_text=None, mime_type="image/png",
                      storage_key=get_storage().put(_png_header(9000, 9000)))  # fmt: skip
    bomb = f.evidence(a, "Bomb", evidence_type=EvidenceType.SCREENSHOT,
                      vulnerability_id=v["sqli"].id, content_text=None, mime_type="image/png",
                      storage_key=get_storage().put(_png_header(30_000, 30_000)))  # fmt: skip
    db.commit()
    assert 9000 * 9000 > EMBED_MAX_PIXELS
    # The header is enough: nothing is decoded.
    from PIL import ImageFile

    def no_decoding(self):
        raise AssertionError("image data was decoded")

    monkeypatch.setattr(ImageFile.ImageFile, "load", no_decoding)
    for data in (_png_header(9000, 9000), _png_header(30_000, 30_000)):
        got, why = _image(data)
        assert got is None and "larger than reports embed" in why
    monkeypatch.undo()

    c = as_user(people["tester"])
    d = new_report(c, a)
    sqli = next(x for x in d["findings"] if x["id"] == str(v["sqli"].id))
    chosen = {e["id"] for e in sqli["evidence"] if e["selected"]}
    assert {str(huge.id), str(bomb.id)} <= chosen
    p = c.get(f"{API}/reports/{d['id']}/preview").json()
    notes = {e["title"]: e["note"] for x in p["findings"] for e in x["evidence"]}
    assert "larger than reports embed" in notes["Huge screenshot"]
    assert "larger than reports embed" in notes["Bomb"]
    assert sum("larger than reports embed" in w for w in p["warnings"]) == 2
    pdf = render(c, d, "pdf")
    assert sum(len(pg.images) for pg in PdfReader(io.BytesIO(pdf)).pages) == 1  # the small one


def test_the_preview_checks_images_without_decoding_them(as_user, team, monkeypatch):
    a, people, _v, ev = team
    c = as_user(people["tester"])
    d = new_report(c, a)
    from PIL import ImageFile

    def no_decoding(self):
        raise AssertionError("the preview decoded an image")

    monkeypatch.setattr(ImageFile.ImageFile, "load", no_decoding)
    p = c.get(f"{API}/reports/{d['id']}/preview")
    assert p.status_code == 200, p.text
    shot = next(e for x in p.json()["findings"] for e in x["evidence"]
                if e["id"] == str(ev["shot"].id))  # fmt: skip
    assert shot["note"] == "Image shown in the exported files."


def test_the_preview_finds_a_jpeg_header_behind_large_metadata(as_user, team, f, db):
    """Headers are read from the first 256 KB; a header further in falls back to the file."""
    from PIL import Image

    a, people, v, _ev = team
    buf = io.BytesIO()
    Image.new("RGB", (64, 48), (200, 10, 10)).save(buf, "JPEG")
    jpeg = buf.getvalue()
    app = b"\xff\xe2" + struct.pack(">H", 65535) + b"\0" * 65533  # an APP2 segment
    padded = jpeg[:2] + app * 5 + jpeg[2:]  # ~320 KB of metadata before the frame header
    shot = f.evidence(a, "Phone photo", evidence_type=EvidenceType.SCREENSHOT,
                      vulnerability_id=v["sqli"].id, content_text=None, mime_type="image/jpeg",
                      storage_key=get_storage().put(padded))  # fmt: skip
    db.commit()
    c = as_user(people["tester"])
    d = new_report(c, a)
    p = c.get(f"{API}/reports/{d['id']}/preview").json()
    got = next(e for x in p["findings"] for e in x["evidence"] if e["id"] == str(shot.id))
    assert got["note"] == "Image shown in the exported files."
    assert not any("Phone photo" in w for w in p["warnings"])


# ------------------------------------------- D4: final reports that drifted
def test_a_final_report_that_changed_since_approval_says_so(as_user, team, db):
    a, people, v, _ev = team
    tom, rae, lea = (as_user(people[k]) for k in ("tester", "reviewer", "lead"))
    d = new_report(tom, a)
    d = status(rae, d, "final").json()
    db.expire_all()
    assert (db.get(Report, uuid.UUID(d["id"])).content or {}).get("final_fingerprint")

    # Unchanged: no warning, in the preview or the files.
    p = rae.get(f"{API}/reports/{d['id']}/preview").json()
    assert not p["meta"]["changed_since_final"] and not p["meta"]["watermark"]
    assert not any("changed after" in w for w in p["warnings"])
    assert "approved version" not in _flat(pdf_text(render(rae, d, "pdf")))

    assert not rae.get(f"{API}/reports/{d['id']}").json()["changed_since_final"]

    # The finding changes in VulnIQ after approval.
    v["idor"].description = "Rewritten after the report was approved."
    db.commit()
    seen = rae.get(f"{API}/reports/{d['id']}").json()
    assert seen["changed_since_final"]
    assert any("changed after it was approved" in w for w in seen["warnings"])
    p = rae.get(f"{API}/reports/{d['id']}/preview").json()
    assert p["meta"]["changed_since_final"] and p["meta"]["watermark"]
    assert p["meta"]["watermark_text"] == "CHANGED SINCE APPROVAL"
    assert any("changed after it was approved" in w for w in p["warnings"])
    text = _flat(pdf_text(render(rae, d, "pdf")))
    assert "changed since approval, not the approved version" in text
    assert "Final, changed since approval" in xlsx_text(render(rae, d, "xlsx"))

    # Reopening forgets the approved fingerprint; approving again records a new one.
    d = rae.get(f"{API}/reports/{d['id']}").json()
    d = status(lea, d, "draft", note="Description rewritten").json()
    db.expire_all()
    assert "final_fingerprint" not in (db.get(Report, uuid.UUID(d["id"])).content or {})
    d = status(rae, d, "final").json()
    p = rae.get(f"{API}/reports/{d['id']}/preview").json()
    assert not p["meta"]["changed_since_final"]


def test_a_draft_is_marked_not_final_rather_than_changed(as_user, team):
    a, people, _v, _ev = team
    c = as_user(people["tester"])
    d = new_report(c, a)
    p = c.get(f"{API}/reports/{d['id']}/preview").json()
    assert p["meta"]["watermark"] and not p["meta"]["changed_since_final"]
    assert p["meta"]["status_note"] == "Draft — this version has not been approved as final."
    text = _flat(pdf_text(render(c, d, "pdf")))
    assert "Draft, not final" in text and "approved version" not in text


# ------------------------------- D5: drafting from an analysis of several findings
def test_a_finding_field_draft_uses_only_what_the_analysis_says_about_that_finding(
    as_user, team, db
):
    a, people, v, _ev = team
    c = as_user(people["tester"])
    d = new_report(c, a)
    # Its facts and recommendations cite only the IDOR finding.
    an = analysis(db, a, AIAnalysisType.REMEDIATION, [v["idor"], v["sqli"]], people["tester"])
    url = f"{API}/reports/{d['id']}/ai-draft"
    r = c.post(url, json={"base_version": d["version"], "analysis_id": str(an.id),
                          "finding_id": str(v["sqli"].id), "field": "remediation"})  # fmt: skip
    assert r.status_code == 422 and "nothing specific" in r.json()["error"]["message"]
    d = c.post(url, json={"base_version": d["version"], "analysis_id": str(an.id),
                          "finding_id": str(v["idor"].id), "field": "remediation"}).json()  # fmt: skip
    text = next(x for x in d["findings"] if x["id"] == str(v["idor"].id))["overrides"][
        "remediation"
    ]["text"]
    assert "Enforce ownership" in text
    assert "Access-control weaknesses expose" not in text  # the overall summary is left out


# ------------------------------------------- D9: unreadable stored analyses
def test_an_unreadable_analysis_is_refused_cleanly(as_user, team, db):
    a, people, v, _ev = team
    c = as_user(people["tester"])
    d = new_report(c, a)
    an = analysis(db, a, AIAnalysisType.REMEDIATION, [v["idor"]], people["tester"])
    an.output = {**an.output, "analysis": {"summary": 5}}
    db.commit()
    r = c.post(f"{API}/reports/{d['id']}/ai-draft",
               json={"base_version": d["version"], "analysis_id": str(an.id),
                     "finding_id": str(v["idor"].id), "field": "remediation"})  # fmt: skip
    assert r.status_code == 409 and "Run it again" in r.json()["error"]["message"]
    assert db.get(AIAnalysis, an.id).status == AIAnalysisStatus.SUCCEEDED


# -------------------------------- D10: automatic evidence needs text to show
def test_text_evidence_without_text_is_not_chosen_automatically(as_user, team, f, db):
    a, people, v, ev = team
    empty = f.evidence(a, "Empty note", vulnerability_id=v["sqli"].id, content_text=None)
    db.commit()
    c = as_user(people["tester"])
    d = new_report(c, a)
    sqli = next(x for x in d["findings"] if x["id"] == str(v["sqli"].id))
    chosen = {e["id"] for e in sqli["evidence"] if e["selected"]}
    assert str(empty.id) not in chosen and str(ev["secret"].id) not in chosen


# ------------------------------------ D6: section text is masked for observers
def test_section_text_is_masked_for_people_who_may_not_reveal_evidence(as_user, team):
    a, people, _v, _ev = team
    tom, obs = as_user(people["tester"]), as_user(people["observer"])
    d = new_report(tom, a)
    token = "abcdefghijklmnopqrstuvwxyz012345"
    d = patch(
        tom, d, sections=sections_in(d, scope={"body": f"Authorization: Bearer {token}"})
    ).json()
    assert token in _section(d, "scope")["body"]  # the author sees what they wrote
    seen = obs.get(f"{API}/reports/{d['id']}").json()
    assert token not in _section(seen, "scope")["body"]
    assert token not in _flat(pdf_text(render(tom, d, "pdf")))  # files are always masked


# -------------------------------------------- D11: long evidence lists
def test_the_editor_lists_chosen_and_newest_evidence_with_the_total(as_user, team, f, db):
    a, people, v, _ev = team
    for i in range(30):
        f.evidence(a, f"Request {i}", vulnerability_id=v["idor"].id, content_text=f"GET /{i}")
    db.commit()
    c = as_user(people["tester"])
    d = new_report(c, a)
    idor = next(x for x in d["findings"] if x["id"] == str(v["idor"].id))
    assert idor["evidence_total"] > len(idor["evidence"])
    assert sum(not e["selected"] for e in idor["evidence"]) == 25
    # Everything chosen for the report is listed, even when older than the rest.
    oldest = f.evidence(a, "Oldest", vulnerability_id=v["idor"].id, content_text="GET /old")
    oldest.created_at = oldest.created_at.replace(year=2001)
    db.commit()
    d = c.post(f"{API}/reports/{d['id']}/findings/{v['idor'].id}/evidence",
               json={"base_version": d["version"], "add": [str(oldest.id)]}).json()  # fmt: skip
    idor = next(x for x in d["findings"] if x["id"] == str(v["idor"].id))
    listed = {e["id"]: e["selected"] for e in idor["evidence"]}
    assert listed.get(str(oldest.id)) is True


# --------------------------------------------- D8: references are masked
def test_credentials_in_references_are_masked(as_user, team, db):
    a, people, v, _ev = team
    v["idor"].references = ["https://admin:pa55w0rd-xyz@intranet.example.test/wiki"]
    db.commit()
    c = as_user(people["tester"])
    d = new_report(c, a)
    for fmt in ("pdf", "xlsx"):
        data = render(c, d, fmt)
        text = pdf_text(data) if fmt == "pdf" else xlsx_text(data)
        assert "pa55w0rd-xyz" not in text and "intranet.example.test" in _flat(text)
