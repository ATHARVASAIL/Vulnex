"""Phase 10: ReportForge — report types and defaults, the editable section tree,
finding selection, per-report wording, evidence choice, AI drafts, the status
workflow, rights and isolation, rendering safety (markup, formulas, masking),
images, issued files, and golden files for the document model and all three
formats.

Golden files live in tests/golden/reportforge/; regenerate them after an
intended change with UPDATE_GOLDEN=1 and review the diff.
"""

from __future__ import annotations

import io
import json
import os
import re
import threading
import uuid
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from docx import Document
from openpyxl import load_workbook
from pypdf import PdfReader
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import (
    AIAnalysis,
    AuditLog,
    Report,
    ReportArtifact,
    ReportEvidence,
    Vulnerability,
)
from app.models.enums import (
    AIAnalysisStatus,
    AIAnalysisType,
    AssessmentStatus,
    AssetType,
    EvidenceType,
    FindingStatus,
    GraphNodeType,
    MemberRole,
    RelationshipOrigin,
    Severity,
    UserRole,
    ValidationStatus,
)
from app.services.evidence.storage import get_storage
from app.services.reportforge import artifacts
from app.services.reportforge.artifacts import get_report_storage
from tests.conftest import NOW
from tests.test_evidence import png

API = "/api/v1"
SECRET = "s3cr3t-cookie-value-0123456789"
GOLDEN = Path(__file__).parent / "golden" / "reportforge"
pg_only = pytest.mark.skipif(
    not os.environ.get("TEST_DATABASE_URL"), reason="concurrent writers need PostgreSQL"
)


# ------------------------------------------------------------------ fixtures
@pytest.fixture()
def team(f, db):
    org = f.org("Acme")
    a = f.assessment(org, "Portal VAPT", client_name="Globex Bank")
    people = {
        "manager": f.user(org, "Max", UserRole.SECURITY_MANAGER),
        "lead": f.user(org, "Lea", UserRole.SECURITY_ANALYST),
        "tester": f.user(org, "Tom", UserRole.SECURITY_ANALYST),
        "reviewer": f.user(org, "Rae", UserRole.SECURITY_ANALYST),
        "observer": f.user(org, "Vic", UserRole.VIEWER),
    }
    for who, role in [
        ("lead", MemberRole.LEAD),
        ("tester", MemberRole.TESTER),
        ("reviewer", MemberRole.REVIEWER),
        ("observer", MemberRole.OBSERVER),
    ]:
        f.member(a, people[who], role)
    web = f.asset(a, "portal.example.test", url="https://portal.example.test")
    api = f.asset(a, "api.example.test", asset_type=AssetType.API)
    v = {
        "idor": f.vuln(
            a, Severity.HIGH, title="IDOR in orders", asset_id=web.id, cvss_score=8.1,
            cvss_version="3.1", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
            cwe="CWE-639", owasp_category="A01:2021 Broken Access Control",
            endpoint="/api/orders/{id}", http_method="GET", parameter="id",
            description="Orders of other customers are returned.\n\n- log in as A\n- read B's order",
            reproduction_steps="1. Log in.\n2. Change the id.",
            business_impact="Customer data exposure.",
            remediation="Check the order owner on every request.",
            references=["https://owasp.org/Top10/A01_2021-Broken_Access_Control/"],
        ),
        "sqli": f.vuln(
            a, Severity.CRITICAL, title="SQL injection in search", asset_id=api.id,
            cvss_score=9.8, cvss_version="3.1", cwe="CWE-89",
        ),
        "fp": f.vuln(a, Severity.LOW, title="Verbose banner", status=FindingStatus.FALSE_POSITIVE),
        "fixed": f.vuln(a, Severity.MEDIUM, title="Missing HSTS", asset_id=web.id,
                        status=FindingStatus.FIXED),
    }  # fmt: skip
    v["dup"] = f.vuln(a, Severity.HIGH, title="IDOR (scanner copy)", duplicate_of_id=v["idor"].id)
    ev = {
        "req": f.evidence(
            a, "Orders request", vulnerability_id=v["idor"].id,
            content_text=f"GET /api/orders/2 HTTP/1.1\nCookie: session={SECRET}",
        ),
        "shot": f.evidence(
            a, "Orders screenshot", evidence_type=EvidenceType.SCREENSHOT,
            vulnerability_id=v["idor"].id, content_text=None, mime_type="image/png",
            storage_key=get_storage().put(png(40, 30)),
        ),
        "dup": f.evidence(a, "Scanner request", vulnerability_id=v["dup"].id),
        "secret": f.evidence(
            a, "Database dump", vulnerability_id=v["sqli"].id, restricted=True,
            content_text=f"HTTP/1.1 200 OK\nSet-Cookie: admin_session={SECRET}",
        ),
    }  # fmt: skip
    db.commit()
    return a, people, v, ev


def new_report(c, a, rtype="technical_vapt", **kw):
    r = c.post(f"{API}/reports", json={"assessment_id": str(a.id), "report_type": rtype, **kw})
    assert r.status_code == 201, r.text
    return r.json()


def sections_in(d, **changes):
    """The section list as the editor sends it, with changes by key."""
    out = []
    for s in d["sections"]:
        item = {"key": s["key"], "enabled": s["enabled"], "title": s["title"]
                if s["title"] != s["default_title"] else None, "body": s["body"]}  # fmt: skip
        if s["source"] == "ai":
            item["ai_reviewed"] = s["ai_reviewed"]
        item.update(changes.get(s["key"], {}))
        out.append(item)
    return out


def patch(c, d, **body):
    return c.patch(f"{API}/reports/{d['id']}", json={"base_version": d["version"], **body})


def status(c, d, to, note=None):
    body = {"base_version": d["version"], "status": to}
    if note:
        body["note"] = note
    return c.post(f"{API}/reports/{d['id']}/status", json=body)


def audits(db, action):
    return db.scalar(select(func.count()).where(AuditLog.action == action))


def analysis(db, a, atype, findings, by, *, status=AIAnalysisStatus.SUCCEEDED, ev=None):
    ref = findings[0].finding_ref
    out = {
        "summary": "Access-control weaknesses expose customer orders to other customers.",
        "facts": [
            {
                "statement": "Orders of other customers are returned by the orders API (EV-1).",
                "finding_refs": [ref],
                "evidence_refs": ["EV-1"] if ev else [],
            }
        ],
        "hypotheses": [
            {
                "statement": "Invoices may be affected the same way.",
                "reasoning": "Invoices are served by the same handler pattern as orders.",
                "confidence": "low",
                "finding_refs": [ref],
            }
        ],
        "missing_information": ["No retest evidence yet."],
        "recommendations": [
            {
                "title": "Enforce ownership",
                "detail": "Check the owner of the order on every request.",
                "priority": "high",
                "finding_refs": [ref],
            }
        ],
    }
    an = AIAnalysis(
        assessment_id=a.id,
        analysis_type=atype,
        subject_type="findings",
        model="claude-test",
        prompt_version="test",
        input_finding_ids=[str(x.id) for x in findings],
        output={
            "analysis": out,
            "refs": {
                "findings": {x.finding_ref: str(x.id) for x in findings},
                "evidence": {"EV-1": str(ev.id)} if ev else {},
            },
        },
        status=status,
        created_by_id=by.id,
    )
    db.add(an)
    db.commit()
    return an


def pdf_text(data: bytes) -> str:
    return "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(data)).pages)


def docx_text(data: bytes) -> str:
    d = Document(io.BytesIO(data))
    parts = []
    body = d.element.body
    for el in body.iterchildren():
        tag = el.tag.rsplit("}", 1)[-1]
        if tag == "p":
            parts.append("".join(t.text or "" for t in el.iter() if t.tag.endswith("}t")))
        elif tag == "tbl":
            for row in el.iter():
                if row.tag.endswith("}tr"):
                    cells = []
                    for tc in row:
                        if tc.tag.endswith("}tc"):
                            cells.append(
                                "".join(t.text or "" for t in tc.iter() if t.tag.endswith("}t"))
                            )
                    parts.append(" | ".join(cells))
    return "\n".join(parts)


def xlsx_text(data: bytes) -> str:
    wb = load_workbook(io.BytesIO(data))
    out = []
    for ws in wb.worksheets:
        out.append(f"## {ws.title}")
        for row in ws.iter_rows(values_only=True):
            out.append(" | ".join("" if v is None else str(v) for v in row))
    return "\n".join(out)


def render(c, d, fmt):
    r = c.get(f"{API}/reports/{d['id']}/render", params={"format": fmt})
    assert r.status_code == 200, r.text
    return r.content


# ------------------------------------------------------------ catalogue
def test_catalog_lists_nine_types_and_every_section(as_user, team):
    _a, people, _v, _ev = team
    cat = as_user(people["observer"]).get(f"{API}/reportforge/catalog").json()
    assert {t["key"] for t in cat["types"]} == {
        "executive_summary", "technical_vapt", "web_application", "api_security", "network",
        "mobile", "retest", "vulnerability_summary", "custom",
    }  # fmt: skip
    keys = [s["key"] for s in cat["sections"]]
    for k in ("cover", "confidentiality", "executive_summary", "scope", "methodology",
              "limitations", "assets", "statistics", "risk_distribution", "findings",
              "evidence", "reproduction", "business_impact", "remediation", "attack_paths",
              "conclusion"):  # fmt: skip
        assert k in keys
    assert cat["formats"] == ["pdf", "docx", "xlsx"]
    retest = next(t for t in cat["types"] if t["key"] == "retest")
    assert "fixed" in retest["selects"] and "false positives never" in retest["selects"]


# ------------------------------------------------------------ selection
def test_create_selects_findings_by_type_and_never_duplicates_or_false_positives(as_user, team, db):
    a, people, v, ev = team
    c = as_user(people["tester"])
    d = new_report(c, a)
    refs = [x["finding_ref"] for x in d["findings"]]
    # Open findings, most severe first; no false positive, merged duplicate or fixed.
    assert refs == [v["sqli"].finding_ref, v["idor"].finding_ref]
    idor = next(x for x in d["findings"] if x["id"] == str(v["idor"].id))
    chosen = {e["id"] for e in idor["evidence"] if e["selected"]}
    # Newest unrestricted text and images, the merged duplicate's evidence included.
    assert chosen == {str(ev["req"].id), str(ev["shot"].id), str(ev["dup"].id)}
    via = next(e for e in idor["evidence"] if e["id"] == str(ev["dup"].id))
    assert via["via_finding_ref"] == v["dup"].finding_ref
    sqli = next(x for x in d["findings"] if x["id"] == str(v["sqli"].id))
    assert not any(e["selected"] for e in sqli["evidence"])  # restricted: never automatic
    assert d["version"] == 1 and d["status"] == "draft" and not d["contains_restricted"]
    assert audits(db, "report.created") == 1

    api = new_report(c, a, "api_security")
    assert [x["finding_ref"] for x in api["findings"]] == [v["sqli"].finding_ref]
    retest = new_report(c, a, "retest")
    assert [x["finding_ref"] for x in retest["findings"]] == [v["fixed"].finding_ref]
    empty = new_report(c, a, "custom", select_findings=False, title="Board pack")
    assert empty["findings"] == [] and empty["title"] == "Board pack"


def test_report_types_turn_on_their_sections(as_user, team):
    a, people, _v, _ev = team
    c = as_user(people["tester"])
    exe = {s["key"]: s["enabled"] for s in new_report(c, a, "executive_summary")["sections"]}
    assert exe["executive_summary"] and exe["attack_paths"] and not exe["findings"]
    tech = new_report(c, a)
    on = {s["key"] for s in tech["sections"] if s["enabled"]}
    assert {"findings", "evidence", "reproduction", "business_impact", "methodology"} <= on
    assert tech["sections"][0]["key"] == "cover"
    conf = next(s for s in tech["sections"] if s["key"] == "confidentiality")
    # Template sections hold no text of their own: they print the current template.
    assert conf["body"] is None and conf["source"] == "template"
    assert "Globex Bank" in conf["default_body"]
    assert tech["settings"]["client_name"] == "Globex Bank"


def test_findings_add_remove_reorder_and_blocked_choices(as_user, team, f, db):
    a, people, v, ev = team
    c = as_user(people["tester"])
    d = new_report(c, a, select_findings=False)
    url = f"{API}/reports/{d['id']}/findings"
    bad = c.post(url, json={"base_version": 1, "add": [str(v["fp"].id), str(v["dup"].id)]})
    assert bad.status_code == 422
    msgs = " ".join(x["msg"] for x in bad.json()["error"]["details"])
    assert "false positive" in msgs and "merged" in msgs
    other = f.assessment(f.org("Other"), "Elsewhere")
    stranger = f.vuln(other, Severity.CRITICAL)
    db.commit()
    assert c.post(url, json={"base_version": 1, "add": [str(stranger.id)]}).status_code == 422

    d = c.post(url, json={"base_version": 1, "add": [str(v["idor"].id), str(v["fixed"].id)]})
    d = d.json()
    assert d["version"] == 2 and [x["finding_ref"] for x in d["findings"]] == [
        v["idor"].finding_ref, v["fixed"].finding_ref
    ]  # fmt: skip
    assert any(e["selected"] for e in d["findings"][0]["evidence"])  # evidence came along
    order = [str(v["fixed"].id), str(v["idor"].id)]
    d = c.post(url, json={"base_version": 2, "order": order}).json()
    assert [x["id"] for x in d["findings"]] == order
    partial = c.post(url, json={"base_version": 3, "order": [str(v["idor"].id)]})
    assert partial.status_code == 422
    d = c.post(url, json={"base_version": 3, "remove": [str(v["idor"].id)]}).json()
    assert [x["id"] for x in d["findings"]] == [str(v["fixed"].id)]
    # The removed finding's evidence left the report with it.
    assert (
        db.scalar(select(func.count()).where(ReportEvidence.report_id == uuid.UUID(d["id"]))) == 0
    )

    opts = c.get(f"{API}/reports/{d['id']}/finding-options", params={"page_size": 2}).json()
    assert opts["total"] == 5 and len(opts["items"]) == 2
    allopts = c.get(f"{API}/reports/{d['id']}/finding-options").json()["items"]
    by = {o["finding_ref"]: o for o in allopts}
    assert by[v["fixed"].finding_ref]["in_report"]
    assert by[v["fp"].finding_ref]["blocked"] and by[v["dup"].finding_ref]["blocked"]
    found = c.get(f"{API}/reports/{d['id']}/finding-options", params={"q": "sql"}).json()
    assert [o["finding_ref"] for o in found["items"]] == [v["sqli"].finding_ref]


def test_finding_that_becomes_false_positive_is_left_out_and_blocks_final(as_user, team, db):
    a, people, v, _ev = team
    c = as_user(people["tester"])
    d = new_report(c, a)
    v["sqli"].status = FindingStatus.FALSE_POSITIVE
    db.commit()
    d = c.get(f"{API}/reports/{d['id']}").json()
    assert d["blockers"] and "false positive" in " ".join(d["warnings"])
    prev = c.get(f"{API}/reports/{d['id']}/preview").json()
    assert [x["ref"] for x in prev["findings"]] == [v["idor"].finding_ref]
    assert prev["excluded"] == [v["sqli"].finding_ref]
    assert "SQL injection" not in pdf_text(render(c, d, "pdf"))
    r = status(as_user(people["reviewer"]), d, "final")
    assert r.status_code == 409 and "false positives" in r.json()["error"]["message"]


# --------------------------------------------------------------- editing
def test_versions_refuse_stale_edits(as_user, team):
    a, people, _v, _ev = team
    tom, lea = as_user(people["tester"]), as_user(people["lead"])
    d = new_report(tom, a)
    ok = patch(lea, d, title="Portal VAPT — final draft")
    assert ok.status_code == 200 and ok.json()["version"] == 2
    stale = patch(tom, d, title="Something else")
    assert stale.status_code == 409
    assert "changed by Lea" in stale.json()["error"]["message"]
    same = patch(lea, ok.json(), title="Portal VAPT — final draft")  # no change, no new version
    assert same.json()["version"] == 2


def test_sections_edit_reorder_and_validation(as_user, team, db):
    a, people, _v, _ev = team
    c = as_user(people["tester"])
    d = new_report(c, a)
    secs = sections_in(
        d,
        confidentiality={"body": "Shared with Globex only."},
        executive_summary={"body": "Two serious weaknesses need fixing this week."},
        limitations={"enabled": False},
        methodology={"title": "How we tested"},
    )
    secs.insert(1, secs.pop([s["key"] for s in secs].index("executive_summary")))
    r = patch(c, d, sections=secs)
    assert r.status_code == 200, r.text
    d = r.json()
    by = {s["key"]: s for s in d["sections"]}
    assert by["confidentiality"]["source"] == "analyst"
    assert by["executive_summary"]["source"] == "analyst"
    assert (
        by["methodology"]["title"] == "How we tested" and by["methodology"]["source"] == "template"
    )
    assert [s["key"] for s in d["sections"]][:2] == ["cover", "executive_summary"]
    prev = c.get(f"{API}/reports/{d['id']}/preview").json()
    keys = [s["key"] for s in prev["sections"]]
    assert "limitations" not in keys and keys[:2] == ["cover", "executive_summary"]
    assert "How we tested" in [s["title"] for s in prev["sections"]]
    # Back to the template: an empty body.
    d = patch(c, d, sections=sections_in(d, confidentiality={"body": ""})).json()
    conf = next(s for s in d["sections"] if s["key"] == "confidentiality")
    assert conf["body"] is None and conf["source"] == "template" and conf["default_body"]

    missing = patch(c, d, sections=sections_in(d)[1:])
    assert missing.status_code == 422 and "missing: cover" in missing.json()["error"]["message"]
    twice = sections_in(d)
    twice[1] = dict(twice[2])
    assert patch(c, d, sections=twice).status_code == 422
    unknown = sections_in(d) + [{"key": "appendix", "enabled": True}]
    assert patch(c, d, sections=unknown).status_code == 422
    long = patch(c, d, sections=sections_in(d, scope={"body": "x" * 20_001}))
    assert long.status_code == 422
    bad = patch(c, d, settings={**d["settings"], "classification": "Secret\nInjected"})
    assert bad.status_code == 422
    ok = patch(c, d, settings={**d["settings"], "classification": "Restricted",
                               "report_date": "2026-12-01", "evidence_chars": 800})  # fmt: skip
    assert ok.status_code == 200 and ok.json()["settings"]["classification"] == "Restricted"
    assert audits(db, "report.updated") == 3


def test_override_changes_the_report_not_the_finding(as_user, team, db):
    a, people, v, _ev = team
    c = as_user(people["tester"])
    d = new_report(c, a)
    url = f"{API}/reports/{d['id']}/findings/{v['idor'].id}/overrides/remediation"
    r = c.put(url, json={"base_version": 1, "text": "Use the shared ownership check."})
    assert r.status_code == 200
    d = r.json()
    o = next(x for x in d["findings"] if x["id"] == str(v["idor"].id))["overrides"]
    assert o["remediation"] == {"text": "Use the shared ownership check.", "source": "analyst",
                                "ai_analysis_id": None, "reviewed": True}  # fmt: skip
    db.expire_all()
    assert (
        db.get(Vulnerability, v["idor"].id).remediation == "Check the order owner on every request."
    )
    prev = c.get(f"{API}/reports/{d['id']}/preview").json()
    f0 = next(x for x in prev["findings"] if x["ref"] == v["idor"].finding_ref)
    assert f0["remediation"] == [{"kind": "p", "text": "Use the shared ownership check."}]
    d = c.put(url, json={"base_version": d["version"], "text": ""}).json()
    assert next(x for x in d["findings"] if x["id"] == str(v["idor"].id))["overrides"] == {}
    assert (
        c.put(
            url.replace("remediation", "title"), json={"base_version": 3, "text": "x"}
        ).status_code
        == 422
    )
    other = c.put(
        url.replace(str(v["idor"].id), str(v["fp"].id)), json={"base_version": 3, "text": "x"}
    )
    assert other.status_code == 404
    assert audits(db, "report.finding_wording_changed") == 2


def test_evidence_choice_is_limited_to_the_finding_and_restricted_needs_reveal(
    as_user, team, f, db
):
    a, people, v, ev = team
    c = as_user(people["tester"])
    d = new_report(c, a)
    url = f"{API}/reports/{d['id']}/findings/{v['sqli'].id}/evidence"
    wrong = c.post(url, json={"base_version": 1, "add": [str(ev["req"].id)]})
    assert wrong.status_code == 422  # evidence of another finding
    d = c.post(url, json={"base_version": 1, "add": [str(ev["secret"].id)]}).json()
    assert d["contains_restricted"] and "restricted evidence" in " ".join(d["warnings"])
    # The excerpt is masked in the report like everywhere else.
    prev = c.get(f"{API}/reports/{d['id']}/preview").json()
    sq = next(x for x in prev["findings"] if x["ref"] == v["sqli"].finding_ref)
    assert sq["evidence"][0]["restricted"] and SECRET not in sq["evidence"][0]["text"]
    d = c.post(url, json={"base_version": 2, "remove": [str(ev["secret"].id)]}).json()
    assert not d["contains_restricted"]
    assert audits(db, "report.evidence_changed") == 2


# -------------------------------------------------------------- AI drafts
def test_ai_draft_section_is_marked_and_must_be_reviewed_before_final(as_user, team, db):
    a, people, v, ev = team
    tom, rae = as_user(people["tester"]), as_user(people["reviewer"])
    d = new_report(tom, a)
    an = analysis(
        db, a, AIAnalysisType.EXECUTIVE_SUMMARY, [v["idor"]], people["tester"], ev=ev["req"]
    )
    failed = analysis(db, a, AIAnalysisType.EXECUTIVE_SUMMARY, [v["idor"]], people["tester"],
                      status=AIAnalysisStatus.REJECTED)  # fmt: skip
    opts = tom.get(f"{API}/reports/{d['id']}/ai-options", params={"section": "executive_summary"})
    assert [o["id"] for o in opts.json()] == [str(an.id)]
    assert tom.get(f"{API}/reports/{d['id']}/ai-options", params={"section": "scope"}).json() == []

    url = f"{API}/reports/{d['id']}/ai-draft"
    assert tom.post(url, json={"base_version": 1, "analysis_id": str(failed.id),
                               "section": "executive_summary"}).status_code == 409  # fmt: skip
    assert tom.post(url, json={"base_version": 1, "analysis_id": str(an.id),
                               "section": "scope"}).status_code == 422  # fmt: skip
    d = tom.post(url, json={"base_version": 1, "analysis_id": str(an.id),
                            "section": "executive_summary"}).json()  # fmt: skip
    s = next(x for x in d["sections"] if x["key"] == "executive_summary")
    assert s["source"] == "ai" and s["ai_reviewed"] is False and s["ai_analysis_id"] == str(an.id)
    assert "(not verified)" in s["body"] and "evidence “Orders request”" in s["body"]
    assert "EV-1" not in s["body"] and d["unreviewed_ai"] == 1 and d["blockers"]
    db.expire_all()
    assert db.get(AIAnalysis, an.id).analyst_edited_output is None  # the analysis is untouched

    r = status(rae, d, "final")
    assert r.status_code == 409 and "AI draft" in r.json()["error"]["message"]
    # Editing keeps it an AI draft; confirming the review clears the blocker.
    edited = sections_in(d, executive_summary={"body": s["body"] + "\n\nChecked by Tom."})
    d = patch(tom, d, sections=edited).json()
    s = next(x for x in d["sections"] if x["key"] == "executive_summary")
    assert s["source"] == "ai" and not s["ai_reviewed"]
    d = patch(tom, d, sections=sections_in(d, executive_summary={"ai_reviewed": True})).json()
    assert d["unreviewed_ai"] == 0 and not d["blockers"]
    prev = tom.get(f"{API}/reports/{d['id']}/preview").json()
    assert (
        prev["ai_note"]
        and next(x for x in prev["sections"] if x["key"] == "executive_summary")["ai"]
    )
    assert "drafted with the help of an AI assistant" in " ".join(
        pdf_text(render(tom, d, "pdf")).split()
    )
    assert status(rae, d, "final").status_code == 200
    assert audits(db, "report.ai_draft_inserted") == 1


def test_ai_draft_for_a_finding_field_needs_an_analysis_of_that_finding(as_user, team, f, db):
    a, people, v, _ev = team
    c = as_user(people["tester"])
    d = new_report(c, a)
    about_sqli = analysis(db, a, AIAnalysisType.REMEDIATION, [v["sqli"]], people["tester"])
    about_idor = analysis(db, a, AIAnalysisType.REMEDIATION, [v["idor"]], people["tester"])
    other = f.assessment(f.org("Other"), "Elsewhere")
    foreign = analysis(db, other, AIAnalysisType.REMEDIATION, [f.vuln(other)], people["tester"])
    url = f"{API}/reports/{d['id']}/ai-draft"
    body = {"base_version": 1, "finding_id": str(v["idor"].id), "field": "remediation"}
    assert c.post(url, json={**body, "analysis_id": str(foreign.id)}).status_code == 404
    assert c.post(url, json={**body, "analysis_id": str(about_sqli.id)}).status_code == 422
    assert c.post(url, json={**body, "field": "description",
                             "analysis_id": str(about_idor.id)}).status_code == 422  # fmt: skip
    opts = c.get(f"{API}/reports/{d['id']}/ai-options",
                 params={"finding_id": str(v["idor"].id), "field": "remediation"}).json()  # fmt: skip
    assert [o["id"] for o in opts] == [str(about_idor.id)]
    d = c.post(url, json={**body, "analysis_id": str(about_idor.id)}).json()
    o = next(x for x in d["findings"] if x["id"] == str(v["idor"].id))["overrides"]["remediation"]
    assert o["source"] == "ai" and not o["reviewed"] and "Enforce ownership" in o["text"]
    assert d["unreviewed_ai"] == 1
    ov = f"{API}/reports/{d['id']}/findings/{v['idor'].id}/overrides/remediation"
    d = c.put(ov, json={"base_version": d["version"], "reviewed": True}).json()
    assert d["unreviewed_ai"] == 0
    prev = c.get(f"{API}/reports/{d['id']}/preview").json()
    assert next(x for x in prev["findings"] if x["ref"] == v["idor"].finding_ref)["ai_fields"] == [
        "remediation"
    ]


# ---------------------------------------------------------- status and rights
def test_status_workflow_locks_final_reports(as_user, team, db):
    a, people, _v, _ev = team
    tom, rae, lea = (as_user(people[k]) for k in ("tester", "reviewer", "lead"))
    d = new_report(tom, a)
    assert status(tom, d, "final").status_code == 403  # testers can't approve
    d = status(tom, d, "in_review").json()
    assert d["status"] == "in_review"
    d = status(rae, d, "final").json()
    assert d["status"] == "final" and d["finalized_by"] == "Rae" and not d["permissions"]["edit"]
    assert patch(lea, d, title="Changed").status_code == 409
    assert lea.delete(f"{API}/reports/{d['id']}").status_code == 409
    assert status(rae, d, "draft", "fix typo").status_code == 403  # reviewers can't reopen
    assert status(lea, d, "in_review").status_code == 409  # only back to draft
    assert status(lea, d, "draft").status_code == 422  # a reason is required
    d = status(lea, d, "draft", "Client asked for a new section.").json()
    assert d["status"] == "draft" and d["finalized_at"] is None and d["permissions"]["edit"]
    log = db.scalars(select(AuditLog).where(AuditLog.action == "report.status_changed")
                     .order_by(AuditLog.created_at.desc())).first()  # fmt: skip
    assert log.details["note"] == "Client asked for a new section."


def test_rights_and_isolation(as_user, team, f, db):
    a, people, _v, _ev = team
    obs, rae, tom = (as_user(people[k]) for k in ("observer", "reviewer", "tester"))
    assert obs.post(f"{API}/reports", json={"assessment_id": str(a.id),
                                            "report_type": "custom"}).status_code == 403  # fmt: skip
    assert rae.post(f"{API}/reports", json={"assessment_id": str(a.id),
                                            "report_type": "custom"}).status_code == 403  # fmt: skip
    d = new_report(tom, a)
    # Observers read the report but never export it.
    seen = obs.get(f"{API}/reports/{d['id']}").json()
    assert not any(seen["permissions"][k] for k in ("edit", "finalize", "export", "delete"))
    assert obs.get(f"{API}/reports/{d['id']}/preview").status_code == 403
    assert obs.get(f"{API}/reports/{d['id']}/render", params={"format": "pdf"}).status_code == 403
    assert obs.post(f"{API}/reports/{d['id']}/artifacts", json={"format": "pdf"}).status_code == 403
    assert rae.get(f"{API}/reports/{d['id']}/preview").status_code == 200
    assert tom.delete(f"{API}/reports/{d['id']}").status_code == 403
    listed = obs.get(f"{API}/assessments/{a.id}/reports").json()
    assert listed["total"] == 1

    stranger = f.user(f.org("Other"), "Sam", UserRole.SECURITY_MANAGER)
    db.commit()
    s = as_user(stranger)
    art = tom.post(f"{API}/reports/{d['id']}/artifacts", json={"format": "xlsx"}).json()
    for url in (f"/reports/{d['id']}", f"/reports/{d['id']}/preview",
                f"/reports/{d['id']}/artifacts", f"/report-artifacts/{art['id']}/download",
                f"/assessments/{a.id}/reports"):  # fmt: skip
        assert s.get(API + url).status_code == 404, url
    assert s.delete(f"{API}/report-artifacts/{art['id']}").status_code == 404
    assert s.post(f"{API}/reports", json={"assessment_id": str(a.id),
                                          "report_type": "custom"}).status_code == 404  # fmt: skip


def test_archived_assessment_reports_are_read_only_but_exportable(as_user, team, db):
    a, people, _v, _ev = team
    tom = as_user(people["tester"])
    d = new_report(tom, a)
    a.status = AssessmentStatus.ARCHIVED
    db.commit()
    assert patch(tom, d, title="x").status_code in (403, 409)
    assert tom.get(f"{API}/reports/{d['id']}/preview").status_code == 200
    assert tom.post(f"{API}/reports/{d['id']}/artifacts", json={"format": "pdf"}).status_code == 201


def test_csrf_is_required_for_changes(make_client, team, as_user):
    a, people, _v, _ev = team
    c = as_user(people["tester"])
    c.headers.pop("X-CSRF-Token", None)
    r = c.post(f"{API}/reports", json={"assessment_id": str(a.id), "report_type": "custom"})
    assert r.status_code == 403


# ------------------------------------------------------------ rendering safety
NASTY = '<img src="/etc/passwd"/> <font face="x" size="40">big</font> &amp; <a href="javascript:x">'


def test_markup_formulas_masking_and_control_characters_are_harmless(as_user, team, f, db):
    a, people, v, _ev = team
    v["idor"].title = NASTY
    v["idor"].description = "Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345\n\x07bell‮evil"
    v["sqli"].title = '=HYPERLINK("http://evil.test","click")'
    v["sqli"].remediation = "@SUM(1+1)*cmd|' /C calc'!A0"
    db.commit()
    c = as_user(people["tester"])
    d = new_report(c, a)
    d = patch(c, d, sections=sections_in(d, scope={"body": "-2+3 <b>scope</b>"})).json()
    pdf = render(c, d, "pdf")
    text = pdf_text(pdf)
    assert '<img src="/etc/passwd"/>' in text and "javascript:x" in text  # shown, not run
    assert SECRET not in text and "abcdefghijklmnopqrstuvwxyz012345" not in text
    assert "‮" not in text and "\x07" not in text
    docx = render(c, d, "docx")
    dt = docx_text(docx)
    assert NASTY in dt and "abcdefghijklmnopqrstuvwxyz012345" not in dt and "‮" not in dt
    xlsx = render(c, d, "xlsx")
    with zipfile.ZipFile(io.BytesIO(xlsx)) as z:
        sheets = [z.read(n).decode() for n in z.namelist() if n.startswith("xl/worksheets/")]
    assert not any("<f>" in s for s in sheets)  # no formulas anywhere
    wb = load_workbook(io.BytesIO(xlsx))
    cells = {c.value: c for row in wb["Findings"].iter_rows() for c in row if c.value}
    hy = cells['=HYPERLINK("http://evil.test","click")']
    assert hy.data_type == "s" and hy.quotePrefix
    assert cells["@SUM(1+1)*cmd|' /C calc'!A0"].quotePrefix
    assert SECRET not in xlsx_text(xlsx)


def test_long_text_is_cut_to_excels_cell_limit(as_user, team, db):
    a, people, v, _ev = team
    v["idor"].description = "A" * 40_000
    db.commit()
    c = as_user(people["tester"])
    d = new_report(c, a)
    wb = load_workbook(io.BytesIO(render(c, d, "xlsx")))
    longest = max(len(str(c.value)) for row in wb["Findings"].iter_rows() for c in row if c.value)
    assert longest <= 32_767


def test_images_are_embedded_reencoded_and_can_be_turned_off(as_user, team, f, db):
    a, people, v, ev = team
    broken = f.evidence(a, "Broken image", evidence_type=EvidenceType.SCREENSHOT,
                        vulnerability_id=v["sqli"].id, content_text=None, mime_type="image/png",
                        storage_key=get_storage().put(b"\x89PNG\r\n\x1a\nnot really"))  # fmt: skip
    db.commit()
    c = as_user(people["tester"])
    d = new_report(c, a)
    d = c.post(f"{API}/reports/{d['id']}/findings/{v['sqli'].id}/evidence",
               json={"base_version": 1, "add": [str(broken.id)]}).json()  # fmt: skip
    pdf = render(c, d, "pdf")
    images = sum(len(p.images) for p in PdfReader(io.BytesIO(pdf)).pages)
    assert images == 1
    with zipfile.ZipFile(io.BytesIO(render(c, d, "docx"))) as z:
        assert len([n for n in z.namelist() if n.startswith("word/media/")]) == 1
    prev = c.get(f"{API}/reports/{d['id']}/preview").json()
    assert any("could not be read" in w for w in prev["warnings"])
    shot = next(e for x in prev["findings"] for e in x["evidence"] if e["id"] == str(ev["shot"].id))
    assert shot["kind"] == "image" and "image" not in shot  # no bytes in the preview
    d = patch(c, d, settings={**d["settings"], "include_images": False}).json()
    pdf = render(c, d, "pdf")
    assert sum(len(p.images) for p in PdfReader(io.BytesIO(pdf)).pages) == 0
    assert "turned off in the report settings" in " ".join(pdf_text(pdf).split())


def test_attack_paths_and_retest_results(as_user, team, f, db):
    a, people, v, ev = team
    entry = f.node(a, "Internet", GraphNodeType.ENTRY_POINT)
    weak = f.node(a, "IDOR in orders", GraphNodeType.VULNERABILITY, vulnerability_id=v["idor"].id)
    data = f.node(a, "Customer orders", GraphNodeType.SENSITIVE_RESOURCE)
    # Evidence-confirmed only counts with evidence linked to the step.
    f.link(f.rel(a, entry, weak, ValidationStatus.EVIDENCE_CONFIRMED), ev["req"])
    f.rel(a, weak, data, ValidationStatus.AI_SUGGESTED, origin=RelationshipOrigin.AI)
    db.add(AuditLog(organization_id=a.organization_id, assessment_id=a.id,
                    actor_id=people["tester"].id, action="vulnerability.status_changed",
                    entity_type="vulnerability", entity_id=v["fixed"].id,
                    summary="status", details={"from": "retest_required", "to": "fixed",
                                               "note": "Header now sent on every page."},
                    created_at=NOW + timedelta(days=2)))  # fmt: skip
    db.commit()
    c = as_user(people["tester"])
    d = new_report(c, a)
    prev = c.get(f"{API}/reports/{d['id']}/preview").json()
    p = prev["paths"]
    assert p["total"] == 1 and "AI-suggested (hypothesis)" in p["items"][0]["status"]
    assert any("[Evidence-confirmed]" in s for s in p["items"][0]["steps"])
    text = " ".join(pdf_text(render(c, d, "pdf")).split())
    assert "None of them states that an attack was carried out" in text
    assert "exploited" not in text.lower()

    rt = new_report(c, a, "retest")
    prev = c.get(f"{API}/reports/{rt['id']}/preview").json()
    assert prev["retest"] == [{
        "ref": v["fixed"].finding_ref, "title": "Missing HSTS", "severity": "Medium",
        "status": "Fixed", "changed": "2026-12-03", "by": "Tom", "previous": "Retest required",
        "note": "Header now sent on every page.",
    }]  # fmt: skip
    assert "Retest" in [ws.title for ws in load_workbook(io.BytesIO(render(c, rt, "xlsx")))]


def test_every_report_type_renders_in_every_format(as_user, team):
    a, people, _v, _ev = team
    c = as_user(people["tester"])
    for rtype in ("executive_summary", "technical_vapt", "web_application", "api_security",
                  "network", "mobile", "retest", "vulnerability_summary", "custom"):  # fmt: skip
        d = new_report(c, a, rtype)
        assert render(c, d, "pdf").startswith(b"%PDF")
        assert render(c, d, "docx")[:2] == b"PK"
        assert render(c, d, "xlsx")[:2] == b"PK"


def test_download_headers(as_user, team):
    a, people, _v, _ev = team
    c = as_user(people["tester"])
    d = new_report(c, a, title="Q4 “Portal” report")
    r = c.get(f"{API}/reports/{d['id']}/render", params={"format": "pdf"})
    h = r.headers
    assert h["content-type"] == "application/pdf"
    assert h["content-disposition"].startswith(
        'attachment; filename="q4-portal-report-v1-draft.pdf"'
    )
    assert "sandbox" in h["content-security-policy"] and h["cache-control"] == "no-store"
    assert c.get(f"{API}/reports/{d['id']}/render", params={"format": "html"}).status_code == 422


# ------------------------------------------------------------ issued files
def test_issued_files_are_recorded_checked_and_audited(as_user, team, db):
    a, people, _v, _ev = team
    tom, lea = as_user(people["tester"]), as_user(people["lead"])
    d = new_report(tom, a)
    r = tom.post(f"{API}/reports/{d['id']}/artifacts", json={"format": "docx"})
    assert r.status_code == 201
    art = r.json()
    assert art["report_version"] == 1 and art["report_status"] == "draft"
    assert art["findings_count"] == 2 and art["generated_by"] == "Tom"
    row = db.get(ReportArtifact, uuid.UUID(art["id"]))
    stored = get_report_storage().read(row.storage_key)
    assert len(stored) == art["size_bytes"]
    dl = tom.get(f"{API}/report-artifacts/{art['id']}/download")
    assert dl.status_code == 200 and dl.content == stored
    assert dl.headers["content-disposition"].startswith('attachment; filename="')
    assert audits(db, "report.issued") == 1 and audits(db, "report.downloaded") == 1
    listed = tom.get(f"{API}/reports/{d['id']}/artifacts").json()
    assert [x["id"] for x in listed] == [art["id"]] and not listed[0]["can_delete"]
    # Read back from the database, the time still says it is UTC (SQLite drops it).
    when = datetime.fromisoformat(listed[0]["generated_at"])
    assert when.tzinfo is not None and abs(datetime.now(UTC) - when) < timedelta(minutes=5)
    assert tom.get(f"{API}/reports/{d['id']}").json()["artifacts_count"] == 1

    # A changed file is refused; a missing one is reported.
    path = Path(get_settings().report_storage_dir) / row.storage_key
    path.write_bytes(stored + b"tampered")
    assert tom.get(f"{API}/report-artifacts/{art['id']}/download").status_code == 409
    path.unlink()
    assert tom.get(f"{API}/report-artifacts/{art['id']}/download").status_code == 404

    assert tom.delete(f"{API}/report-artifacts/{art['id']}").status_code == 403
    assert lea.delete(f"{API}/report-artifacts/{art['id']}").status_code == 204
    assert audits(db, "report.artifact_deleted") == 1
    assert tom.get(f"{API}/reports/{d['id']}/artifacts").json() == []


def test_one_off_downloads_are_audited_but_not_stored(as_user, team, db):
    a, people, _v, _ev = team
    c = as_user(people["tester"])
    d = new_report(c, a)
    render(c, d, "xlsx")
    log = db.scalars(select(AuditLog).where(AuditLog.action == "report.exported")).one()
    assert log.details["stored"] is False and log.details["format"] == "xlsx"
    assert db.scalar(select(func.count()).select_from(ReportArtifact)) == 0


def test_issued_file_limit(as_user, team, monkeypatch):
    a, people, _v, _ev = team
    c = as_user(people["tester"])
    d = new_report(c, a, "custom", select_findings=False)
    monkeypatch.setattr(get_settings(), "report_max_artifacts", 1)
    assert c.post(f"{API}/reports/{d['id']}/artifacts", json={"format": "xlsx"}).status_code == 201
    r = c.post(f"{API}/reports/{d['id']}/artifacts", json={"format": "xlsx"})
    assert r.status_code == 409 and "Delete older ones" in r.json()["error"]["message"]


def test_report_changed_while_rendering_is_not_recorded(as_user, team, db, monkeypatch):
    a, people, _v, _ev = team
    c = as_user(people["tester"])
    d = new_report(c, a)
    before = set(get_report_storage().keys())
    real = artifacts.render_bytes

    def slow(doc, fmt):
        out = real(doc, fmt)
        # Someone saves an edit while the file is being made.
        with Session(bind=db.get_bind()) as other:
            other.get(Report, uuid.UUID(d["id"])).version += 1
            other.commit()
        return out

    monkeypatch.setattr(artifacts, "render_bytes", slow)
    r = c.post(f"{API}/reports/{d['id']}/artifacts", json={"format": "pdf"})
    assert r.status_code == 409 and "Generate it again" in r.json()["error"]["message"]
    assert set(get_report_storage().keys()) == before  # the file was removed
    assert db.scalar(select(func.count()).select_from(ReportArtifact)) == 0


def test_renders_are_limited_per_worker(as_user, team, monkeypatch):
    a, people, _v, _ev = team
    c = as_user(people["tester"])
    d = new_report(c, a)
    monkeypatch.setattr(artifacts, "_slots", threading.BoundedSemaphore(1))
    monkeypatch.setattr(artifacts, "_WAIT_SECONDS", 0.05)
    assert artifacts._slots.acquire()
    try:
        r = c.get(f"{API}/reports/{d['id']}/render", params={"format": "pdf"})
        assert r.status_code == 429
    finally:
        artifacts._slots.release()
    assert c.get(f"{API}/reports/{d['id']}/render", params={"format": "pdf"}).status_code == 200


def test_deleting_reports_and_assessments_removes_issued_files(as_user, team, db):
    a, people, _v, _ev = team
    tom, lea, max_ = (as_user(people[k]) for k in ("tester", "lead", "manager"))
    one, two = new_report(tom, a), new_report(tom, a, "custom")
    k1 = tom.post(f"{API}/reports/{one['id']}/artifacts", json={"format": "pdf"}).json()["id"]
    k2 = tom.post(f"{API}/reports/{two['id']}/artifacts", json={"format": "xlsx"}).json()["id"]
    key1 = db.get(ReportArtifact, uuid.UUID(k1)).storage_key
    key2 = db.get(ReportArtifact, uuid.UUID(k2)).storage_key
    storage = get_report_storage()
    assert lea.delete(f"{API}/reports/{one['id']}").status_code == 204
    assert not storage.exists(key1) and storage.exists(key2)
    assert audits(db, "report.deleted") == 1
    assert max_.delete(f"{API}/assessments/{a.id}").status_code == 204
    assert not storage.exists(key2)


def test_prune_finds_orphaned_report_files(team, db, monkeypatch):
    from app import cli

    orphan = get_report_storage().put(b"left behind by a crash")
    monkeypatch.setattr(cli, "SessionLocal", lambda: Session(bind=db.get_bind()))
    assert cli.main(["prune-files", "--dry-run", "--min-age-minutes", "0"]) == 0
    assert get_report_storage().exists(orphan)
    assert cli.main(["prune-files", "--min-age-minutes", "0"]) == 0
    assert not get_report_storage().exists(orphan)


def test_list_reports_filters_and_pages(as_user, team):
    a, people, _v, _ev = team
    c = as_user(people["tester"])
    new_report(c, a, "custom", title="Board pack")
    d = new_report(c, a, "retest")
    status(c, d, "in_review")
    url = f"{API}/assessments/{a.id}/reports"
    assert c.get(url).json()["total"] == 2
    assert [x["title"] for x in c.get(url, params={"q": "board"}).json()["items"]] == ["Board pack"]
    assert c.get(url, params={"status": "in_review"}).json()["total"] == 1
    assert c.get(url, params={"report_type": "retest"}).json()["total"] == 1
    page = c.get(url, params={"page_size": 1, "page": 2}).json()
    assert page["total"] == 2 and len(page["items"]) == 1
    assert c.get(url, params={"page_size": 101}).status_code == 422


def test_demo_sample_report_can_be_read_and_downloaded_but_not_changed(f, db, as_user):
    from app.services.demo_seed import seed_demo_workspace

    seed_demo_workspace(db)
    db.commit()
    r = db.scalars(select(Report)).one()
    assert r.status.value == "in_review" and "(sample)" in r.title
    visitor = f.user(f.org("Acme"), "Vic", UserRole.SECURITY_MANAGER)
    db.commit()
    c = as_user(visitor)
    d = c.get(f"{API}/reports/{r.id}").json()
    assert d["findings"] and not d["contains_restricted"]  # auto-selection skips restricted
    ex = next(s for s in d["sections"] if s["key"] == "executive_summary")
    assert ex["source"] == "analyst" and "Sample text" in ex["body"]
    perms = d["permissions"]
    assert perms["export"] and not perms["issue"] and not perms["edit"] and not perms["finalize"]
    assert c.get(f"{API}/reports/{r.id}/preview").status_code == 200
    assert render(c, d, "pdf").startswith(b"%PDF")
    # The shared demo log does not collect other workspaces' names.
    assert audits(db, "report.exported") == 0
    assert c.post(f"{API}/reports/{r.id}/artifacts", json={"format": "pdf"}).status_code == 403
    assert patch(c, d, title="Mine now").status_code == 403
    assert c.post(f"{API}/reports", json={"assessment_id": str(r.assessment_id),
                                          "report_type": "custom"}).status_code == 403  # fmt: skip


def test_viewer_role_members_never_export(f, db, as_user, team):
    a, people, _v, _ev = team
    d = new_report(as_user(people["tester"]), a)
    # A Viewer account given a tester seat still can't write in the workspace.
    viewer = f.user(_org(db, a), "Val", UserRole.VIEWER)
    f.member(a, viewer, MemberRole.TESTER)
    db.commit()
    c = as_user(viewer)
    assert c.get(f"{API}/reports/{d['id']}/preview").status_code == 403
    assert not c.get(f"{API}/reports/{d['id']}").json()["permissions"]["export"]


def _org(db, a):
    from app.models import Organization

    return db.get(Organization, a.organization_id)


# ------------------------------------------------------------ golden files
def _normalise(text: str, ids: dict[str, str]) -> str:
    for real, label in ids.items():
        text = text.replace(real, label)
    text = re.sub(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC", "<generated>", text)
    return text


def _golden(name: str, actual: str) -> None:
    path = GOLDEN / name
    if os.environ.get("UPDATE_GOLDEN"):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(actual, encoding="utf-8")
    assert path.exists(), f"missing golden file {path}; run with UPDATE_GOLDEN=1"
    expected = path.read_text(encoding="utf-8")
    assert actual == expected, f"{name} differs from the golden file (UPDATE_GOLDEN=1 to accept)"


def test_golden_files(as_user, team, db):
    """The document model and the text of each format, for a fixed report."""
    a, people, v, ev = team
    c = as_user(people["tester"])
    d = new_report(c, a, title="Portal VAPT — technical report")
    d = patch(c, d, settings={**d["settings"], "report_date": "2026-12-04",
                              "prepared_for": "Globex Bank security team",
                              "document_version": "1.2"}).json()  # fmt: skip
    ids = {str(x.id): f"<{k}>" for k, x in {**v, **ev}.items()}
    ids[d["id"]] = "<report>"
    prev = c.get(f"{API}/reports/{d['id']}/preview").json()
    _golden(
        "document.json",
        _normalise(json.dumps(prev, indent=1, sort_keys=True, ensure_ascii=False) + "\n", ids),
    )
    _golden("report.pdf.txt", _normalise(pdf_text(render(c, d, "pdf")) + "\n", ids))
    _golden("report.docx.txt", _normalise(docx_text(render(c, d, "docx")) + "\n", ids))
    _golden("report.xlsx.txt", _normalise(xlsx_text(render(c, d, "xlsx")) + "\n", ids))


# --------------------------------------------------------------- PostgreSQL
@pg_only
def test_concurrent_edits_one_wins(team, db, as_user, own_sessions):
    a, people, _v, _ev = team
    d = new_report(as_user(people["tester"]), a)
    results: list[int] = []
    barrier = threading.Barrier(2)

    def edit(who: str, title: str):
        c = as_user(people[who])
        barrier.wait(10)
        results.append(patch(c, d, title=title).status_code)

    ts = [threading.Thread(target=edit, args=(w, t)) for w, t in (("tester", "A"), ("lead", "B"))]
    for t in ts:
        t.start()
    for t in ts:
        t.join(30)
    assert sorted(results) == [200, 409]
    db.expire_all()
    assert db.get(Report, uuid.UUID(d["id"])).version == 2


@pg_only
def test_issue_waits_for_a_concurrent_edit(team, db, as_user, monkeypatch, own_sessions):
    """An edit committed while a file renders makes the issue fail cleanly."""
    a, people, _v, _ev = team
    c = as_user(people["tester"])
    d = new_report(c, a)
    started, go = threading.Event(), threading.Event()
    real = artifacts.render_bytes

    def slow(doc, fmt):
        started.set()
        go.wait(10)
        return real(doc, fmt)

    monkeypatch.setattr(artifacts, "render_bytes", slow)
    out: dict = {}

    def issue():
        out["r"] = c.post(f"{API}/reports/{d['id']}/artifacts", json={"format": "xlsx"})

    t = threading.Thread(target=issue)
    t.start()
    started.wait(10)
    assert patch(as_user(people["lead"]), d, title="Edited meanwhile").status_code == 200
    go.set()
    t.join(30)
    assert out["r"].status_code == 409
    assert db.scalar(select(func.count()).select_from(ReportArtifact)) == 0
