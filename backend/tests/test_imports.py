"""Phase 4: scanner imports — parsers, safety, ingestion, idempotency, undo."""

from __future__ import annotations

import json
import uuid
from pathlib import Path

import pytest
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from app.models import (
    Asset,
    AuditLog,
    Evidence,
    ImportJob,
    Vulnerability,
    VulnerabilitySource,
)
from app.models.enums import (
    AssessmentStatus,
    AssetType,
    FindingStatus,
    ImporterKind,
    ImportStatus,
    MemberRole,
    UserRole,
)

FIX = Path(__file__).parent / "fixtures" / "imports"
URL = "/api/v1/imports"
VULNS = "/api/v1/vulnerabilities"


@pytest.fixture()
def org(f):
    return f.org("Acme")


@pytest.fixture()
def team(f, org):
    a = f.assessment(org, "Portal VAPT")
    people = {
        "manager": f.user(org, "Max", UserRole.SECURITY_MANAGER),
        "lead": f.user(org, "Lea", UserRole.SECURITY_ANALYST),
        "tester": f.user(org, "Tom", UserRole.SECURITY_ANALYST),
        "reviewer": f.user(org, "Rae", UserRole.SECURITY_ANALYST),
        "observer": f.user(org, "Vic", UserRole.VIEWER),
        "outsider": f.user(org, "Ola", UserRole.SECURITY_ANALYST),
    }
    for who, role in [
        ("lead", MemberRole.LEAD),
        ("tester", MemberRole.TESTER),
        ("reviewer", MemberRole.REVIEWER),
        ("observer", MemberRole.OBSERVER),
    ]:
        f.member(a, people[who], role)
    return a, people


def upload(client, a, importer, name, content=None):
    data = content if content is not None else (FIX / name).read_bytes()
    if isinstance(data, str):
        data = data.encode()
    return client.post(
        URL,
        data={"assessment_id": str(a.id), "importer": importer},
        files={"file": (name, data, "application/octet-stream")},
    )


def findings(db, a):
    return {
        v.title: v
        for v in db.scalars(select(Vulnerability).where(Vulnerability.assessment_id == a.id))
    }


# ------------------------------------------------------------------ catalogue
def test_importer_catalogue_is_file_import_only(as_user, team):
    _, people = team
    body = as_user(people["tester"]).get("/api/v1/importers").json()
    assert [i["kind"] for i in body] == [k.value for k in ImporterKind]
    assert all(i["mode"] == "file_import" and i["instructions"] for i in body)


def test_csv_template_round_trips(as_user, team, db):
    a, people = team
    c = as_user(people["tester"])
    r = c.get("/api/v1/importers/csv/template")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert "attachment" in r.headers["content-disposition"]
    out = upload(c, a, "csv", "template.csv", r.content)
    assert out.status_code == 201, out.text
    assert out.json()["stats"]["findings_created"] == 1 and out.json()["status"] == "succeeded"


# ---------------------------------------------------------------- per format
def test_burp_xml_import(as_user, team, db):
    a, people = team
    r = upload(as_user(people["tester"]), a, "burp_xml", "burp.xml")
    assert r.status_code == 201, r.text
    body = r.json()
    s = body["stats"]
    assert body["status"] == "partial"  # one issue had no name
    assert (s["records"], s["findings_created"], s["assets_created"], s["error_count"]) == (
        3,
        2,
        1,
        1,
    )
    assert s["errors"][0] == {"record": 3, "message": "Issue has no <name>; skipped."}
    sqli = findings(db, a)["SQL injection"]
    assert (sqli.severity.value, sqli.cwe, sqli.endpoint, sqli.http_method, sqli.parameter) == (
        "high",
        "CWE-89",
        "/login",
        "POST",
        "username",
    )
    assert sqli.source.value == "burp" and sqli.cvss_score is None  # Burp gives no CVSS
    assert "Burp confidence: Firm." in sqli.description
    assert "https://cwe.mitre.org/data/definitions/89.html" in sqli.references
    asset = db.get(Asset, sqli.asset_id)
    assert (asset.asset_type, asset.url, asset.ip_address) == (
        AssetType.WEB_APPLICATION,
        "https://portal.example.test/",
        "192.0.2.10",
    )
    ev = db.scalars(select(Evidence).where(Evidence.vulnerability_id == sqli.id)).all()
    assert {e.evidence_type.value for e in ev} == {"http_request", "http_response"}
    req = next(e for e in ev if e.evidence_type.value == "http_request")
    assert "Cookie: session=abc123secret" in req.content_text and req.is_sensitive


def test_evidence_is_masked_when_read_but_stored_intact(as_user, team, db):
    a, people = team
    c = as_user(people["tester"])
    upload(c, a, "burp_xml", "burp.xml")
    sqli = findings(db, a)["SQL injection"]
    detail = c.get(f"{VULNS}/{sqli.id}").json()
    req = next(e for e in detail["evidence"] if e["evidence_type"] == "http_request")
    assert (
        req["masked"]
        and "abc123secret" not in req["content"]
        and "Cookie: [redacted]" in req["content"]
    )
    assert "password=[redacted]" in req["content"]
    assert detail["sources"][0]["file_name"] == "burp.xml"
    assert detail["sources"][0]["scanner"] == "burp" and detail["evidence_count"] == 2
    # Within one import, evidence reads in the order the scanner reported it.
    assert [e["evidence_type"] for e in detail["evidence"]] == ["http_request", "http_response"]


def test_burp_json_rest_api_import(as_user, team, db):
    a, people = team
    r = upload(as_user(people["tester"]), a, "burp_json", "burp_rest.json")
    assert r.status_code == 201, r.text
    jwt = findings(db, a)["JWT signature not verified"]
    assert (jwt.parameter, jwt.http_method, jwt.severity.value) == ("Authorization", "GET", "high")
    ev = db.scalars(select(Evidence).where(Evidence.vulnerability_id == jwt.id)).all()
    assert any("Authorization: Bearer" in e.content_text for e in ev)


def test_nuclei_import(as_user, team, db):
    a, people = team
    r = upload(as_user(people["tester"]), a, "nuclei_json", "nuclei.jsonl")
    assert r.status_code == 201, r.text
    s = r.json()["stats"]
    assert (s["records"], s["findings_created"], s["error_count"]) == (5, 3, 1)
    messages = " ".join(w["message"] for w in s["warnings"])
    assert "matcher-status false" in messages
    assert "Scanner score 7.5 does not match its vector (base score 5.3)" in messages
    f = findings(db, a)
    git = f["Git Config - Exposure"]
    assert (git.cvss_score, git.cvss_vector.endswith("C:L/I:N/A:N"), git.cwe) == (
        5.3,
        True,
        "CWE-200",
    )
    lfi = f["Apache 2.4.49 - Path Traversal"]
    assert lfi.cwe == "CWE-22" and "CVE-2021-41773" in lfi.references
    assert lfi.first_seen_at.isoformat().startswith("2026-11-30T04:45:01")
    assert lfi.endpoint.startswith("/cgi-bin/")
    domain = db.get(Asset, f["CAA Record"].asset_id)
    assert domain.asset_type == AssetType.DOMAIN and domain.name == "example.test"
    assert "Wappalyzer Technology Detection" not in f  # matcher did not fire


def test_nmap_import(as_user, team, db):
    a, people = team
    r = upload(as_user(people["tester"]), a, "nmap_xml", "nmap.xml")
    assert r.status_code == 201, r.text
    s = r.json()["stats"]
    assert (s["findings_created"], s["assets_created"]) == (4, 2)
    assert "1 host(s) were reported down" in s["warnings"][0]["message"]
    f = findings(db, a)
    ms17 = next(v for t, v in f.items() if t.startswith("Remote Code Execution"))
    assert ms17.severity.value == "high" and ms17.references == ["CVE-2017-0143"]
    ssl = f["Open port 443/tcp (ssl/http)"]
    assert ssl.severity.value == "info" and ssl.endpoint == "443/tcp"
    assert "not imported as findings" in ssl.description  # vulners stays evidence
    assert not any("CVE-2021-23017" in t for t in f)
    host = db.get(Asset, ssl.asset_id)
    assert (host.name, host.ip_address, host.technology) == (
        "portal.example.test",
        "192.0.2.10",
        ["OpenSSH 8.9p1", "nginx 1.18.0"],
    )


def test_openapi_import_creates_assets_only(as_user, team, db):
    a, people = team
    r = upload(as_user(people["tester"]), a, "openapi", "openapi.yaml")
    assert r.status_code == 201, r.text
    s = r.json()["stats"]
    assert (s["findings_created"], s["assets_created"], s["relationships_created"]) == (0, 5, 4)
    api = db.scalar(select(Asset).where(Asset.asset_type == AssetType.API))
    assert (api.name, api.url) == ("Accounts API", "https://api.example.test/v2")
    ep = db.scalar(select(Asset).where(Asset.name == "/accounts/{id}"))
    assert "GET — Get an account" in ep.description and "DELETE" in ep.description


def test_openapi_json_and_swagger2(as_user, team, db):
    a, people = team
    spec = {
        "swagger": "2.0",
        "info": {"title": "Legacy API"},
        "host": "legacy.example.test",
        "basePath": "/v1",
        "schemes": ["https"],
        "paths": {"/users": {"get": {}}},
    }
    r = upload(as_user(people["tester"]), a, "openapi", "legacy.json", json.dumps(spec))
    assert r.status_code == 201, r.text
    api = db.scalar(select(Asset).where(Asset.name == "Legacy API"))
    assert api.url == "https://legacy.example.test/v1"


def test_csv_import_reports_row_errors(as_user, team, db):
    a, people = team
    r = upload(as_user(people["tester"]), a, "csv", "findings.csv")
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["status"] == "partial"
    assert [e["record"] for e in body["stats"]["errors"]] == [3, 4]
    f = findings(db, a)
    weak = f["Weak password policy"]
    assert (weak.status, weak.cwe, weak.first_seen_at.date().isoformat()) == (
        FindingStatus.CONFIRMED,
        "CWE-521",
        "2026-11-28",
    )
    cookie = f["Session cookie without Secure flag"]
    assert cookie.severity.value == "low" and cookie.cvss_score == 3.1  # derived from the vector
    assert cookie.description.startswith("=HYPERLINK")  # stored verbatim as text


def test_csv_semicolon_and_bom(as_user, team, db):
    a, people = team
    content = "﻿title;severity;asset\nOpen redirect;low;app.example.test\n".encode()
    r = upload(as_user(people["tester"]), a, "csv", "export.csv", content)
    assert r.status_code == 201, r.text
    v = findings(db, a)["Open redirect"]
    assert db.get(Asset, v.asset_id).asset_type == AssetType.HOST


# ------------------------------------------------------------ deduplication
def test_reimporting_the_same_file_is_a_no_op(as_user, team, db):
    a, people = team
    c = as_user(people["tester"])
    first = upload(c, a, "burp_xml", "burp.xml")
    again = upload(c, a, "burp_xml", "burp.xml")
    assert again.status_code == 200 and again.json()["already_imported"] is True
    assert again.json()["id"] == first.json()["id"]
    assert db.scalar(select(func.count()).select_from(ImportJob)) == 1
    assert len(findings(db, a)) == 2


def test_database_refuses_a_second_successful_import_of_one_file(db, f, team):
    a, _ = team
    for _ in range(2):
        db.add(
            ImportJob(
                assessment_id=a.id,
                importer=ImporterKind.CSV,
                original_filename="x.csv",
                sha256="ab" * 32,
                size_bytes=1,
                status=ImportStatus.SUCCEEDED,
            )
        )
    with pytest.raises(IntegrityError):
        db.flush()
    db.rollback()


def test_new_scan_matches_known_findings_and_flags_reappearance(as_user, team, db):
    a, people = team
    c = as_user(people["tester"])
    upload(c, a, "burp_xml", "burp.xml")
    sqli = findings(db, a)["SQL injection"]
    c.post(f"{VULNS}/{sqli.id}/status", json={"status": "fixed"})
    changed = (FIX / "burp.xml").read_text().replace("Mon Dec 01", "Tue Dec 02")  # new export
    r = upload(c, a, "burp_xml", "rescan.xml", changed)
    s = r.json()["stats"]
    assert (s["findings_created"], s["findings_matched"]) == (0, 2)
    assert s["reappeared"] == [{"finding_ref": sqli.finding_ref, "status": "fixed"}]
    assert (
        db.scalar(select(func.count()).where(VulnerabilitySource.vulnerability_id == sqli.id)) == 2
    )
    db.refresh(sqli)
    assert sqli.status == FindingStatus.FIXED  # never changed automatically


def test_import_matches_a_manually_logged_finding(as_user, team, db):
    a, people = team
    c = as_user(people["tester"])
    asset = c.post(
        "/api/v1/assets",
        json={
            "assessment_id": str(a.id),
            "name": "portal.example.test",
            "asset_type": "web_application",
            "url": "https://portal.example.test",
        },
    ).json()["id"]
    manual = c.post(
        VULNS,
        json={
            "assessment_id": str(a.id),
            "title": "SQLi in login (manual)",
            "severity": "critical",
            "asset_id": asset,
            "endpoint": "/login",
            "http_method": "POST",
            "parameter": "username",
            "cwe": "CWE-89",
        },
    ).json()
    s = upload(c, a, "burp_xml", "burp.xml").json()["stats"]
    assert (
        s["findings_matched"],
        s["findings_created"],
        s["assets_matched"],
        s["assets_created"],
    ) == (1, 1, 1, 0)
    v = db.get(Vulnerability, uuid.UUID(manual["id"]))
    assert (
        v.title == "SQLi in login (manual)" and v.severity.value == "critical"
    )  # analyst's data wins


def test_identical_rows_in_one_file_become_one_finding(as_user, team, db):
    a, people = team
    row = "XSS in search,medium,,,CWE-79,,app.example.test,host,,/search,GET,q\n"
    content = (
        "title,severity,cvss_vector,cvss_score,cwe,category,asset_name,asset_type,asset_url,endpoint,method,parameter\n"
        + row * 3
    )
    s = upload(as_user(people["tester"]), a, "csv", "dupes.csv", content).json()["stats"]
    assert (s["findings_created"], s["findings_merged"]) == (1, 2)
    v = findings(db, a)["XSS in search"]
    assert db.scalar(select(func.count()).where(VulnerabilitySource.vulnerability_id == v.id)) == 3


# ------------------------------------------------------------------- safety
XXE = b"""<?xml version="1.0"?><!DOCTYPE issues [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<issues><issue><name>&xxe;</name></issue></issues>"""
LAUGHS = b"""<?xml version="1.0"?><!DOCTYPE issues [<!ENTITY a "aaaaaaaaaa">
<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;"><!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">]>
<issues><issue><name>&c;</name></issue></issues>"""
YAML_BOMB = "openapi: 3.0.0\na: &a [x, x, x, x]\nb: &b [*a, *a, *a, *a]\npaths: {x: *b}\n"


@pytest.mark.parametrize(
    ("importer", "name", "content", "message"),
    [
        ("burp_xml", "xxe.xml", XXE, "XXE"),
        ("burp_xml", "laughs.xml", LAUGHS, "entity-expansion"),
        ("openapi", "bomb.yaml", YAML_BOMB, "aliases"),
        ("burp_xml", "scan.xml", (FIX / "nmap.xml").read_bytes(), "root element is <nmaprun>"),
        ("nmap_xml", "report.xml", b"PK\x03\x04\x00\x00binary", "not XML"),
        ("csv", "data.csv", b"PK\x03\x04\x00\x00binary", "binary data"),
        ("csv", "latin.csv", "title\ncaf\xe9\n".encode("latin-1"), "not UTF-8"),
        ("nuclei_json", "x.jsonl", b"not json\nstill not\n", "No line of this file is valid JSON"),
        ("burp_json", "x.json", b'{"a": NaN}', "NaN"),
        ("openapi", "x.json", b'{"info": {}}', "not an OpenAPI"),
        ("csv", "empty-header.csv", b"severity\nhigh\n", "no 'title' column"),
    ],
)
def test_unsafe_or_wrong_files_are_refused_and_recorded(
    as_user, team, db, importer, name, content, message
):
    a, people = team
    r = upload(as_user(people["tester"]), a, importer, name, content)
    assert r.status_code == 422, r.text
    err = r.json()["error"]
    assert message in err["message"]
    job = db.get(ImportJob, uuid.UUID(err["details"]["import_id"]))
    assert job.status == ImportStatus.FAILED and message in job.error_message
    assert db.scalar(select(func.count()).select_from(Vulnerability)) == 0
    assert db.scalar(select(func.count()).where(AuditLog.action == "import.failed")) == 1


@pytest.mark.parametrize(
    ("name", "content", "field"),
    [("burp.json", b"<issues/>", "file"), ("empty.xml", b"", "file")],
)
def test_wrong_extension_or_empty_file(as_user, team, name, content, field):
    a, people = team
    r = upload(as_user(people["tester"]), a, "burp_xml", name, content)
    assert r.status_code == 422 and r.json()["error"]["details"][0]["loc"] == ["body", field]


def test_hostile_strings_are_cleaned_before_storage(as_user, team, db):
    a, people = team
    record = {
        "template-id": "x\u0000y",
        "info": {
            "name": "Bad\u0000name \ud800 here",
            "severity": "low",
            "description": "a\u0000b\u0007c",
        },
        "host": "https://h.example.test",
        "matched-at": "https://h.example.test/p",
        "matcher-status": True,
    }
    r = upload(as_user(people["tester"]), a, "nuclei_json", "x.jsonl", json.dumps(record) + "\n")
    assert r.status_code == 201, r.text
    v = db.scalar(select(Vulnerability))
    assert v.title == "Bad name ? here" and "\x07" not in v.description
    raw = db.scalar(select(VulnerabilitySource.raw_record))
    assert "\x00" not in json.dumps(raw)


def test_unsafe_references_from_a_scanner_are_dropped(as_user, team, db):
    a, people = team
    content = "title,severity,references\nX,low,https://ok.test; javascript:alert(1); CVE-2024-1\n"
    r = upload(as_user(people["tester"]), a, "csv", "r.csv", content)
    assert findings(db, a)["X"].references == ["https://ok.test", "CVE-2024-1"]
    assert "unsafe" in r.json()["stats"]["warnings"][0]["message"]


def test_path_in_file_name_is_dropped(as_user, team, db):
    a, people = team
    r = upload(
        as_user(people["tester"]),
        a,
        "burp_xml",
        "../../etc/burp.xml",
        (FIX / "burp.xml").read_bytes(),
    )
    assert r.json()["original_filename"] == "burp.xml"


def test_too_many_findings_is_refused(as_user, team, monkeypatch):
    from app.core import config

    monkeypatch.setattr(config.get_settings(), "import_max_findings", 2)
    a, people = team
    r = upload(as_user(people["tester"]), a, "nmap_xml", "nmap.xml")
    assert r.status_code == 422 and "at most 2" in r.json()["error"]["message"]


# --------------------------------------------------------- request hygiene
def test_upload_requires_multipart_csrf_and_trusted_origin(as_user, team, client):
    a, people = team
    c = as_user(people["tester"])
    assert c.post(URL, json={"assessment_id": str(a.id)}).status_code == 415
    token = c.headers.pop("X-CSRF-Token")
    assert upload(c, a, "burp_xml", "burp.xml").status_code == 403
    c.headers["X-CSRF-Token"] = token
    c.headers["Origin"] = "https://evil.test"
    assert upload(c, a, "burp_xml", "burp.xml").status_code == 403
    assert upload(client, a, "burp_xml", "burp.xml").status_code == 401  # not signed in


def test_upload_body_limit(db, f, team):
    from fastapi.testclient import TestClient

    from app.core.config import Settings
    from app.core.db import get_db
    from app.main import create_app
    from tests.conftest import login_as

    app = create_app(Settings(import_max_bytes=20_000))
    app.dependency_overrides[get_db] = lambda: db
    a, people = team
    with TestClient(app) as c:
        login_as(c, people["tester"])
        r = upload(c, a, "csv", "big.csv", "title\n" + "x" * 200_000)
    assert r.status_code == 413


@pytest.mark.parametrize(
    ("who", "status"),
    [
        ("manager", 201),
        ("lead", 201),
        ("tester", 201),
        ("reviewer", 403),
        ("observer", 403),
        ("outsider", 404),
    ],
)
def test_import_permissions(as_user, team, who, status):
    a, people = team
    assert (
        upload(as_user(people[who]), a, "csv", "t.csv", "title,severity\nX,low\n").status_code
        == status
    )


def test_archived_demo_and_other_workspace(as_user, f, team):
    a, people = team
    a.status = AssessmentStatus.ARCHIVED
    c = as_user(people["manager"])
    assert upload(c, a, "csv", "t.csv", "title,severity\nX,low\n").status_code == 409
    demo = f.assessment(f.org("Demo", is_demo=True))
    assert upload(c, demo, "csv", "t.csv", "title,severity\nX,low\n").status_code == 403
    other = f.assessment(f.org("Other"))
    assert upload(c, other, "csv", "t.csv", "title,severity\nX,low\n").status_code == 404


# ------------------------------------------------------------ list / filter
def test_import_list_and_findings_filter(as_user, team, f, org):
    a, people = team
    c = as_user(people["tester"])
    job = upload(c, a, "burp_xml", "burp.xml").json()
    upload(c, a, "csv", "t.csv", "title,severity\nOnly in CSV,low\n")
    listed = c.get(URL, params={"assessment_id": str(a.id)}).json()
    assert listed["total"] == 2 and listed["items"][1]["original_filename"] == "burp.xml"
    titles = {v["title"] for v in c.get(VULNS, params={"import_id": job["id"]}).json()["items"]}
    assert titles == {"SQL injection", "Cross-site scripting (reflected)"}
    other = f.assessment(org, "Not mine")
    assert (
        as_user(people["outsider"]).get(URL, params={"assessment_id": str(a.id)}).status_code == 404
    )
    assert (
        as_user(people["tester"]).get(URL, params={"assessment_id": str(other.id)}).status_code
        == 404
    )
    assert as_user(people["outsider"]).get(f"{URL}/{job['id']}").status_code == 404


# --------------------------------------------------------------------- undo
def test_undo_removes_what_the_import_added(as_user, team, db):
    a, people = team
    c = as_user(people["lead"])
    job = upload(c, a, "openapi", "openapi.yaml").json()
    burp = upload(c, a, "burp_xml", "burp.xml").json()
    assert burp["can_undo"] is True
    r = c.delete(f"{URL}/{burp['id']}")
    assert r.status_code == 200, r.text
    assert r.json() == {"findings_removed": 2, "assets_removed": 1, "evidence_removed": 3}
    assert db.scalar(select(func.count()).select_from(Vulnerability)) == 0
    assert db.scalar(select(func.count()).select_from(Evidence)) == 0
    assert db.get(ImportJob, uuid.UUID(burp["id"])) is None
    assert db.scalar(select(func.count()).where(AuditLog.action == "import.reverted")) == 1
    assert db.get(ImportJob, uuid.UUID(job["id"])) is not None  # other imports untouched
    assert upload(c, a, "burp_xml", "burp.xml").status_code == 201  # can be imported again


def test_undo_is_refused_once_findings_were_worked_on(as_user, team, db):
    a, people = team
    c = as_user(people["lead"])
    job = upload(c, a, "burp_xml", "burp.xml").json()
    sqli = findings(db, a)["SQL injection"]
    c.post(f"{VULNS}/{sqli.id}/status", json={"status": "confirmed"})
    r = c.delete(f"{URL}/{job['id']}")
    assert r.status_code == 409
    assert r.json()["error"]["details"]["finding_refs"] == [sqli.finding_ref]
    assert len(findings(db, a)) == 2


def test_undo_keeps_findings_that_existed_before(as_user, team, db):
    a, people = team
    c = as_user(people["lead"])
    first = upload(c, a, "burp_xml", "burp.xml").json()
    second = upload(c, a, "burp_xml", "again.xml", (FIX / "burp.xml").read_text() + "\n").json()
    assert second["stats"]["findings_matched"] == 2
    assert c.delete(f"{URL}/{second['id']}").json()["findings_removed"] == 0
    assert len(findings(db, a)) == 2
    assert db.scalar(select(func.count()).select_from(VulnerabilitySource)) == 2  # first import's
    assert first["id"]


def test_undo_needs_lead_or_manager_and_a_successful_import(as_user, team):
    a, people = team
    job = upload(as_user(people["tester"]), a, "csv", "t.csv", "title,severity\nX,low\n").json()
    assert job["can_undo"] is False
    assert as_user(people["tester"]).delete(f"{URL}/{job['id']}").status_code == 403
    failed = upload(as_user(people["lead"]), a, "csv", "bad.csv", "severity\nhigh\n").json()
    failed_id = failed["error"]["details"]["import_id"]
    assert as_user(people["lead"]).delete(f"{URL}/{failed_id}").status_code == 409


def test_imported_findings_with_evidence_cannot_be_deleted_one_by_one(as_user, team, db):
    a, people = team
    c = as_user(people["lead"])
    upload(c, a, "burp_xml", "burp.xml")
    sqli = findings(db, a)["SQL injection"]
    r = c.delete(f"{VULNS}/{sqli.id}")
    assert r.status_code == 409 and r.json()["error"]["details"]["evidence"] == 2


# --------------------------------------------------------------- parser units
def test_burp_json_alternative_shapes():
    from app.services.vulniq.importers.burp import parse_burp_json

    issue = {"name": "X", "severity": "medium", "origin": "https://a.test", "path": "/"}
    for doc in ([issue], {"issues": [issue]}, {"issue_events": [{"issue": issue}]}):
        r = parse_burp_json(json.dumps(doc).encode(), "x.json")
        assert [f.title for f in r.findings] == ["X"]
    from app.services.vulniq.importers.base import ImportFormatError

    with pytest.raises(ImportFormatError, match="Not a supported Burp JSON"):
        parse_burp_json(b'{"something": 1}', "x.json")


def test_nuclei_json_array_and_unknown_severity():
    from app.services.vulniq.importers.nuclei import parse_nuclei

    doc = [
        {"template-id": "t", "info": {"name": "T", "severity": "unknown"}, "host": "10.0.0.1:22"}
    ]
    r = parse_nuclei(json.dumps(doc).encode(), "x.json")
    f = r.findings[0]
    assert (f.severity.value, f.endpoint) == ("info", "22/tcp")
    assert "informational" in r.warnings[0].message


def test_html_descriptions_become_plain_text():
    from app.services.vulniq.importers.base import html_to_text

    text, links = html_to_text(
        '<p>A <b>bold</b> claim</p><ul><li>one</li><li><a href="https://x.test">two</a></li></ul><script>alert(1)</script>'
    )
    assert text.startswith("A bold claim") and "- one\n- two" in text and "<" not in text
    assert links == ["https://x.test"]


def test_malformed_csv_and_nmap_without_hosts():
    from app.services.vulniq.importers.base import ImportFormatError
    from app.services.vulniq.importers.csv_import import parse_csv
    from app.services.vulniq.importers.nmap import parse_nmap_xml

    with pytest.raises(ImportFormatError, match="no data rows"):
        parse_csv(b"title,severity\n", "x.csv")
    with pytest.raises(ImportFormatError, match="no <host>"):
        parse_nmap_xml(b'<nmaprun scanner="nmap"></nmaprun>', "x.xml")


# ------------------------------------------------------------- loader units
@pytest.mark.parametrize(
    "doc",
    [
        # external entity over HTTP
        b'<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY x SYSTEM "http://127.0.0.1:9/x">]>'
        b"<nmaprun>&x;</nmaprun>",
        # parameter entity pulling an external DTD
        b'<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY % p SYSTEM "http://127.0.0.1:9/p.dtd">%p;]>'
        b"<nmaprun/>",
        # internal entity (expansion building block)
        b'<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY a "x">]><nmaprun>&a;</nmaprun>',
    ],
)
def test_xml_loader_refuses_every_entity_declaration(doc):
    from app.services.vulniq.importers.base import ImportFormatError, load_xml

    with pytest.raises(ImportFormatError, match="entities or external references"):
        load_xml(doc, ("nmaprun",), "Nmap XML")


def test_xml_loader_never_fetches_an_external_dtd(monkeypatch):
    """A DOCTYPE that only names an external DTD (as Nmap's does) parses
    without any network or file access."""
    import socket

    from app.services.vulniq.importers.base import load_xml

    def no_network(*_a, **_k):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "create_connection", no_network)
    monkeypatch.setattr(socket.socket, "connect", no_network)
    doc = b'<?xml version="1.0"?><!DOCTYPE nmaprun SYSTEM "http://127.0.0.1:9/nmap.dtd"><nmaprun/>'
    assert load_xml(doc, ("nmaprun",), "Nmap XML").tag == "nmaprun"


@pytest.mark.parametrize(
    "text",
    [
        "openapi: 3.0.0\nx: !!python/object/apply:os.system ['id']\n",
        "openapi: 3.0.0\nx: !!python/name:os.system\n",
    ],
)
def test_yaml_loader_refuses_python_tags(text):
    from app.services.vulniq.importers.base import ImportFormatError, load_yaml

    with pytest.raises(ImportFormatError):
        load_yaml(text, "OpenAPI")


def test_json_loader_refuses_deep_nesting():
    from app.services.vulniq.importers.base import ImportFormatError, load_json

    with pytest.raises(ImportFormatError):
        load_json("[" * 100_000 + "]" * 100_000, "Nuclei JSON")
