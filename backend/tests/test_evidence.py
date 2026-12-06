"""Phase 9: Evidence Library — storage, file checks, upload, preview, masking and
reveal, restriction, editing with history, comments, deletion, graph links,
raw scanner records, rights and isolation."""

from __future__ import annotations

import os
import stat
import struct
import threading
import uuid
import zlib
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import (
    AuditLog,
    Comment,
    Evidence,
    EvidenceRevision,
    RelationshipEvidence,
    VulnerabilitySource,
)
from app.models.enums import (
    AIAnalysisType,
    AssessmentStatus,
    EvidenceType,
    FindingSource,
    GraphNodeType,
    GraphRelationshipType,
    MemberRole,
    Severity,
    UserRole,
    ValidationStatus,
)
from app.services.evidence import library as lib
from app.services.evidence.files import EvidenceFileError, check_kind, detect, safe_filename
from app.services.evidence.storage import LocalStorage, StorageError, get_storage

API = "/api/v1"
SECRET = "s3cr3t-cookie-value-0123456789"
pg_only = pytest.mark.skipif(
    not os.environ.get("TEST_DATABASE_URL"), reason="concurrent writers need PostgreSQL"
)


def png(w: int = 4, h: int = 3) -> bytes:
    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))

    rows = b"".join(b"\x00" + b"\x10\x20\x30" * w for _ in range(h))
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(rows))
        + chunk(b"IEND", b"")
    )


def png_header(w: int, h: int) -> bytes:
    return (
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + struct.pack(">II", w, h) + b"\x08\x02\x00\x00\x00"
    )


REQUEST = f"POST /login HTTP/1.1\nHost: portal.example.test\nCookie: session={SECRET}\n\nuser=a"


# ------------------------------------------------------------------ fixtures
@pytest.fixture()
def team(f, db):
    org = f.org("Acme")
    a = f.assessment(org, "Portal VAPT")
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
    v1 = f.vuln(a, Severity.HIGH, title="IDOR in orders")
    v2 = f.vuln(a, Severity.MEDIUM, title="Reflected XSS")
    db.commit()
    return a, people, {"v1": v1, "v2": v2}


def upload(c, a, *, etype="http_request", title="Login request", name="req.http",
           data: bytes | None = None, text: str | None = None, **fields):  # fmt: skip
    form = {"assessment_id": str(a.id), "evidence_type": etype, "title": title}
    form.update({k: str(v).lower() if isinstance(v, bool) else str(v) for k, v in fields.items()})
    files: dict = {k: (None, v) for k, v in form.items()}
    if text is not None:
        files["text"] = (None, text)
    if data is not None or text is None:
        files["file"] = (
            name,
            data if data is not None else REQUEST.encode(),
            "application/octet-stream",
        )
    return c.post(f"{API}/evidence", files=files)


def detail(c, eid):
    return c.get(f"{API}/evidence/{eid}")


def audits(db, action):
    return db.scalar(select(func.count()).where(AuditLog.action == action))


# ------------------------------------------------------------------ storage
def test_storage_uses_random_keys_inside_its_root(tmp_path):
    s = LocalStorage(tmp_path)
    key = s.put(b"hello")
    assert len(key) == 35 and key[2] == "/"
    path = tmp_path / key
    assert path.read_bytes() == b"hello" == s.read(key)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert not [p for p in path.parent.iterdir() if p.name.startswith(".upload-")]
    for bad in (
        "../etc/passwd",
        "ab/../../x",
        "/etc/passwd",
        "ab/cd",
        "AB/" + "0" * 32,
        "ab\\" + "0" * 32,
    ):
        with pytest.raises(StorageError):
            s.read(bad)
    s.delete(key)
    s.delete(key)  # already gone: fine
    with pytest.raises(StorageError):
        s.read(key)


# -------------------------------------------------------------------- files
@pytest.mark.parametrize(
    ("name", "data", "kind"),
    [
        ("a.png", png(), "image"),
        ("a.jpg", b"\xff\xd8\xff\xe0" + b"\x00" * 20, "image"),
        ("a.gif", b"GIF89a" + struct.pack("<HH", 10, 10) + b"\x00" * 10, "image"),
        ("a.webp", b"RIFF\x00\x00\x00\x00WEBPVP8 " + b"\x00" * 10, "image"),
        ("a.pdf", b"%PDF-1.7\n...", "pdf"),
        ("a.http", REQUEST.encode(), "text"),
        ("a.log", "\ufeffutf-8 with BOM".encode(), "text"),
        ("a.txt", "utf-16 text".encode("utf-16"), "text"),
        ("a.har", b'{"log": {}}', "text"),
    ],
)
def test_accepted_files(name, data, kind):
    assert detect(data, name, max_text_chars=10_000).kind == kind


@pytest.mark.parametrize(
    ("name", "data", "msg"),
    [
        ("x.svg", b"<svg onload=alert(1)/>", "can't be uploaded"),
        ("x.html", b"<script>alert(1)</script>", "can't be uploaded"),
        ("x.exe", b"MZ\x90\x00", "can't be uploaded"),
        ("x.zip", b"PK\x03\x04", "can't be uploaded"),
        ("noext", b"hello", "can't be uploaded"),
        ("x.png", b"GET / HTTP/1.1", "not that format"),
        ("x.txt", png(), "is PNG but is named .txt"),
        ("x.jpg", png(), "is PNG but is named .jpg"),
        ("x.pdf", b"not a pdf", "not that format"),
        ("x.txt", b"a\x00b", "NUL"),
        ("x.txt", b"\xff\xfe\x00", "UTF-16"),
        ("x.txt", b"\xc3\x28 latin", "not text"),
        ("x.txt", b"", "empty"),
        ("x.png", png_header(70_000, 10), "too large"),
        ("x.png", png_header(12_000, 12_000), "too large"),
    ],
)
def test_refused_files(name, data, msg):
    with pytest.raises(EvidenceFileError) as exc:
        detect(data, name, max_text_chars=10_000)
    assert msg in str(exc.value)


def test_text_longer_than_the_limit_is_refused():
    with pytest.raises(EvidenceFileError):
        detect(b"x" * 101, "a.txt", max_text_chars=100)


def test_jpeg_dimensions_are_read_from_the_header():
    sof = b"\xff\xc0" + struct.pack(">HBHH", 17, 8, 20_000, 20_000) + b"\x00" * 10
    data = b"\xff\xd8" + b"\xff\xe0" + struct.pack(">H", 16) + b"\x00" * 14 + sof
    with pytest.raises(EvidenceFileError, match="too large"):
        detect(data, "a.jpg", max_text_chars=10)


def test_file_names_are_cleaned():
    assert safe_filename("../../etc/passwd") == "passwd"
    assert safe_filename("C:\\Users\\a\\shot.png") == "shot.png"
    assert safe_filename("bad\x00\x1fname.txt") == "badname.txt"
    long = "a" * 300 + ".png"
    assert safe_filename(long).endswith(".png") and len(safe_filename(long)) == 255
    assert safe_filename("...") is None and safe_filename(None) is None


def test_each_type_takes_its_kind_of_content():
    check_kind(EvidenceType.SCREENSHOT, "image")
    check_kind(EvidenceType.DOCUMENT, "pdf")
    with pytest.raises(EvidenceFileError, match="Screenshot evidence must be an image"):
        check_kind(EvidenceType.SCREENSHOT, "text")
    with pytest.raises(EvidenceFileError, match="must be text"):
        check_kind(EvidenceType.HTTP_REQUEST, "image")


# ------------------------------------------------------------------- upload
def test_uploading_a_text_file(as_user, team, db):
    a, people, v = team
    c = as_user(people["tester"])
    r = upload(c, a, vulnerability_id=v["v1"].id, description="Replayed in Burp.")
    assert r.status_code == 201, r.text
    d = r.json()
    assert (d["kind"], d["source"], d["has_file"], d["is_sensitive"], d["version"]) == (
        "text",
        "upload",
        True,
        True,
        1,
    )
    assert d["finding"]["finding_ref"] == v["v1"].finding_ref
    assert d["original_filename"] == "req.http" and d["mime_type"] == "text/plain"
    assert SECRET not in d["preview"]["text"] and d["preview"]["masked"]
    assert d["permissions"] == {"edit": True, "replace_content": True, "delete": False,
                                "reveal": True, "comment": True, "link_graph": True}  # fmt: skip
    e = db.get(Evidence, uuid.UUID(d["id"]))
    assert SECRET in e.content_text  # stored as uploaded; masked on read
    assert get_storage().read(e.storage_key) == REQUEST.encode()
    assert audits(db, "evidence.created") == 1
    assert audits(db, "vulnerability.evidence_changed") == 1  # in the finding's history
    finding = c.get(f"{API}/vulnerabilities/{v['v1'].id}").json()
    assert finding["evidence_count"] == 1 and SECRET not in str(finding["evidence"])


def test_pasting_text_stores_no_file(as_user, team):
    a, people, v = team
    d = upload(as_user(people["tester"]), a, etype="note", title="Note", text="Seen twice.").json()
    assert (d["kind"], d["has_file"], d["preview"]["text"]) == ("text", False, "Seen twice.")


def test_uploading_an_image_and_reading_it(as_user, team):
    a, people, v = team
    c = as_user(people["tester"])
    d = upload(c, a, etype="screenshot", title="Shot", name="shot.png", data=png()).json()
    assert (d["kind"], d["mime_type"], d["preview"]["text"]) == ("image", "image/png", None)
    r = as_user(people["observer"]).get(f"{API}/evidence/{d['id']}/file", params={"inline": "true"})
    assert r.status_code == 200 and r.content == png()
    assert r.headers["content-type"] == "image/png"
    assert r.headers["content-disposition"].startswith("inline;")
    assert "sandbox" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"


def test_a_pdf_is_always_a_download(as_user, team):
    a, people, v = team
    c = as_user(people["tester"])
    d = upload(
        c, a, etype="document", title="Scope letter", name="scope.pdf", data=b"%PDF-1.7 x"
    ).json()
    r = c.get(f"{API}/evidence/{d['id']}/file", params={"inline": "true"})
    assert r.headers["content-disposition"].startswith("attachment;")
    assert r.headers["content-type"] == "application/pdf"


def test_download_names_are_encoded_safely(as_user, team):
    a, people, v = team
    c = as_user(people["tester"])
    name = 'ré"sumé\r\nX-Evil: 1.png'
    d = upload(c, a, etype="screenshot", title="Shot", name=name, data=png()).json()
    r = c.get(f"{API}/evidence/{d['id']}/file")
    cd = r.headers["content-disposition"]
    assert "\r" not in cd and "\n" not in cd and "x-evil" not in {k.lower() for k in r.headers}
    assert "filename*=UTF-8''" in cd


@pytest.mark.parametrize(
    ("changes", "field"),
    [
        ({"title": ""}, "title"),
        ({"title": "a\x00b"}, "title"),
        ({"title": "x" * 301}, "title"),
        ({"evidence_type": "video"}, "evidence_type"),
        ({"evidence_type": ""}, "evidence_type"),
        ({"assessment_id": "nope"}, "assessment_id"),
        ({"captured_at": "yesterday"}, "captured_at"),
        ({"vulnerability_id": "nope"}, "vulnerability_id"),
        ({"restricted": "maybe"}, "restricted"),
        ({"description": "x" * 5001}, "description"),
    ],
)
def test_upload_validation(as_user, team, changes, field):
    a, people, v = team
    form = {
        "assessment_id": str(a.id),
        "evidence_type": "note",
        "title": "t",
        "text": "x",
        **changes,
    }
    r = as_user(people["tester"]).post(
        f"{API}/evidence", files={k: (None, x) for k, x in form.items()}
    )
    assert r.status_code == 422, r.text
    assert [d["loc"][-1] for d in r.json()["error"]["details"]] == [field], r.text


def test_more_upload_validation(as_user, team, f, db):
    a, people, v = team
    c = as_user(people["tester"])
    both = c.post(f"{API}/evidence", files={"assessment_id": (None, str(a.id)), "evidence_type": (None, "note"),
                  "title": (None, "t"), "text": (None, "x"), "file": ("a.txt", b"y", "text/plain")})  # fmt: skip
    assert both.status_code == 422 and "not both" in both.text
    neither = c.post(f"{API}/evidence", files={"assessment_id": (None, str(a.id)),
                     "evidence_type": (None, "note"), "title": (None, "t")})  # fmt: skip
    assert neither.status_code == 422
    other = f.assessment(a.organization, "Other")
    ov = f.vuln(other, title="elsewhere")
    dup = f.vuln(a, title="dup", duplicate_of_id=v["v1"].id)
    db.commit()
    assert upload(c, a, vulnerability_id=ov.id).status_code == 422
    r = upload(c, a, vulnerability_id=dup.id)
    assert r.status_code == 422 and v["v1"].finding_ref in r.text
    future = (datetime.now(UTC) + timedelta(days=1)).isoformat()
    assert upload(c, a, captured_at=future).status_code == 422
    assert upload(c, a, name="evil.svg", data=b"<svg/>").status_code == 422
    assert upload(c, a, etype="screenshot", name="a.txt", data=b"text").status_code == 422


def test_size_limits(as_user, team, monkeypatch):
    a, people, v = team
    c = as_user(people["tester"])
    # The request limit for uploads is the file limit plus room for the form.
    r = upload(c, a, name="huge.txt", data=b"x" * (get_settings().evidence_max_bytes + 100_000))
    assert r.status_code == 413
    monkeypatch.setattr(get_settings(), "evidence_max_bytes", 50_000)
    r = upload(c, a, name="big.txt", data=b"x" * 50_001)
    assert r.status_code == 422 and "larger than 50 KB" in r.text
    assert upload(c, a, name="ok.txt", data=b"x" * 50_000).status_code == 201


def test_json_routes_under_evidence_keep_the_normal_body_limit(as_user, team):
    a, people, v = team
    c = as_user(people["tester"])
    eid = upload(c, a).json()["id"]
    r = c.patch(f"{API}/evidence/{eid}", content=b'{"description": "' + b"x" * 1_100_000 + b'"}',
                headers={"Content-Type": "application/json"})  # fmt: skip
    assert r.status_code == 413


def test_the_assessment_quota_holds(as_user, team, monkeypatch):
    a, people, v = team
    c = as_user(people["tester"])
    monkeypatch.setattr(get_settings(), "evidence_assessment_quota_bytes", len(REQUEST) * 2)
    assert upload(c, a).status_code == 201
    assert upload(c, a).status_code == 201
    r = upload(c, a)
    assert r.status_code == 409 and "storage is full" in r.text
    assert upload(c, a, etype="note", text="Pasted text has no file.").status_code == 201
    lim = c.get(f"{API}/evidence/limits", params={"assessment_id": str(a.id)}).json()
    assert lim["used_bytes"] == len(REQUEST) * 2 and ".png" in lim["extensions"]


def test_a_failed_insert_leaves_no_file_behind(as_user, team, monkeypatch):
    a, people, v = team
    c = as_user(people["tester"])
    before = set(get_storage().keys())
    from app.services import audit

    def boom(*args, **kw):
        raise RuntimeError("database went away")

    monkeypatch.setattr(audit, "record", boom)
    assert upload(c, a, etype="screenshot", name="x.png", data=png()).status_code == 500
    assert set(get_storage().keys()) == before


# ------------------------------------------------------------- rights, CSRF
def test_rights_isolation_demo_and_archived(as_user, team, f, db):
    a, people, v = team
    eid = upload(as_user(people["tester"]), a).json()["id"]
    assert upload(as_user(people["observer"]), a).status_code == 403
    assert upload(as_user(people["reviewer"]), a).status_code == 403
    outsider = f.user(f.org("Other"), "Oz", UserRole.ADMINISTRATOR)
    demo = f.org("Demo", is_demo=True)
    da = f.assessment(demo, "Demo app")
    db.commit()
    o = as_user(outsider)
    for method, url in [
        ("get", f"/evidence/{eid}"), ("get", f"/evidence/{eid}/preview"),
        ("get", f"/evidence/{eid}/text"), ("get", f"/evidence/{eid}/file"),
        ("get", f"/assessments/{a.id}/evidence"), ("get", f"/evidence/limits?assessment_id={a.id}"),
        ("get", f"/assessments/{a.id}/graph/relationship-options"),
        ("post", f"/evidence/{eid}/reveal"), ("post", f"/evidence/{eid}/comments"),
        ("patch", f"/evidence/{eid}"), ("delete", f"/evidence/{eid}"),
    ]:  # fmt: skip
        kw = (
            {"json": {"body": "x"} if "comments" in url else {}}
            if method in ("post", "patch")
            else {}
        )
        assert getattr(o, method)(API + url, **kw).status_code == 404, url
    assert upload(o, a).status_code == 404
    assert upload(as_user(people["manager"]), da).status_code == 403  # demo: read-only
    a.status = AssessmentStatus.ARCHIVED
    db.commit()
    t = as_user(people["tester"])
    assert upload(t, a).status_code == 409
    assert t.patch(f"{API}/evidence/{eid}", json={"title": "x"}).status_code == 409
    # Revealing is a read: still allowed on an archived assessment.
    assert t.post(f"{API}/evidence/{eid}/reveal", json={}).status_code == 200


def test_uploads_need_csrf_origin_and_multipart(as_user, team):
    a, people, v = team
    c = as_user(people["tester"])
    token = c.headers.pop("X-CSRF-Token")
    assert upload(c, a).status_code == 403
    c.headers["X-CSRF-Token"] = token
    r = c.post(
        f"{API}/evidence", files={"title": (None, "t")}, headers={"Origin": "https://evil.example"}
    )
    assert r.status_code == 403
    assert c.post(f"{API}/evidence", json={"title": "t"}).status_code == 415


# ---------------------------------------------- masking, reveal, restriction
def test_reveal_is_audited_and_not_for_observers(as_user, team, db):
    a, people, v = team
    t = as_user(people["tester"])
    eid = upload(t, a).json()["id"]
    r = t.post(f"{API}/evidence/{eid}/reveal", json={})
    assert r.status_code == 200 and SECRET in r.json()["text"]
    assert audits(db, "evidence.revealed") == 1
    assert (
        as_user(people["reviewer"]).post(f"{API}/evidence/{eid}/reveal", json={}).status_code == 200
    )
    assert (
        as_user(people["observer"]).post(f"{API}/evidence/{eid}/reveal", json={}).status_code == 403
    )
    masked = as_user(people["observer"]).get(f"{API}/evidence/{eid}/text")
    assert masked.status_code == 200 and SECRET not in masked.text and "[redacted]" in masked.text
    assert "attachment" in masked.headers["content-disposition"]
    assert 'filename="req-masked.txt"' in masked.headers["content-disposition"]
    # The original text file is unmasked: reveal right only, audited.
    assert as_user(people["observer"]).get(f"{API}/evidence/{eid}/file").status_code == 403
    orig = t.get(f"{API}/evidence/{eid}/file")
    assert orig.status_code == 200 and SECRET.encode() in orig.content
    assert orig.headers["content-type"].startswith("text/plain")
    assert audits(db, "evidence.file_opened") == 1


def test_an_earlier_version_can_be_revealed(as_user, team, db):
    a, people, v = team
    t = as_user(people["tester"])
    eid = upload(t, a, etype="note", text=f"token={SECRET}").json()["id"]
    t.post(f"{API}/evidence/{eid}/content", files={"text": (None, "no secrets now")})
    assert (
        SECRET not in t.get(f"{API}/evidence/{eid}/preview", params={"version": 1}).json()["text"]
    )
    r = t.post(f"{API}/evidence/{eid}/reveal", json={"version": 1})
    assert r.status_code == 200 and r.json() == {"text": f"token={SECRET}", "version": 1}
    assert t.post(f"{API}/evidence/{eid}/reveal", json={"version": 7}).status_code == 404
    entry = db.scalar(select(AuditLog).where(AuditLog.action == "evidence.revealed"))
    assert entry.details == {"version": 1, "restricted": False} and SECRET not in str(entry.details)


def test_restricted_evidence_is_hidden_from_people_who_cant_reveal(as_user, team, f, db):
    a, people, v = team
    t = as_user(people["tester"])
    eid = upload(t, a, restricted=True, vulnerability_id=v["v1"].id).json()["id"]
    img = upload(t, a, etype="screenshot", name="s.png", data=png(), restricted=True).json()["id"]
    o = as_user(people["observer"])
    d = detail(o, eid).json()
    assert d["restricted"] and d["preview"]["hidden"] and d["preview"]["text"] is None
    assert d["title"] == "Login request"  # metadata stays visible
    for url in (f"/evidence/{eid}/text", f"/evidence/{eid}/file", f"/evidence/{img}/file"):
        assert o.get(API + url).status_code == 403, url
    finding = o.get(f"{API}/vulnerabilities/{v['v1'].id}").json()["evidence"][0]
    assert finding["hidden"] and finding["content"] is None
    # The attack graph's inspectors hide it too.
    n1 = f.node(a, "IDOR", GraphNodeType.VULNERABILITY, vulnerability_id=v["v1"].id)
    n2 = f.node(a, "Data", GraphNodeType.SENSITIVE_RESOURCE)
    rel = f.rel(a, n1, n2, ValidationStatus.ANALYST_VALIDATED)
    f.link(rel, db.get(Evidence, uuid.UUID(eid)))
    db.commit()
    nd = o.get(f"{API}/graph/nodes/{n1.id}").json()
    assert nd["finding_evidence"][0]["hidden"]
    rd = o.get(f"{API}/graph/relationships/{rel.id}").json()
    assert rd["evidence"][0]["hidden"] and rd["evidence"][0]["content"] is None
    # People who may reveal see it (masked), and opening the file is audited.
    assert not detail(as_user(people["reviewer"]), eid).json()["preview"]["hidden"]
    assert t.get(f"{API}/evidence/{img}/file").status_code == 200
    assert audits(db, "evidence.file_opened") == 1


def test_restricted_and_image_evidence_never_reach_the_ai(team, f, db):
    from app.services.ai import context

    a, people, v = team
    f.evidence(a, "open request", vulnerability_id=v["v1"].id, content_text="GET /open HTTP/1.1")
    f.evidence(
        a,
        "restricted log",
        vulnerability_id=v["v1"].id,
        content_text="RESTRICTED-LINE",
        restricted=True,
    )
    f.evidence(a, "a screenshot", vulnerability_id=v["v1"].id, content_text=None,
               evidence_type=EvidenceType.SCREENSHOT, mime_type="image/png", storage_key="ab/" + "0" * 32)  # fmt: skip
    db.commit()
    text = context.build(db, a, AIAnalysisType.EXPLANATION, [v["v1"].id], []).user
    assert "GET /open" in text and "RESTRICTED-LINE" not in text and "a screenshot" not in text


def test_a_confirmed_step_keeps_its_status_in_the_ai_context_with_only_restricted_evidence(
    team, f, db
):
    from app.services.ai import context

    a, people, v = team
    entry = f.node(a, "Internet", GraphNodeType.ENTRY_POINT, is_entry_point=True)
    vuln = f.node(a, "IDOR", GraphNodeType.VULNERABILITY, vulnerability_id=v["v1"].id)
    data = f.node(a, "Orders", GraphNodeType.SENSITIVE_RESOURCE, is_sensitive_resource=True)
    r1 = f.rel(
        a,
        entry,
        vuln,
        ValidationStatus.EVIDENCE_CONFIRMED,
        relationship_type=GraphRelationshipType.REACHES,
    )
    r2 = f.rel(
        a,
        vuln,
        data,
        ValidationStatus.EVIDENCE_CONFIRMED,
        relationship_type=GraphRelationshipType.EXPLOITS,
    )
    for r in (r1, r2):
        f.link(r, f.evidence(a, "restricted proof", content_text="HIDDEN-PROOF", restricted=True))
    db.commit()
    text = context.build(db, a, AIAnalysisType.ATTACK_PATH, [], [r1.id, r2.id]).user
    assert "HIDDEN-PROOF" not in text and "evidence-confirmed" in text


# ---------------------------------------------------------- edit, versions
def test_edits_keep_the_previous_state(as_user, team, db):
    a, people, v = team
    t = as_user(people["tester"])
    eid = upload(t, a).json()["id"]
    r = t.patch(f"{API}/evidence/{eid}", json={"title": "Login request (replayed)", "restricted": True,
                "vulnerability_id": str(v["v1"].id), "change_note": "Linked to the finding"})  # fmt: skip
    assert r.status_code == 200, r.text
    d = r.json()
    assert (d["version"], d["restricted"], d["finding"]["finding_ref"]) == (
        2,
        True,
        v["v1"].finding_ref,
    )
    rev = d["revisions"][0]
    assert (rev["version"], rev["title"], rev["change_note"], rev["restricted"]) == (
        1,
        "Login request",
        "Linked to the finding",
        False,
    )
    assert (
        t.patch(f"{API}/evidence/{eid}", json={"title": "Login request (replayed)"}).json()[
            "version"
        ]
        == 2
    )  # no change, no version
    assert t.patch(f"{API}/evidence/{eid}", json={"evidence_type": "screenshot"}).status_code == 422
    assert t.patch(f"{API}/evidence/{eid}", json={"title": None}).status_code == 422
    assert t.patch(f"{API}/evidence/{eid}", json={"unknown": 1}).status_code == 422
    d = t.patch(f"{API}/evidence/{eid}", json={"vulnerability_id": None}).json()
    assert d["finding"] is None and d["version"] == 3
    assert audits(db, "vulnerability.evidence_changed") == 2  # attached, then detached
    assert audits(db, "evidence.updated") == 2


def test_new_content_is_a_new_version_and_the_old_one_stays(as_user, team, db):
    a, people, v = team
    t = as_user(people["tester"])
    d = upload(t, a, etype="screenshot", name="v1.png", data=png(4, 3)).json()
    eid = d["id"]
    old_key = db.get(Evidence, uuid.UUID(eid)).storage_key
    r = t.post(
        f"{API}/evidence/{eid}/content",
        files={"file": ("v2.png", png(8, 6), "image/png"), "change_note": (None, "Cropped")},
    )
    assert r.status_code == 200, r.text
    d = r.json()
    assert (d["version"], d["original_filename"], d["revisions"][0]["original_filename"]) == (
        2,
        "v2.png",
        "v1.png",
    )
    assert get_storage().read(old_key) == png(4, 3)  # history keeps the old file
    old = t.get(f"{API}/evidence/{eid}/file", params={"version": 1})
    assert old.content == png(4, 3) and "v1-v1.png" in old.headers["content-disposition"]
    assert t.get(f"{API}/evidence/{eid}/file", params={"version": 9}).status_code == 404
    bad = t.post(f"{API}/evidence/{eid}/content", files={"text": (None, "a note")})
    assert bad.status_code == 422  # a screenshot stays an image
    txt = upload(t, a, etype="note", text="first").json()["id"]
    t.post(f"{API}/evidence/{txt}/content", files={"text": (None, "second")})
    assert t.get(f"{API}/evidence/{txt}/preview", params={"version": 1}).json()["text"] == "first"
    assert t.get(f"{API}/evidence/{txt}/preview").json()["text"] == "second"


def test_imported_evidence_is_kept_as_imported(as_user, team, f, db):
    from app.models import ImportJob
    from app.models.enums import ImporterKind, ImportStatus

    a, people, v = team
    job = ImportJob(assessment_id=a.id, importer=ImporterKind.CSV, original_filename="s.csv",
                    sha256="0" * 64, size_bytes=1, status=ImportStatus.SUCCEEDED, stats={})  # fmt: skip
    db.add(job)
    db.flush()
    e = f.evidence(a, "Scanner request", vulnerability_id=v["v1"].id, import_job_id=job.id)
    db.commit()
    t, lead = as_user(people["tester"]), as_user(people["lead"])
    d = detail(t, e.id).json()
    assert d["source"] == "import" and d["import_file_name"] == "s.csv"
    assert d["permissions"]["replace_content"] is False and d["permissions"]["edit"] is True
    assert (
        t.patch(f"{API}/evidence/{e.id}", json={"title": "Renamed", "restricted": True}).status_code
        == 200
    )
    assert (
        t.patch(f"{API}/evidence/{e.id}", json={"vulnerability_id": str(v["v2"].id)}).status_code
        == 409
    )
    assert t.post(f"{API}/evidence/{e.id}/content", files={"text": (None, "x")}).status_code == 409
    assert lead.delete(f"{API}/evidence/{e.id}").status_code == 409


@pg_only
def test_concurrent_edits_make_one_version_each(as_user, team, db):
    a, people, v = team
    eid = uuid.UUID(upload(as_user(people["tester"]), a, etype="note", text="v1").json()["id"])
    from app.schemas.evidence import EvidencePatch
    from app.services.access import Principal

    errors: list[BaseException] = []
    barrier = threading.Barrier(6)

    def go(i):
        sess = Session(bind=db.get_bind(), autoflush=False)
        try:
            u = sess.get(type(people["tester"]), people["tester"].id)
            barrier.wait(5)
            lib.update(
                sess, Principal(user=u, session=None), eid, EvidencePatch(title=f"Title {i}")
            )
            sess.commit()
        except BaseException as exc:  # noqa: BLE001 - asserted below
            errors.append(exc)
            sess.rollback()
        finally:
            sess.close()

    threads = [threading.Thread(target=go, args=(i,)) for i in range(6)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(20)
    assert errors == []
    db.expire_all()
    versions = sorted(
        db.scalars(select(EvidenceRevision.version).where(EvidenceRevision.evidence_id == eid))
    )
    assert versions == [1, 2, 3, 4, 5, 6] and db.get(Evidence, eid).version == 7


@pg_only
def test_concurrent_uploads_cant_overrun_the_quota(as_user, team, db, monkeypatch):
    a, people, v = team
    size = len(png())
    monkeypatch.setattr(get_settings(), "evidence_assessment_quota_bytes", size * 3)
    from app.services.access import Principal

    results: list[str] = []
    barrier = threading.Barrier(8)

    def go():
        sess = Session(bind=db.get_bind(), autoflush=False)
        try:
            u = sess.get(type(people["tester"]), people["tester"].id)
            content = lib.content_from((png(), "s.png"), None)
            barrier.wait(5)
            lib.create(sess, Principal(user=u, session=None), assessment_id=a.id,
                       evidence_type=EvidenceType.SCREENSHOT, title="s", description=None,
                       vulnerability_id=None, captured_at=None, restricted=False, content=content)  # fmt: skip
            sess.commit()
            results.append("ok")
        except Exception as exc:  # noqa: BLE001 - counted below
            sess.rollback()
            results.append(type(exc).__name__)
        finally:
            sess.close()

    threads = [threading.Thread(target=go) for _ in range(8)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(20)
    assert results.count("ok") == 3 and results.count("ConflictError") == 5, results
    db.expire_all()
    assert db.scalar(select(func.count()).select_from(Evidence)) == 3


# ----------------------------------------------------------- delete, links
def test_deleting_evidence_removes_versions_comments_and_files(as_user, team, db):
    a, people, v = team
    t, lead = as_user(people["tester"]), as_user(people["lead"])
    eid = upload(t, a, etype="screenshot", name="a.png", data=png()).json()["id"]
    t.post(f"{API}/evidence/{eid}/content", files={"file": ("b.png", png(5, 5), "image/png")})
    t.post(f"{API}/evidence/{eid}/comments", json={"body": "Looks right."})
    keys = [db.get(Evidence, uuid.UUID(eid)).storage_key,
            *db.scalars(select(EvidenceRevision.storage_key).where(EvidenceRevision.evidence_id == uuid.UUID(eid)))]  # fmt: skip
    assert t.delete(f"{API}/evidence/{eid}").status_code == 403  # testers can't delete
    assert lead.delete(f"{API}/evidence/{eid}").status_code == 204
    db.expire_all()
    assert db.get(Evidence, uuid.UUID(eid)) is None
    assert db.scalar(select(func.count()).select_from(EvidenceRevision)) == 0
    assert db.scalar(select(func.count()).select_from(Comment)) == 0
    assert all(not get_storage().exists(k) for k in keys)
    assert audits(db, "evidence.deleted") == 1


def test_evidence_that_supports_a_relationship_cant_be_deleted(as_user, team, f, db):
    a, people, v = team
    t, lead = as_user(people["tester"]), as_user(people["lead"])
    eid = upload(t, a).json()["id"]
    n1, n2 = f.node(a, "Login"), f.node(a, "Admin panel")
    rel = f.rel(a, n1, n2, ValidationStatus.ANALYST_VALIDATED)
    db.commit()
    opts = t.get(
        f"{API}/assessments/{a.id}/graph/relationship-options",
        params={"q": "admin", "evidence_id": eid},
    ).json()
    assert (
        opts["total"] == 1
        and opts["items"][0]["label"] == "Login → leads to → Admin panel"
        and not opts["items"][0]["linked"]
    )
    assert (
        t.post(
            f"{API}/graph/relationships/{rel.id}/evidence", json={"evidence_ids": [eid]}
        ).status_code
        == 200
    )
    d = detail(t, eid).json()
    assert (
        d["linked_relationships"][0]["label"] == "Login → leads to → Admin panel"
        and d["relationships"] == 1
    )
    r = lead.delete(f"{API}/evidence/{eid}")
    assert r.status_code == 409 and "unlink" in r.text
    assert t.get(
        f"{API}/assessments/{a.id}/graph/relationship-options", params={"evidence_id": eid}
    ).json()["items"][0]["linked"]


def test_deleting_an_assessment_removes_its_files(as_user, team, db):
    a, people, v = team
    eid = upload(as_user(people["tester"]), a, etype="screenshot", name="a.png", data=png()).json()[
        "id"
    ]
    key = db.get(Evidence, uuid.UUID(eid)).storage_key
    assert as_user(people["manager"]).delete(f"{API}/assessments/{a.id}").status_code == 204
    assert not get_storage().exists(key)


def test_prune_removes_only_unreferenced_files(as_user, team, db, monkeypatch, tmp_path):
    from app import cli

    a, people, v = team
    eid = upload(as_user(people["tester"]), a, etype="screenshot", name="a.png", data=png()).json()[
        "id"
    ]
    kept = db.get(Evidence, uuid.UUID(eid)).storage_key
    orphan = get_storage().put(b"left behind by a crash")
    monkeypatch.setattr(cli, "SessionLocal", lambda: Session(bind=db.get_bind()))
    assert cli.main(["prune-evidence-files", "--dry-run", "--min-age-minutes", "0"]) == 0
    assert get_storage().exists(orphan)
    assert cli.main(["prune-evidence-files", "--min-age-minutes", "0"]) == 0
    assert not get_storage().exists(orphan) and get_storage().exists(kept)


# ----------------------------------------------------------------- comments
def test_comments(as_user, team, db):
    a, people, v = team
    t, r, o, lead = (as_user(people[k]) for k in ("tester", "reviewer", "observer", "lead"))
    eid = upload(t, a).json()["id"]
    c1 = r.post(f"{API}/evidence/{eid}/comments", json={"body": "Response body missing."})
    assert c1.status_code == 201 and c1.json()["author"] == "Rae"
    assert o.post(f"{API}/evidence/{eid}/comments", json={"body": "x"}).status_code == 403
    assert t.post(f"{API}/evidence/{eid}/comments", json={"body": ""}).status_code == 422
    assert t.post(f"{API}/evidence/{eid}/comments", json={"body": "x" * 5001}).status_code == 422
    c2 = t.post(f"{API}/evidence/{eid}/comments", json={"body": "Added it."}).json()
    d = detail(t, eid).json()
    assert [c["body"] for c in d["comments_list"]] == ["Response body missing.", "Added it."] and d[
        "comments"
    ] == 2
    assert [c["can_delete"] for c in d["comments_list"]] == [False, True]
    assert t.delete(f"{API}/evidence-comments/{c1.json()['id']}").status_code == 403
    assert t.delete(f"{API}/evidence-comments/{c2['id']}").status_code == 204
    assert lead.delete(f"{API}/evidence-comments/{c1.json()['id']}").status_code == 204
    assert t.delete(f"{API}/evidence-comments/{uuid.uuid4()}").status_code == 404
    assert audits(db, "evidence.commented") == 2 and audits(db, "evidence.comment_deleted") == 2


# ----------------------------------------------------------------- listing
def test_listing_filters_and_counts(as_user, team, f, db):
    a, people, v = team
    t = as_user(people["tester"])
    e1 = upload(t, a, title="Login request", vulnerability_id=v["v1"].id).json()["id"]
    upload(t, a, etype="screenshot", title="Orders page", name="o.png", data=png(), restricted=True)
    upload(t, a, etype="note", title="Note on XSS", text="x", vulnerability_id=v["v2"].id)
    dup = f.vuln(a, title="dup", duplicate_of_id=v["v1"].id)
    f.evidence(a, "Duplicate's evidence", vulnerability_id=dup.id)
    db.commit()
    t.post(f"{API}/evidence/{e1}/comments", json={"body": "c"})
    url = f"{API}/assessments/{a.id}/evidence"
    body = t.get(url).json()
    assert (
        body["total"] == 4 and body["items"][0]["title"] == "Duplicate's evidence"
    )  # newest first
    assert next(i for i in body["items"] if i["id"] == e1)["comments"] == 1
    assert t.get(url, params={"evidence_type": "screenshot"}).json()["total"] == 1
    assert t.get(url, params={"restricted": "true"}).json()["items"][0]["title"] == "Orders page"
    assert t.get(url, params={"source": "upload"}).json()["total"] == 4
    assert t.get(url, params={"source": "import"}).json()["total"] == 0
    assert t.get(url, params={"q": "xss"}).json()["items"][0]["title"] == "Note on XSS"
    assert t.get(url, params={"q": "%"}).json()["total"] == 0  # wildcards are literal
    by_ref = t.get(url, params={"q": v["v2"].finding_ref.lower()}).json()
    assert [i["title"] for i in by_ref["items"]] == ["Note on XSS"]
    fam = t.get(url, params={"vulnerability_id": str(v["v1"].id)}).json()
    assert {i["title"] for i in fam["items"]} == {"Login request", "Duplicate's evidence"}
    assert t.get(url, params={"page_size": 2, "page": 2}).json()["items"].__len__() == 2
    assert t.get(url, params={"evidence_type": "video"}).status_code == 422


# ----------------------------------------------------------- scanner records
def test_scanner_records_are_masked_and_revealed_on_request(as_user, team, f, db):
    a, people, v = team
    s = VulnerabilitySource(assessment_id=a.id, vulnerability_id=v["v1"].id, scanner=FindingSource.NUCLEI,
                            scanner_ref="t-1", raw_record={"request": f"Cookie: session={SECRET}", "password": "hunter22"})  # fmt: skip
    db.add(s)
    db.commit()
    o, t = as_user(people["observer"]), as_user(people["tester"])
    rec = o.get(f"{API}/vulnerability-sources/{s.id}/record").json()
    assert rec["masked"] and SECRET not in rec["text"] and "hunter22" not in rec["text"]
    assert o.post(f"{API}/vulnerability-sources/{s.id}/reveal").status_code == 403
    rv = t.post(f"{API}/vulnerability-sources/{s.id}/reveal")
    assert rv.status_code == 200 and SECRET in rv.json()["text"]
    assert audits(db, "evidence.record_revealed") == 1
    outsider = as_user(f.user(f.org("Other"), "Oz", UserRole.ADMINISTRATOR))
    db.commit()
    assert outsider.get(f"{API}/vulnerability-sources/{s.id}/record").status_code == 404
    finding = t.get(f"{API}/vulnerabilities/{v['v1'].id}").json()
    assert finding["sources"][0]["id"] == str(s.id) and finding["sources"][0]["has_record"]


# --------------------------------------------------------------------- demo
def test_demo_has_sample_evidence_and_rebuilding_it_removes_old_files(db, as_user, f):
    from app.services.demo_seed import seed_demo_workspace

    org = seed_demo_workspace(db)
    db.commit()
    rows = db.scalars(
        select(Evidence).where(Evidence.import_job_id.is_(None), Evidence.title.like("%demo%"))
    ).all()
    titles = {e.title for e in rows}
    assert {
        "Tester's reproduction note (demo)",
        "Screenshot placeholder (synthetic image, demo)",
    } <= titles
    shot = next(e for e in rows if e.mime_type == "image/png")
    assert get_storage().exists(shot.storage_key)
    assert any(e.restricted for e in rows)
    note = next(e for e in rows if e.title.startswith("Tester's"))
    assert (
        note.version == 2
        and db.scalar(select(func.count()).where(EvidenceRevision.evidence_id == note.id)) == 1
    )
    _org, old = seed_demo_workspace(db, return_old_files=True)
    db.commit()
    assert shot.storage_key in old.evidence
    viewer = f.user(f.org("Acme"), "Vic", UserRole.SECURITY_MANAGER)
    db.commit()
    c = as_user(viewer)
    restricted = db.scalar(select(Evidence).where(Evidence.restricted.is_(True)))
    d = detail(c, restricted.id).json()
    assert d["preview"]["hidden"] and not d["permissions"]["reveal"]  # demo: nobody reveals
    assert org.is_demo


def test_ids_that_do_not_exist_are_404(as_user, team):
    a, people, v = team
    c = as_user(people["manager"])
    assert c.get(f"{API}/evidence/{uuid.uuid4()}").status_code == 404
    assert c.get(f"{API}/vulnerability-sources/{uuid.uuid4()}/record").status_code == 404
    assert c.get(f"{API}/evidence/not-a-uuid").status_code == 422


def test_storage_folder_is_outside_the_source_tree():
    root = Path(get_settings().evidence_storage_dir).resolve()
    assert Path(__file__).resolve().parents[2] not in root.parents


# ===================================================== Phase 9 review (2026-12-05)
def webp_header(w: int, h: int, chunk: bytes = b"VP8X") -> bytes:
    if chunk == b"VP8X":
        body = b"\x00\x00\x00\x00" + (w - 1).to_bytes(3, "little") + (h - 1).to_bytes(3, "little")
    elif chunk == b"VP8L":
        bits = (w - 1) | ((h - 1) << 14)
        body = b"\x2f" + bits.to_bytes(4, "little")
    else:  # VP8 (lossy): frame tag, start code, 14-bit sizes
        body = b"\x00\x00\x00\x9d\x01\x2a" + struct.pack("<HH", w, h)
    return (
        b"RIFF"
        + struct.pack("<I", 4 + 8 + len(body))
        + b"WEBP"
        + chunk
        + struct.pack("<I", len(body))
        + body
    )


@pytest.mark.parametrize("chunk", [b"VP8X", b"VP8L", b"VP8 "])
def test_webp_dimensions_are_checked(chunk):
    assert detect(webp_header(64, 48, chunk), "a.webp", max_text_chars=10).kind == "image"
    with pytest.raises(EvidenceFileError, match="too large"):
        detect(webp_header(16_000, 16_000, chunk), "a.webp", max_text_chars=10)


def test_metadata_edits_dont_count_a_file_twice_against_the_quota(as_user, team):
    a, people, v = team
    t = as_user(people["tester"])
    eid = upload(t, a, etype="screenshot", name="s.png", data=png()).json()["id"]
    for i in range(3):
        assert t.patch(f"{API}/evidence/{eid}", json={"title": f"Shot {i}"}).status_code == 200
    lim = t.get(f"{API}/evidence/limits", params={"assessment_id": str(a.id)}).json()
    assert lim["used_bytes"] == len(png())
    t.post(f"{API}/evidence/{eid}/content", files={"file": ("b.png", png(9, 9), "image/png")})
    lim = t.get(f"{API}/evidence/limits", params={"assessment_id": str(a.id)}).json()
    assert lim["used_bytes"] == len(png()) + len(png(9, 9))


def test_restricted_evidence_hides_its_free_text_too(as_user, team, db):
    a, people, v = team
    t, o = as_user(people["tester"]), as_user(people["observer"])
    eid = upload(t, a, restricted=True, description="cookie for admin is s3cr3t").json()["id"]
    t.patch(f"{API}/evidence/{eid}", json={"title": "Renamed", "change_note": "added admin cookie"})
    as_user(people["reviewer"]).post(f"{API}/evidence/{eid}/comments", json={"body": "token works"})
    d = detail(o, eid).json()
    assert d["description"] is None and d["comments_list"] == [] and d["comments"] == 1
    assert [r["change_note"] for r in d["revisions"]] == [None]
    seen = detail(t, eid).json()
    assert seen["description"] == "cookie for admin is s3cr3t" and len(seen["comments_list"]) == 1
    # Searching can't be used to read a restricted description.
    url = f"{API}/assessments/{a.id}/evidence"
    assert o.get(url, params={"q": "s3cr3t"}).json()["total"] == 0
    assert t.get(url, params={"q": "s3cr3t"}).json()["total"] == 1


def test_free_text_around_evidence_is_masked(as_user, team):
    a, people, v = team
    t = as_user(people["tester"])
    eid = upload(t, a, description=f"Cookie: session={SECRET}").json()["id"]
    t.post(f"{API}/evidence/{eid}/comments", json={"body": f"replayed with token={SECRET}"})
    d = detail(as_user(people["observer"]), eid).json()
    assert SECRET not in str(d) and "[redacted]" in d["description"]


def test_a_scanner_record_follows_the_restriction_of_its_imported_evidence(as_user, team, db):
    from app.models import ImportJob
    from app.models.enums import ImporterKind, ImportStatus

    a, people, v = team
    job = ImportJob(assessment_id=a.id, importer=ImporterKind.BURP_XML, original_filename="b.xml",
                    sha256="1" * 64, size_bytes=1, status=ImportStatus.SUCCEEDED, stats={})  # fmt: skip
    db.add(job)
    db.flush()
    s = VulnerabilitySource(assessment_id=a.id, vulnerability_id=v["v1"].id, import_job_id=job.id,
                            scanner=FindingSource.BURP, raw_record={"request": "GET /pii?ssn=1"})  # fmt: skip
    e = Evidence(assessment_id=a.id, vulnerability_id=v["v1"].id, import_job_id=job.id,
                 evidence_type=EvidenceType.HTTP_REQUEST, title="Burp request", content_text="GET /pii?ssn=1")  # fmt: skip
    db.add_all([s, e])
    db.commit()
    o, t = as_user(people["observer"]), as_user(people["tester"])
    assert o.get(f"{API}/vulnerability-sources/{s.id}/record").status_code == 200
    t.patch(f"{API}/evidence/{e.id}", json={"restricted": True})
    r = o.get(f"{API}/vulnerability-sources/{s.id}/record")
    assert r.status_code == 403 and "restricted" in r.text
    src = o.get(f"{API}/vulnerabilities/{v['v1'].id}").json()["sources"][0]
    assert src["has_record"] is False
    assert t.get(f"{API}/vulnerability-sources/{s.id}/record").status_code == 200


def test_a_missing_file_is_404_not_500(as_user, team, db):
    a, people, v = team
    t = as_user(people["tester"])
    eid = upload(t, a, etype="screenshot", name="s.png", data=png()).json()["id"]
    get_storage().delete(db.get(Evidence, uuid.UUID(eid)).storage_key)
    r = t.get(f"{API}/evidence/{eid}/file")
    assert r.status_code == 404 and "missing" in r.text


def test_change_notes_on_new_versions_are_validated(as_user, team):
    a, people, v = team
    t = as_user(people["tester"])
    eid = upload(t, a, etype="note", text="v1").json()["id"]
    r = t.post(
        f"{API}/evidence/{eid}/content",
        files={"text": (None, "v2"), "change_note": (None, "bad\x1b[31m")},
    )
    assert r.status_code == 422
    assert t.post(f"{API}/evidence/{eid}/reveal", json={"version": 10**12}).status_code == 422


def test_a_failed_commit_leaves_no_file_behind(as_user, team, monkeypatch):
    from sqlalchemy.orm import Session as S

    a, people, v = team
    c = as_user(people["tester"])
    before = set(get_storage().keys())
    real = S.commit

    def boom(self):
        if any(isinstance(o, Evidence) for o in self.new) or self.info.get("evidence_upload"):
            raise RuntimeError("connection lost at commit")
        return real(self)

    monkeypatch.setattr(S, "commit", boom)
    from app.services.evidence import library

    orig = library.create

    def mark(db, *args, **kw):
        db.info["evidence_upload"] = True
        return orig(db, *args, **kw)

    monkeypatch.setattr(library, "create", mark)
    assert upload(c, a, etype="screenshot", name="x.png", data=png()).status_code == 500
    assert set(get_storage().keys()) == before


def test_prune_spares_recent_files_and_old_temporary_files_go(as_user, team, db, monkeypatch):
    from app import cli

    a, people, v = team
    storage = get_storage()
    fresh = storage.put(b"an upload whose row isn't committed yet")
    old = storage.put(b"left by a crash long ago")
    past = datetime.now().timestamp() - 7200
    os.utime(Path(storage.root) / old, (past, past))
    tmp = Path(storage.root) / old.split("/")[0] / ".upload-crashed"
    tmp.write_bytes(b"half a file")
    os.utime(tmp, (past, past))
    monkeypatch.setattr(cli, "SessionLocal", lambda: Session(bind=db.get_bind()))
    assert cli.main(["prune-evidence-files"]) == 0
    assert storage.exists(fresh) and not storage.exists(old) and not tmp.exists()
    storage.delete(fresh)


@pg_only
def test_a_comment_deleted_twice_at_once_is_deleted_and_audited_once(as_user, team, db):
    a, people, v = team
    t = as_user(people["tester"])
    eid = upload(t, a).json()["id"]
    cid = uuid.UUID(t.post(f"{API}/evidence/{eid}/comments", json={"body": "x"}).json()["id"])
    from app.services.access import Principal

    results: list[str] = []
    barrier = threading.Barrier(4)

    def go():
        sess = Session(bind=db.get_bind(), autoflush=False)
        try:
            u = sess.get(type(people["lead"]), people["lead"].id)
            barrier.wait(5)
            lib.delete_comment(sess, Principal(user=u, session=None), cid)
            sess.commit()
            results.append("ok")
        except Exception as exc:  # noqa: BLE001 - counted below
            sess.rollback()
            results.append(type(exc).__name__)
        finally:
            sess.close()

    threads = [threading.Thread(target=go) for _ in range(4)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(20)
    assert results.count("ok") == 1 and results.count("NotFoundError") == 3, results
    assert audits(db, "evidence.comment_deleted") == 1


@pg_only
def test_deleting_an_assessment_during_an_upload_leaves_no_file_behind(as_user, team, db):
    from app.services.access import Principal
    from app.services.assessments import delete_assessment

    a, people, v = team
    written, go = threading.Event(), threading.Event()
    real = get_storage()

    class SlowStorage(LocalStorage):
        def put(self, data):
            key = super().put(data)
            written.set()
            go.wait(10)
            return key

    slow = SlowStorage(real.root)
    errors: list[BaseException] = []

    def uploader():
        sess = Session(bind=db.get_bind(), autoflush=False)
        try:
            u = sess.get(type(people["tester"]), people["tester"].id)
            lib.create(sess, Principal(user=u, session=None), assessment_id=a.id,
                       evidence_type=EvidenceType.SCREENSHOT, title="s", description=None,
                       vulnerability_id=None, captured_at=None, restricted=False,
                       content=lib.content_from((png(), "s.png"), None), storage=slow)  # fmt: skip
            sess.commit()
        except BaseException as exc:  # noqa: BLE001 - asserted below
            errors.append(exc)
            sess.rollback()
        finally:
            sess.close()

    def deleter():
        sess = Session(bind=db.get_bind(), autoflush=False)
        try:
            u = sess.get(type(people["manager"]), people["manager"].id)
            written.wait(10)
            files = delete_assessment(sess, Principal(user=u, session=None), a.id)
            sess.commit()
            lib.remove_files(files.evidence)
        except BaseException as exc:  # noqa: BLE001 - asserted below
            errors.append(exc)
            sess.rollback()
        finally:
            sess.close()

    before = set(real.keys())
    t1, t2 = threading.Thread(target=uploader), threading.Thread(target=deleter)
    t1.start()
    t2.start()
    written.wait(10)
    import time

    time.sleep(0.5)  # the deleter is now waiting for the upload's lock
    go.set()
    t1.join(20)
    t2.join(20)
    assert errors == []
    assert set(real.keys()) == before


def _race(db, people, eid, rel_id):
    """Delete (lead) and link (tester) one evidence item at the same moment."""
    from sqlalchemy.exc import IntegrityError

    from app.core.errors import ConflictError
    from app.services.access import Principal
    from app.services.attackgraph import graph

    outcomes: dict[str, str] = {}
    barrier = threading.Barrier(2)
    actions = {
        "delete": ("lead", lambda s, p: lib.delete(s, p, eid)),
        "link": ("tester", lambda s, p: graph.link_evidence(s, p, rel_id, [eid], None)),
    }

    def run(name):
        who, fn = actions[name]
        sess = Session(bind=db.get_bind(), autoflush=False)
        try:
            u = sess.get(type(people[who]), people[who].id)
            barrier.wait(5)
            fn(sess, Principal(user=u, session=None))
            sess.commit()
            outcomes[name] = "ok"
        except (ConflictError, IntegrityError) as exc:
            sess.rollback()
            outcomes[name] = type(exc).__name__
        finally:
            sess.close()

    threads = [threading.Thread(target=run, args=(n,)) for n in actions]
    for th in threads:
        th.start()
    for th in threads:
        th.join(20)
    return outcomes


@pg_only
def test_deleting_evidence_while_it_is_being_linked_never_loses_a_link(as_user, team, f, db):
    from app.services.access import Principal
    from app.services.attackgraph import graph

    a, people, v = team
    rel = f.rel(a, f.node(a, "Login"), f.node(a, "Admin"), ValidationStatus.ANALYST_VALIDATED)
    db.commit()
    t = as_user(people["tester"])
    for i in range(6):
        eid = uuid.UUID(upload(t, a, title=f"race {i}").json()["id"])
        outcomes = _race(db, people, eid, rel.id)
        db.expire_all()
        exists = db.get(Evidence, eid) is not None
        linked = db.scalar(select(func.count()).where(RelationshipEvidence.evidence_id == eid))
        # Exactly one wins, and a link never points at deleted evidence.
        assert list(outcomes.values()).count("ok") == 1, outcomes
        assert (exists, linked) in {(True, 1), (False, 0)}, (outcomes, exists, linked)
        if exists:
            graph.unlink_evidence(db, Principal(user=people["lead"], session=None), rel.id, eid)
            db.commit()
