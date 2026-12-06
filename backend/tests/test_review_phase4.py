"""Regression tests for the Phase 4 review (scanner imports)."""

from __future__ import annotations

import json
import os
import threading
import time

import pytest
from sqlalchemy import event, func, select
from sqlalchemy.orm import Session

from app.models import (
    Asset,
    AssetRelationship,
    AuditLog,
    Evidence,
    ImportJob,
    Vulnerability,
    VulnerabilitySource,
)
from app.models.enums import (
    AssetType,
    EvidenceType,
    FindingStatus,
    ImporterKind,
    MemberRole,
    UserRole,
)
from app.schemas.vulnerability import StatusChange
from app.services import vulnerabilities as vuln_svc
from app.services.access import Principal
from app.services.vulniq import ingest
from app.services.vulniq.redact import MASK, mask_value, redact

URL = "/api/v1/imports"
VULNS = "/api/v1/vulnerabilities"
pg_only = pytest.mark.skipif(
    not os.environ.get("TEST_DATABASE_URL"), reason="concurrent writers need PostgreSQL"
)


@pytest.fixture()
def team(f):
    org = f.org("Acme")
    a = f.assessment(org, "Portal VAPT")
    people = {
        "lead": f.user(org, "Lea", UserRole.SECURITY_ANALYST),
        "tester": f.user(org, "Tom", UserRole.SECURITY_ANALYST),
        "observer": f.user(org, "Vic", UserRole.VIEWER),
    }
    f.member(a, people["lead"], MemberRole.LEAD)
    f.member(a, people["tester"], MemberRole.TESTER)
    f.member(a, people["observer"], MemberRole.OBSERVER)
    return a, people


def upload(client, a, importer, name, data):
    if isinstance(data, str):
        data = data.encode()
    return client.post(
        URL,
        data={"assessment_id": str(a.id), "importer": importer},
        files={"file": (name, data, "application/octet-stream")},
    )


def nuclei_line(**kw) -> str:
    rec = {
        "template-id": "t",
        "info": {"name": "Probe", "severity": "high"},
        "type": "http",
        "host": "https://portal.example.test",
        "matched-at": "https://portal.example.test/",
        "timestamp": "2026-11-30T10:00:00Z",
    }
    rec.update(kw)
    return json.dumps(rec) + "\n"


# ------------------------------------------------------------------ masking
SECRETS = [
    ("X-API-Key: s3cr3t-hdr", "s3cr3t-hdr"),
    ("Private-Token: s3cr3t-gitlab", "s3cr3t-gitlab"),
    ("X-Session-Token: s3cr3t-session", "s3cr3t-session"),
    ("  password: s3cr3t-yaml", "s3cr3t-yaml"),
    ('{"accessToken":"s3cr3t-camel"}', "s3cr3t-camel"),
    ('{"refreshToken": "s3cr3t-refresh"}', "s3cr3t-refresh"),
    ('{"password":"correct horse s3cr3t battery"}', "s3cr3t"),
    ('{"password":"a\\"s3cr3t-escaped"}', "s3cr3t-escaped"),
    ("<password>s3cr3t-xml</password>", "s3cr3t-xml"),
    ('<ns1:SessionId a="1">s3cr3t-soap</ns1:SessionId>', "s3cr3t-soap"),
    ("DB_PASSWORD=s3cr3t-env", "s3cr3t-env"),
    ("user=bob&auth_token=s3cr3t-form", "s3cr3t-form"),
    ("GET /cb?x=1&api-key=s3cr3t-query HTTP/1.1", "s3cr3t-query"),
    ("curl -H 'X-API-Key: s3cr3t-curl' https://x.test/", "s3cr3t-curl"),
    ('curl -H "Authorization: Bearer s3cr3tcurlbearer"', "s3cr3tcurlbearer"),
    ('<input type="hidden" name="csrf_token" value="s3cr3t-hidden">', "s3cr3t-hidden"),
    ('Content-Disposition: form-data; name="password"\r\n\r\ns3cr3t-multi\r\n', "s3cr3t-multi"),
    ("https://admin:s3cr3t-urlpw@db.example.test/", "s3cr3t-urlpw"),
    ("key AKIAK7AWSEXAMPLE0000 leaked", "AKIAK7AWSEXAMPLE0000"),
    ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlLXMzY3IzdA", "c2lnbmF0dXJlLXMzY3IzdA"),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIEs3cr3t\n-----END RSA PRIVATE KEY-----", "MIIEs3cr3t"),
    ("tok ghp_abcdefghijklmnopqrstuvwxyz0123456789", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"),
    ("Cookie: theme=dark; sid=s3cr3t-cookie", "s3cr3t-cookie"),
    ("Set-Cookie: s=s3cr3t-setcookie; HttpOnly", "s3cr3t-setcookie"),
]


@pytest.mark.parametrize(("text", "secret"), SECRETS)
def test_masking_covers_common_credential_forms(text, secret):
    """Regression: camelCase keys, suffixed names (auth_token, DB_PASSWORD),
    quoted values with spaces, XML/HTML/multipart fields, curl headers, JWTs,
    keys and private-key blocks were shown in clear."""
    out, changed = redact(text)
    assert changed and secret not in out and MASK in out


@pytest.mark.parametrize(
    "text",
    [
        "Access-Control-Allow-Credentials: true",
        "The application uses HTTP Basic authentication over an unencrypted channel.",
        "Bearer tokens should be short-lived.",
        "Set a strong password: at least 12 characters.",
        "Session tokens should be regenerated after login.",
        "Content-Type: application/json",
    ],
)
def test_finding_text_masking_leaves_ordinary_prose_alone(text):
    assert redact(text, prose=True) == (text, False)


@pytest.mark.parametrize(
    ("value", "masked"),
    [
        ("nginx/1.18.0", False),
        ("admin@example.test", False),
        ("10.0.0.1", False),
        ("/api/v1/users/1234567890123456789", False),
        ("a1b2c3d4e5f6a7b8c9d0e1f2", True),
        ("sk_live_abcdefghijklmnop1234", True),
    ],
)
def test_extracted_values_that_look_like_tokens_are_masked(value, masked):
    assert mask_value(value)[1] is masked


@pytest.mark.parametrize(
    "text",
    [
        "token" * 20_000,
        "token " * 16_000,
        "'" * 100_000,
        "<" * 100_000,
        ("x" * 39 + "password" + "x" * 39 + " ") * 1_100,
        ('name="password"\r\n' + "h: v\r\n" * 5) * 3_000,
        "-----BEGIN RSA PRIVATE KEY-----" + "A" * 99_000,
    ],
)
def test_masking_stays_linear_on_hostile_text(text):
    started = time.perf_counter()
    redact(text)
    redact(text, prose=True)
    assert time.perf_counter() - started < 2


def test_secrets_copied_into_finding_text_are_masked_on_import(as_user, team, db):
    """Regression: Nuclei's extracted values and matched-at URL, and Burp's
    issue detail, were copied into the finding description unmasked."""
    a, people = team
    c = as_user(people["tester"])
    line = nuclei_line(
        **{
            "matched-at": "https://portal.example.test/login?token=s3cr3t-matched",
            "extracted-results": ["a1b2c3d4e5f6a7b8c9d0s3cr3t", "nginx/1.18.0"],
        }
    )
    r = upload(c, a, "nuclei_json", "n.jsonl", line)
    assert r.status_code == 201
    assert any(
        "masked in the text of 1 finding" in w["message"] for w in r.json()["stats"]["warnings"]
    )
    v = db.scalar(select(Vulnerability).where(Vulnerability.assessment_id == a.id))
    detail = c.get(f"{VULNS}/{v.id}").text
    assert "s3cr3t" not in detail and "nginx/1.18.0" in detail
    raw = db.scalar(select(VulnerabilitySource.raw_record))
    assert "s3cr3t-matched" in raw["matched-at"]  # the original record keeps it
    burp = (
        "<issues><issue><name>Session token in URL</name><host>https://portal.example.test</host>"
        "<path>/a?sessionid=s3cr3t-path</path><severity>Medium</severity>"
        "<issueDetail>&lt;p&gt;The URL contains a session token: "
        "&lt;b&gt;https://portal.example.test/a?sessionid=s3cr3t-detail&lt;/b&gt;&lt;/p&gt;"
        "</issueDetail></issue></issues>"
    )
    assert upload(c, a, "burp_xml", "b.xml", burp).status_code == 201
    v = db.scalar(select(Vulnerability).where(Vulnerability.title == "Session token in URL"))
    assert "s3cr3t" not in c.get(f"{VULNS}/{v.id}").text
    assert v.endpoint == f"/a?sessionid={MASK}"


def test_evidence_is_masked_before_it_is_shortened(as_user, team, db, f):
    """Regression: evidence was cut to the display length first, so a secret
    straddling the cut lost the closing quote the pattern needs."""
    a, people = team
    v = f.vuln(a, title="long")
    from app.services.evidence.display import PREVIEW_CHARS

    content = "x" * (PREVIEW_CHARS - 20) + '{"password":"s3cr3t-at-the-cut"}'
    f.evidence(a, "long response", vulnerability_id=v.id, content_text=content)
    db.commit()
    ev = as_user(people["observer"]).get(f"{VULNS}/{v.id}").json()["evidence"][0]
    assert ev["truncated"] and ev["masked"] and "s3cr3t" not in ev["content"]


# ------------------------------------------------------------------ batching
def test_a_large_import_is_written_in_batches(as_user, team, db):
    """Regression: every new finding was flushed on its own (three INSERTs per
    finding), so 20,000 findings took 46 s with the assessment locked."""
    a, people = team
    c = as_user(people["tester"])
    lines = "".join(
        nuclei_line(
            **{
                "template-id": f"t{i}",
                "info": {"name": f"Check {i}", "severity": "low"},
                "matched-at": f"https://portal.example.test/p/{i}",
                "request": f"GET /p/{i} HTTP/1.1\r\nHost: portal.example.test\r\n\r\n",
                "response": "HTTP/1.1 200 OK\r\n\r\nok",
            }
        )
        for i in range(600)
    )
    inserts = []
    engine = db.get_bind()

    def count(conn, cursor, statement, *args):
        if statement.lstrip().upper().startswith("INSERT"):
            inserts.append(statement)

    event.listen(engine, "before_cursor_execute", count)
    try:
        r = upload(c, a, "nuclei_json", "big.jsonl", lines)
    finally:
        event.remove(engine, "before_cursor_execute", count)
    assert r.status_code == 201 and r.json()["findings_created"] == 600
    assert len(inserts) < 40, len(inserts)
    assert (
        db.scalar(select(func.count()).select_from(Evidence).where(Evidence.assessment_id == a.id))
        == 1200
    )
    refs = sorted(int(x[3:]) for x in db.scalars(select(Vulnerability.finding_ref)))
    assert refs == list(range(1, 601))


def test_rescan_updates_last_seen_of_matched_findings(as_user, team, db):
    a, people = team
    c = as_user(people["tester"])
    first = nuclei_line(timestamp="2026-11-01T10:00:00Z")
    upload(c, a, "nuclei_json", "a.jsonl", first)
    # The same finding twice in one file: the later time wins.
    later = nuclei_line(timestamp="2026-11-20T10:00:00Z") + nuclei_line(
        timestamp="2026-11-25T10:00:00Z"
    )
    r = upload(c, a, "nuclei_json", "b.jsonl", later)
    assert r.json()["findings_matched"] == 1 and r.json()["findings_created"] == 0
    db.expire_all()
    v = db.scalar(select(Vulnerability))
    assert v.last_seen_at.replace(tzinfo=None).isoformat().startswith("2026-11-25T10:00")
    assert v.first_seen_at.replace(tzinfo=None).isoformat().startswith("2026-11-01T10:00")


# ------------------------------------------------------------------- assets
def test_an_unusable_ip_or_url_is_dropped_not_the_asset(as_user, team, db):
    """Regression: one invalid attribute dropped the whole asset, so its
    findings (or an API's endpoints) were left unlinked."""
    a, people = team
    c = as_user(people["tester"])
    r = upload(c, a, "nuclei_json", "ip.jsonl", nuclei_line(ip="not-an-ip"))
    assert r.status_code == 201
    assert any(
        "Imported without its IP address" in w["message"] for w in r.json()["stats"]["warnings"]
    )
    v = db.scalar(select(Vulnerability))
    assert v.asset_id is not None
    swagger = {"swagger": "2.0", "info": {"title": "WS"}, "host": "ws.example.test",
               "schemes": ["wss"], "paths": {"/x": {"get": {}}}}  # fmt: skip
    r = upload(c, a, "openapi", "ws.json", json.dumps(swagger))
    api = db.scalar(select(Asset).where(Asset.asset_type == AssetType.API))
    assert api is not None and api.name == "WS" and api.url is None
    assert db.scalar(select(func.count()).select_from(AssetRelationship)) == 1


def test_openapi_endpoints_belong_to_their_api(as_user, team, db):
    """Regression: /health of two different APIs became one endpoint asset."""
    a, people = team
    c = as_user(people["tester"])
    for title, host in (("Payments", "pay"), ("Users", "users")):
        spec = (
            f"openapi: 3.0.0\ninfo: {{title: {title}}}\n"
            f"servers: [{{url: 'https://{host}.example.test/v1'}}]\n"
            "paths:\n  /health: {get: {summary: up}}\n  /items/{id}: {get: {}}\n"
        )
        assert upload(c, a, "openapi", f"{host}.yaml", spec).status_code == 201
    eps = db.scalars(select(Asset).where(Asset.asset_type == AssetType.ENDPOINT)).all()
    assert len(eps) == 4
    assert {e.url for e in eps if e.name == "/health"} == {
        "https://pay.example.test/v1/health",
        "https://users.example.test/v1/health",
    }
    serverless = "openapi: 3.0.0\ninfo: {title: Internal}\npaths:\n  /health: {get: {}}\n"
    upload(c, a, "openapi", "internal.yaml", serverless)
    assert db.scalar(select(Asset).where(Asset.name == "Internal /health")) is not None


# --------------------------------------------------------------------- files
def test_long_file_names_keep_their_extension(as_user, team):
    """Regression: names over 255 characters were cut before the extension
    check, so a valid .csv was refused as the wrong file type."""
    a, people = team
    r = upload(as_user(people["tester"]), a, "csv", "n" * 1000 + ".csv", "title,severity\nX,high\n")
    assert r.status_code == 201
    name = r.json()["original_filename"]
    assert len(name) == 255 and name.endswith(".csv")


def test_csv_cells_over_128_kb_are_cut_not_refused(as_user, team, db):
    """Regression: Python's csv field limit refused the whole file."""
    a, people = team
    r = upload(
        as_user(people["tester"]),
        a,
        "csv",
        "c.csv",
        "title,severity,description\nX,high," + "d" * 200_000 + "\n",
    )
    assert r.status_code == 201
    v = db.scalar(select(Vulnerability))
    assert v.description.endswith("[truncated on import]")


# ---------------------------------------------------------------------- undo
def _import(db, people, a, name="u.csv", rows=5):
    p = Principal(user=people["tester"], session=None)
    data = ("title,severity\n" + "".join(f"F{i},high\n" for i in range(rows))).encode()
    job, _ = ingest.run_import(
        db, p, assessment_id=a.id, kind=ImporterKind.CSV, filename=name, data=data
    )
    db.commit()
    return job


def test_a_second_undo_of_one_import_is_404(db, team):
    a, people = team
    job = _import(db, people, a)
    p = Principal(user=people["lead"], session=None)
    ingest.undo_import(db, p, job.id)
    db.commit()
    with pytest.raises(Exception) as exc:
        ingest.undo_import(db, p, job.id)
    assert type(exc.value).__name__ == "NotFoundError"


@pg_only
def test_concurrent_undos_undo_once_and_audit_once(db, team):
    """Regression: four simultaneous undos all returned 200 and each wrote an
    audit entry; the later ones re-read the import from before the lock."""
    a, people = team
    job = _import(db, people, a)
    out: list[str] = []

    def run():
        s = Session(bind=db.get_bind(), autoflush=False)
        try:
            u = s.get(type(people["lead"]), people["lead"].id)
            ingest.undo_import(s, Principal(user=u, session=None), job.id)
            s.commit()
            out.append("undone")
        except Exception as exc:  # noqa: BLE001
            s.rollback()
            out.append(type(exc).__name__)
        finally:
            s.close()

    threads = [threading.Thread(target=run) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert sorted(out) == ["NotFoundError"] * 3 + ["undone"]
    db.expire_all()
    assert (
        db.scalar(
            select(func.count()).select_from(AuditLog).where(AuditLog.action == "import.reverted")
        )
        == 1
    )


@pg_only
def test_undo_refuses_instead_of_deadlocking_with_a_change_in_flight(db, team):
    """Regression: a status change holds its finding's row and needs the
    assessment's lock to write its history; undo held the assessment lock and
    waited for the finding's row, so the two deadlocked (500 for one of them).
    Undo now refuses at once (409) and the status change completes."""
    a, people = team
    job = _import(db, people, a)
    fid = db.scalar(select(Vulnerability.id).where(Vulnerability.finding_ref == "VX-0001"))
    triage = Session(bind=db.get_bind(), autoflush=False)
    tester = triage.get(type(people["tester"]), people["tester"].id)
    # The status change has locked its finding and not yet written its history.
    triage.execute(select(Vulnerability.id).where(Vulnerability.id == fid).with_for_update())
    out: list[str] = []

    def run_undo():
        s = Session(bind=db.get_bind(), autoflush=False)
        try:
            u = s.get(type(people["lead"]), people["lead"].id)
            ingest.undo_import(s, Principal(user=u, session=None), job.id)
            s.commit()
            out.append("undone")
        except Exception as exc:  # noqa: BLE001
            s.rollback()
            out.append(type(exc).__name__)
        finally:
            s.close()

    t = threading.Thread(target=run_undo)
    t.start()
    try:
        t.join(10)
        assert out == ["ConflictError"]
        vuln_svc.change_status(
            triage,
            Principal(user=tester, session=None),
            fid,
            StatusChange(status=FindingStatus.CONFIRMED),
        )
        triage.commit()
    finally:
        triage.rollback()  # on failure, release the row so the undo thread can end
        triage.close()
        t.join(30)
    db.expire_all()
    assert db.get(Vulnerability, fid).status == FindingStatus.CONFIRMED
    assert db.get(ImportJob, job.id) is not None


def test_lock_conflicts_are_409_not_500(client):
    from fastapi import APIRouter
    from sqlalchemy.exc import OperationalError

    class Deadlock(Exception):
        sqlstate = "40P01"

    router = APIRouter()

    @router.get("/api/v1/_deadlock")
    def boom():
        raise OperationalError("UPDATE …", {}, Deadlock())

    client.app.include_router(router)
    r = client.get("/api/v1/_deadlock")
    assert r.status_code == 409 and r.json()["error"]["code"] == "conflict"


def test_undo_still_removes_everything_after_batching(db, team):
    a, people = team
    job = _import(db, people, a, rows=30)
    assert db.scalar(select(func.count()).select_from(Vulnerability)) == 30
    counts = ingest.undo_import(db, Principal(user=people["lead"], session=None), job.id)
    db.commit()
    assert counts["findings_removed"] == 30
    assert db.scalar(select(func.count()).select_from(Vulnerability)) == 0
    assert db.scalar(select(func.count()).select_from(VulnerabilitySource)) == 0
    assert (
        db.scalar(
            select(func.count())
            .select_from(Evidence)
            .where(Evidence.evidence_type == EvidenceType.HTTP_REQUEST)
        )
        == 0
    )


def test_extracted_values_of_secret_templates_are_all_masked(as_user, team, db):
    a, people = team
    c = as_user(people["tester"])
    line = nuclei_line(
        **{
            "template-id": "exposed-api-token",
            "info": {"name": "Exposed token", "severity": "high", "tags": "exposure,token"},
            "extracted-results": ["plainsecretvalue"],
        }
    )
    assert upload(c, a, "nuclei_json", "t.jsonl", line).status_code == 201
    v = db.scalar(select(Vulnerability))
    assert "plainsecretvalue" not in c.get(f"{VULNS}/{v.id}").text
    assert v.description.endswith(f"Extracted: {MASK}")


def test_imports_beyond_the_per_worker_limit_get_429(as_user, team, monkeypatch):
    """Regression: any number of 25 MB imports could run at once in one worker
    (a few hundred MB each); three at once took a worker past 700 MB."""
    a, people = team
    monkeypatch.setattr(ingest, "IMPORT_WAIT_SECONDS", 0)
    held = [ingest.IMPORT_SLOTS.acquire(timeout=1) for _ in range(2)]
    try:
        r = upload(as_user(people["tester"]), a, "csv", "x.csv", "title,severity\nX,high\n")
        assert r.status_code == 429 and r.headers["Retry-After"] == "30"
    finally:
        for ok in held:
            if ok:
                ingest.IMPORT_SLOTS.release()
    assert (
        upload(as_user(people["tester"]), a, "csv", "x.csv", "title,severity\nX,high\n").status_code
        == 201
    )


@pg_only
def test_a_rescan_never_deadlocks_with_a_status_change_in_flight(db, team):
    """Phase 8 review: an import holds the assessment while it updates the
    findings it matches; a status change on one of them holds that finding and
    then writes its history, whose foreign key needs a share lock on the
    assessment. The assessment lock must not block that share lock."""
    a, people = team
    _import(db, people, a, rows=3)
    fid = db.scalar(select(Vulnerability.id).where(Vulnerability.title == "F0"))
    triage = Session(bind=db.get_bind(), autoflush=False)
    tester = triage.get(type(people["tester"]), people["tester"].id)
    triage.execute(select(Vulnerability.id).where(Vulnerability.id == fid).with_for_update())
    out: list[str] = []

    def rescan():
        s = Session(bind=db.get_bind(), autoflush=False)
        try:
            u = s.get(type(people["tester"]), people["tester"].id)
            data = ("title,severity\n" + "".join(f"F{i},high\n" for i in range(5))).encode()
            ingest.run_import(s, Principal(user=u, session=None), assessment_id=a.id,
                              kind=ImporterKind.CSV, filename="rescan.csv", data=data)  # fmt: skip
            s.commit()
            out.append("imported")
        except Exception as exc:  # noqa: BLE001
            s.rollback()
            out.append(type(exc).__name__)
        finally:
            s.close()

    t = threading.Thread(target=rescan)
    t.start()
    time.sleep(1.0)  # the import now waits for the finding the status change holds
    try:
        vuln_svc.change_status(triage, Principal(user=tester, session=None), fid,
                               StatusChange(status=FindingStatus.CONFIRMED))  # fmt: skip
        triage.commit()
    finally:
        triage.rollback()
        triage.close()
        t.join(30)
    assert out == ["imported"]
    db.expire_all()
    assert db.get(Vulnerability, fid).status == FindingStatus.CONFIRMED
