"""Phase 5: correlation and deduplication — scoring, suggestions, merge,
unmerge, not-a-duplicate decisions, correlation groups and related findings."""

from __future__ import annotations

import os
import uuid

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from app.core.errors import ConflictError
from app.models import AuditLog, DuplicateDismissal, Vulnerability, VulnerabilitySource
from app.models.enums import AssessmentStatus, FindingStatus, MemberRole, UserRole
from app.services.access import Principal
from app.services.vulniq import dedup
from app.services.vulniq.similarity import (
    FindingFacts,
    find_candidates,
    match_path,
    score_pair,
    title_tokens,
)
from tests.test_imports import upload

VULNS = "/api/v1/vulnerabilities"


def F(**kw) -> FindingFacts:  # noqa: N802 — reads like a constructor
    kw.setdefault("id", uuid.uuid4())
    kw.setdefault("ref", "VX-0001")
    return FindingFacts.build(**kw)


ASSET = uuid.uuid4()
HOST = "portal.example.test"


# ================================================================= scoring
def test_same_issue_from_two_scanners_is_suggested_with_reasons():
    burp = F(title="SQL injection", cwe="CWE-89", asset_id=ASSET, host=HOST,
             endpoint="/login", method="POST", parameter="username")  # fmt: skip
    nuclei = F(title="Error-Based SQL Injection", cwe="CWE-89", asset_id=ASSET, host=HOST,
               endpoint="https://portal.example.test/login/?debug=1", method="POST")  # fmt: skip
    s = score_pair(burp, nuclei)
    assert s is not None and s.score == 80 and s.strength == "likely"
    assert [r.code for r in s.reasons] == [
        "same_asset", "same_cwe", "similar_title", "same_endpoint", "same_method",
    ]  # fmt: skip
    assert sum(r.points for r in s.reasons) == s.score


@pytest.mark.parametrize(
    ("other", "why"),
    [
        ({"endpoint": "/search"}, "same weakness on another endpoint is another finding"),
        ({"parameter": "password"}, "another parameter is another finding"),
        ({"asset_id": uuid.uuid4(), "host": "other.example.test"}, "another place"),
        ({"cwe": "CWE-79"}, "unrelated weakness"),
    ],
)
def test_meaningful_differences_prevent_a_suggestion(other, why):
    base = dict(title="SQL injection", cwe="CWE-89", asset_id=ASSET, host=HOST,
                endpoint="/login", method="POST", parameter="username")  # fmt: skip
    s = score_pair(F(**base), F(**{**base, **other}))
    assert s is None or s.score < 60, why


def test_identical_titles_alone_never_make_a_duplicate():
    # Same title, but different place and nothing else in common.
    a = F(title="Reflected XSS", asset_id=ASSET, host=HOST, endpoint="/a", parameter="x")
    b = F(title="Reflected XSS", asset_id=ASSET, host=HOST, endpoint="/b", parameter="y")
    s = score_pair(a, b)
    assert s is not None and s.score < 60
    # No weakness agreement and dissimilar titles: not even compared.
    c = F(title="Open redirect", asset_id=ASSET, host=HOST)
    assert score_pair(a, c) is None


def test_related_cwes_and_same_host_count():
    a = F(title="Cross-site scripting (reflected)", cwe="CWE-79", asset_id=ASSET, host=HOST,
          endpoint="/search", method="GET", parameter="q")  # fmt: skip
    b = F(title="Reflected Cross-Site Scripting", cwe="CWE-80", asset_id=uuid.uuid4(), host=HOST,
          endpoint="/search?q=1", method="GET", parameter="Q")  # fmt: skip
    s = score_pair(a, b)
    assert s is not None
    codes = {r.code: r.points for r in s.reasons}
    assert codes["related_cwe"] == 25 and codes["same_host"] == 8
    assert codes["similar_title"] == 25 and codes["same_parameter"] == 10
    assert s.score == 86 and s.strength == "strong"


def test_identical_fingerprint_is_certain_and_unrelated_cwe_needs_near_identical_titles():
    a = F(title="x", fingerprint="f" * 64)
    assert score_pair(a, F(title="y", fingerprint="f" * 64)).score == 100
    p = F(title="Session token in URL", cwe="CWE-598", asset_id=ASSET, endpoint="/sso")
    q = F(title="Session token in URL", cwe="CWE-200", asset_id=ASSET, endpoint="/sso")
    s = score_pair(p, q)
    assert s is not None and "different_cwe" in [r.code for r in s.reasons]
    assert score_pair(p, F(title="Token leak", cwe="CWE-200", asset_id=ASSET)) is None


def test_endpoint_and_title_normalisation():
    assert match_path("/api/users/42/orders/{orderId}") == "/api/users/{}/orders/{}"
    assert match_path("https://x.test/a//B/?q=1#f") == "/a/b"
    assert match_path("/files/9f86d081884c7d659a2feaa0c55ad015") == "/files/{}"
    assert match_path("/users/:id") == match_path("/users/7")
    assert match_path("443/TCP") == "443/tcp" and match_path("  ") is None
    assert title_tokens("XSS in search") == {"cross", "site", "scripting", "search"}
    assert title_tokens("Missing security headers") == {"missing", "security", "header"}


def test_candidates_respect_dismissals_focus_and_budget():
    fs = [
        F(
            title="SQL injection",
            cwe="CWE-89",
            asset_id=ASSET,
            host=HOST,
            endpoint="/login",
            ref=f"VX-{i:04d}",
        )  # fmt: skip
        for i in range(1, 5)
    ]
    assert len(find_candidates(fs).pairs) == 6  # every pair, once
    a, b = sorted((fs[0].id, fs[1].id))
    assert len(find_candidates(fs, skip={(a, b)}).pairs) == 5
    assert len(find_candidates(fs, focus=fs[0].id).pairs) == 3
    capped = find_candidates(fs, max_comparisons=2)
    assert capped.capped and capped.compared == 2


# ============================================================ API fixtures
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
    }
    for who, role in [
        ("lead", MemberRole.LEAD),
        ("tester", MemberRole.TESTER),
        ("reviewer", MemberRole.REVIEWER),
        ("observer", MemberRole.OBSERVER),
    ]:
        f.member(a, people[who], role)
    return a, people


@pytest.fixture()
def scanned(as_user, team, db):
    """Burp and Nuclei results for the same portal."""
    a, people = team
    c = as_user(people["tester"])
    assert upload(c, a, "burp_xml", "burp.xml").status_code == 201
    assert upload(c, a, "nuclei_json", "nuclei_portal.jsonl").status_code == 201
    by_title = {
        v.title: v
        for v in db.scalars(select(Vulnerability).where(Vulnerability.assessment_id == a.id))
    }
    return a, people, c, by_title


def suggestions(c, a, **params):
    r = c.get(f"/api/v1/assessments/{a.id}/duplicate-suggestions", params=params)
    assert r.status_code == 200, r.text
    return r.json()


def pair_titles(item):
    return {x["title"] for x in item["findings"]}


# ============================================================ suggestions
def test_cross_scanner_duplicates_are_suggested(scanned):
    a, _people, c, v = scanned
    body = suggestions(c, a)
    pairs = [pair_titles(i) for i in body["items"]]
    assert pairs == [
        {"Cross-site scripting (reflected)", "Reflected Cross-Site Scripting"},
        {"SQL injection", "Error-Based SQL Injection"},
    ]
    assert (body["total"], body["strong"], body["capped"], body["can_triage"]) == (
        2,
        1,
        False,
        True,
    )
    xss, sqli = body["items"]
    assert xss["strength"] == "strong" and xss["score"] >= 85
    assert any(r["code"] == "related_cwe" for r in xss["reasons"])
    # Same weakness on other endpoints (/api/orders) is not a duplicate.
    assert all("Time-Based Blind SQL Injection" not in pair_titles(i) for i in body["items"])
    # The suggestion explains which finding to keep and flags differences.
    assert sqli["keep_id"] == sqli["findings"][0]["id"]
    assert any("Severity differs" in w for w in sqli["warnings"])
    assert {x["source"] for x in sqli["findings"]} == {"burp", "nuclei"}


def test_suggestions_filter_by_finding_and_score(scanned):
    a, _people, c, v = scanned
    one = suggestions(c, a, finding_id=str(v["SQL injection"].id))
    assert [pair_titles(i) for i in one["items"]] == [
        {"SQL injection", "Error-Based SQL Injection"}
    ]
    assert suggestions(c, a, min_score=85)["total"] == 1
    assert c.get(f"/api/v1/assessments/{a.id}/duplicate-suggestions",
                 params={"min_score": 10}).status_code == 422  # fmt: skip
    other = c.get(f"/api/v1/assessments/{a.id}/duplicate-suggestions",
                  params={"finding_id": str(uuid.uuid4())})  # fmt: skip
    assert other.status_code == 404


# ================================================================== merge
REASON = "Same issue reported by two scanners"


def merge(c, keep, *dups, note=REASON):
    return c.post(
        f"{VULNS}/{keep.id}/merge",
        json={"duplicate_ids": [str(d.id) for d in dups], **({"note": note} if note else {})},
    )


def test_merge_keeps_one_finding_with_every_source_and_evidence(scanned, db):
    a, _people, c, v = scanned
    keep, dup = v["SQL injection"], v["Error-Based SQL Injection"]
    r = merge(c, keep, dup, note="Same injection point, two scanners")
    assert r.status_code == 200, r.text
    d = r.json()
    assert [x["finding_ref"] for x in d["duplicates"]] == [dup.finding_ref]
    assert d["duplicates"][0]["merged_by"] == "Tom"
    assert {s["scanner"] for s in d["sources"]} == {"burp", "nuclei"}
    via = {s["scanner"]: s["via_finding_ref"] for s in d["sources"]}
    assert via == {"burp": None, "nuclei": dup.finding_ref}
    assert d["source_count"] == 2 and d["evidence_count"] == 4
    assert {e["via_finding_ref"] for e in d["evidence"]} == {None, dup.finding_ref}
    # The kept finding's own values are untouched (severity, official CVSS).
    assert (d["severity"], d["cvss_score"]) == ("high", None)
    # Nuclei's request is masked when shown through the kept finding.
    shown = " ".join(e["content"] or "" for e in d["evidence"])
    assert "nuclei-secret-cookie" not in shown and "[redacted]" in shown

    dup_detail = c.get(f"{VULNS}/{dup.id}").json()
    assert dup_detail["is_duplicate"] and dup_detail["duplicate_of"]["id"] == str(keep.id)
    assert dup_detail["duplicate_marked_by"] == "Tom" and dup_detail["duplicate_marked_at"]
    assert dup_detail["severity"] == "critical" and dup_detail["cvss_score"] == 9.8  # kept as is

    listed = c.get(VULNS, params={"assessment_id": str(a.id), "status": "open"}).json()
    refs = {i["finding_ref"]: i for i in listed["items"]}
    assert dup.finding_ref not in refs and refs[keep.finding_ref]["merged_duplicates"] == 1
    only = c.get(VULNS, params={"assessment_id": str(a.id), "only_duplicates": True}).json()
    assert [i["finding_ref"] for i in only["items"]] == [dup.finding_ref]
    assert only["items"][0]["duplicate_of"]["name"].startswith(keep.finding_ref)

    history = {h["action"] for h in d["history"]}
    assert "vulnerability.duplicate_merged_in" in history
    notes = db.scalars(
        select(AuditLog.details).where(AuditLog.action == "vulnerability.merged")
    ).all()
    assert notes[0]["note"] == "Same injection point, two scanners"
    assert suggestions(c, a)["total"] == 1  # the merged pair is gone


def test_merged_duplicates_leave_counts_and_dashboard(scanned, org):
    a, people, c, v = scanned
    before = c.get(f"/api/v1/workspaces/{org.id}/dashboard").json()["totals"]
    assert merge(c, v["SQL injection"], v["Error-Based SQL Injection"]).status_code == 200
    after = c.get(f"/api/v1/workspaces/{org.id}/dashboard").json()["totals"]
    assert after["vulnerabilities"] == before["vulnerabilities"] - 1
    assert after["severity"]["critical"] == before["severity"]["critical"] - 1
    assessment = c.get(f"/api/v1/assessments/{a.id}").json()
    assert assessment["vulnerability_count"] == before["vulnerabilities"] - 1


def test_import_filter_follows_merged_findings(scanned, db):
    a, _people, c, v = scanned
    assert merge(c, v["SQL injection"], v["Error-Based SQL Injection"]).status_code == 200
    nuclei_import = db.scalar(
        select(VulnerabilitySource.import_job_id).where(
            VulnerabilitySource.vulnerability_id == v["Error-Based SQL Injection"].id
        )
    )
    listed = c.get(VULNS, params={"import_id": str(nuclei_import), "status": ["open"]}).json()
    assert "SQL injection" in {i["title"] for i in listed["items"]}


def test_rescan_of_a_merged_duplicate_goes_to_the_kept_finding(scanned, db):
    a, _people, c, v = scanned
    keep, dup = v["SQL injection"], v["Error-Based SQL Injection"]
    assert merge(c, keep, dup).status_code == 200
    rescan = (
        b"\n".join(
            line
            for line in (
                (upload.__globals__["FIX"] / "nuclei_portal.jsonl").read_bytes().splitlines()
            )
            if b"sqli-error-based" in line
        )
        + b'\n{"note": "second run"}\n'
    )
    r = upload(c, a, "nuclei_json", "rescan.jsonl", rescan)
    assert r.status_code == 201, r.text
    assert r.json()["stats"]["findings_created"] == 0
    assert r.json()["stats"]["findings_matched"] == 1
    sources = db.scalar(select(func.count()).where(VulnerabilitySource.vulnerability_id == keep.id))
    assert sources == 2  # Burp + the re-scan, on the kept finding


@pytest.mark.parametrize("who", ["tester", "reviewer", "lead", "manager"])
def test_who_can_merge(as_user, scanned, who):
    a, people, _c, v = scanned
    r = merge(as_user(people[who]), v["SQL injection"], v["Error-Based SQL Injection"])
    assert r.status_code == 200, r.text


def test_readers_see_suggestions_but_cannot_change_them(as_user, scanned):
    a, people, _c, v = scanned
    obs = as_user(people["observer"])
    body = suggestions(obs, a)
    assert body["total"] == 2 and body["can_triage"] is False
    assert merge(obs, v["SQL injection"], v["Error-Based SQL Injection"]).status_code == 403
    r = obs.post(
        f"/api/v1/assessments/{a.id}/duplicate-dismissals",
        json={"finding_ids": [str(v["SQL injection"].id), str(v["Error-Based SQL Injection"].id)]},
    )
    assert r.status_code == 403


def test_other_workspaces_get_404_everywhere(as_user, scanned, f):
    a, _people, _c, v = scanned
    other_org = f.org("Other")
    outsider = as_user(f.user(other_org, "Eve", UserRole.ADMINISTRATOR))
    vid = v["SQL injection"].id
    for method, url, body in [
        ("get", f"/api/v1/assessments/{a.id}/duplicate-suggestions", None),
        ("get", f"/api/v1/assessments/{a.id}/duplicate-dismissals", None),
        ("get", f"/api/v1/assessments/{a.id}/correlations", None),
        ("get", f"{VULNS}/{vid}/related", None),
        ("post", f"{VULNS}/{vid}/merge", {"duplicate_ids": [str(v["Error-Based SQL Injection"].id)]}),
        ("post", f"{VULNS}/{vid}/unmerge", {}),
        ("post", f"/api/v1/assessments/{a.id}/duplicate-dismissals",
         {"finding_ids": [str(vid), str(v["Error-Based SQL Injection"].id)]}),
    ]:  # fmt: skip
        r = getattr(outsider, method)(url, **({"json": body} if body is not None else {}))
        assert r.status_code == 404, (url, r.status_code)


def test_merge_rules(as_user, scanned, f, db):
    a, people, c, v = scanned
    sqli, nsqli = v["SQL injection"], v["Error-Based SQL Injection"]
    xss, nxss = v["Cross-site scripting (reflected)"], v["Reflected Cross-Site Scripting"]
    blind = v["Time-Based Blind SQL Injection"]

    r = merge(c, sqli, sqli)
    assert r.status_code == 422
    assert merge(c, sqli, nsqli).status_code == 200
    assert merge(c, sqli, nsqli).status_code == 409  # already merged into it
    assert merge(c, xss, nsqli).status_code == 409  # already merged elsewhere
    r = merge(c, nsqli, xss)  # a duplicate can't be the kept finding
    assert r.status_code == 409 and "itself merged" in r.json()["error"]["message"]
    r = merge(c, blind, sqli)  # sqli has its own duplicate: no chains
    assert r.status_code == 409 and "Keep" in r.json()["error"]["message"]

    other = f.assessment(f.org("Elsewhere"), "Other")
    foreign = f.vuln(other, title="Foreign")
    db.commit()
    assert merge(c, xss, foreign).status_code == 404
    assert merge(c, xss, nxss).status_code == 200  # one bad request changed nothing else

    # Deleting a kept finding is refused while it has duplicates; a duplicate can go.
    lead = as_user(people["lead"])
    r = lead.delete(f"{VULNS}/{xss.id}")
    assert r.status_code == 409 and r.json()["error"]["details"]["duplicates"] == 1
    m1, m2 = f.vuln(a, title="Manual one"), f.vuln(a, title="Manual two")
    db.commit()
    assert merge(c, m1, m2).status_code == 200
    assert lead.delete(f"{VULNS}/{m2.id}").status_code == 204
    assert c.get(f"{VULNS}/{m1.id}").json()["duplicates"] == []


def test_archived_assessment_is_read_only_for_dedup(as_user, scanned, db):
    a, people, c, v = scanned
    a.status = AssessmentStatus.ARCHIVED
    db.commit()
    assert suggestions(c, a)["can_triage"] is False
    assert merge(c, v["SQL injection"], v["Error-Based SQL Injection"]).status_code == 409


def test_database_refuses_a_self_duplicate(f, db, team):
    a, _ = team
    v = f.vuln(a)
    v.duplicate_of_id = v.id
    with pytest.raises(IntegrityError):
        db.flush()
    db.rollback()


# ================================================================ unmerge
def test_unmerge_restores_and_by_default_stops_the_suggestion(scanned):
    a, _people, c, v = scanned
    keep, dup = v["SQL injection"], v["Error-Based SQL Injection"]
    merge(c, keep, dup)
    r = c.post(f"{VULNS}/{dup.id}/unmerge", json={"note": "Different root cause after all"})
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["is_duplicate"] is False and d["duplicate_of"] is None
    assert c.get(f"{VULNS}/{keep.id}").json()["duplicates"] == []
    assert [pair_titles(i) for i in suggestions(c, a)["items"]] == [
        {"Cross-site scripting (reflected)", "Reflected Cross-Site Scripting"}
    ]
    dismissed = c.get(f"/api/v1/assessments/{a.id}/duplicate-dismissals").json()
    assert (
        dismissed["total"] == 1
        and dismissed["items"][0]["note"] == "Different root cause after all"
    )
    assert c.post(f"{VULNS}/{dup.id}/unmerge", json={}).status_code == 409  # not merged now


def test_unmerge_without_dismissal_brings_the_suggestion_back(scanned):
    a, _people, c, v = scanned
    keep, dup = v["SQL injection"], v["Error-Based SQL Injection"]
    merge(c, keep, dup)
    assert c.post(f"{VULNS}/{dup.id}/unmerge", json={"dismiss": False}).status_code == 200
    assert suggestions(c, a)["total"] == 2


# ======================================================== not a duplicate
def dismiss(c, a, x, y, note=None):
    return c.post(
        f"/api/v1/assessments/{a.id}/duplicate-dismissals",
        json={"finding_ids": [str(x.id), str(y.id)], **({"note": note} if note else {})},
    )


def test_not_a_duplicate_is_recorded_listed_and_reversible(scanned, db):
    a, people, c, v = scanned
    x, y = v["Cross-site scripting (reflected)"], v["Reflected Cross-Site Scripting"]
    r = dismiss(c, a, y, x, note="Different sinks")
    assert r.status_code == 201, r.text
    assert {f["finding_ref"] for f in r.json()["findings"]} == {x.finding_ref, y.finding_ref}
    assert dismiss(c, a, x, y).status_code == 201  # idempotent: same row
    assert db.scalar(select(func.count()).select_from(DuplicateDismissal)) == 1
    assert suggestions(c, a)["total"] == 1
    assert (
        db.scalar(select(func.count()).where(AuditLog.action == "vulnerability.not_duplicate")) == 2
    )  # one entry on each finding's history

    listed = c.get(f"/api/v1/assessments/{a.id}/duplicate-dismissals").json()
    assert listed["total"] == 1 and listed["items"][0]["dismissed_by"] == "Tom"
    did = listed["items"][0]["id"]
    assert c.delete(f"/api/v1/duplicate-dismissals/{did}").status_code == 204
    assert suggestions(c, a)["total"] == 2
    assert c.delete(f"/api/v1/duplicate-dismissals/{did}").status_code == 404


def test_not_a_duplicate_validation(scanned, f, db):
    a, _people, c, v = scanned
    x, y = v["SQL injection"], v["Error-Based SQL Injection"]
    assert dismiss(c, a, x, x).status_code == 422
    foreign = f.vuln(f.assessment(f.org("Else"), "Else"))
    db.commit()
    assert dismiss(c, a, x, foreign).status_code == 404
    merge(c, x, y)
    assert dismiss(c, a, x, y).status_code == 409  # merged: unmerge instead


def test_merging_a_dismissed_pair_replaces_the_decision(scanned, db):
    a, _people, c, v = scanned
    x, y = v["SQL injection"], v["Error-Based SQL Injection"]
    dismiss(c, a, x, y)
    assert merge(c, x, y).status_code == 200
    assert db.scalar(select(func.count()).select_from(DuplicateDismissal)) == 0


def test_dedup_decisions_block_import_undo(as_user, scanned, db):
    a, people, c, v = scanned
    merge(c, v["SQL injection"], v["Error-Based SQL Injection"])
    nuclei_import = db.scalar(
        select(VulnerabilitySource.import_job_id).where(
            VulnerabilitySource.vulnerability_id == v["Error-Based SQL Injection"].id
        )
    )
    r = as_user(people["lead"]).delete(f"/api/v1/imports/{nuclei_import}")
    assert r.status_code == 409
    assert (
        v["Error-Based SQL Injection"].finding_ref in r.json()["error"]["details"]["finding_refs"]
    )


# ============================================================= correlation
def test_correlation_groups(scanned):
    a, _people, c, v = scanned

    def groups(by):
        r = c.get(f"/api/v1/assessments/{a.id}/correlations", params={"by": by})
        assert r.status_code == 200, r.text
        return r.json()

    weakness = groups("weakness")
    cwe89 = next(g for g in weakness["items"] if g["cwe"] == "CWE-89")
    assert cwe89["finding_count"] == 3 and cwe89["endpoint_count"] == 2
    assert cwe89["max_severity"] == "critical" and cwe89["label"] == "CWE-89 · SQL/NoSQL injection"
    assert [x["severity"] for x in cwe89["findings"]] == ["critical", "high", "high"]

    merge(c, v["SQL injection"], v["Error-Based SQL Injection"])
    cwe89 = next(g for g in groups("weakness")["items"] if g["cwe"] == "CWE-89")
    assert cwe89["finding_count"] == 2  # duplicates leave groups

    endpoint = groups("endpoint")
    labels = [g["label"] for g in endpoint["items"]]
    assert any(label.endswith("/search") for label in labels)
    by_asset = groups("asset")
    assert by_asset["total"] == 1 and by_asset["items"][0]["finding_count"] >= 4
    assert by_asset["items"][0]["weakness_count"] >= 3
    assert (
        c.get(f"/api/v1/assessments/{a.id}/correlations", params={"by": "title"}).status_code == 422
    )


def test_resolved_findings_are_not_correlated(scanned, db):
    a, _people, c, v = scanned
    for t in ("Error-Based SQL Injection", "Time-Based Blind SQL Injection"):
        v[t].status = FindingStatus.FIXED
    db.commit()
    groups = c.get(f"/api/v1/assessments/{a.id}/correlations").json()["items"]
    assert all(g["cwe"] != "CWE-89" for g in groups)


def test_related_findings(scanned):
    a, _people, c, v = scanned
    r = c.get(f"{VULNS}/{v['SQL injection'].id}/related")
    assert r.status_code == 200, r.text
    body = r.json()
    assert [pair_titles(s) for s in body["possible_duplicates"]] == [
        {"SQL injection", "Error-Based SQL Injection"}
    ]
    assert {x["title"] for x in body["same_weakness"]} == {
        "Error-Based SQL Injection", "Time-Based Blind SQL Injection",
    }  # fmt: skip
    assert {x["title"] for x in body["same_endpoint"]} == {"Error-Based SQL Injection"}
    # A merged duplicate shows what relates to its kept finding, without suggestions.
    merge(c, v["SQL injection"], v["Error-Based SQL Injection"])
    dup = c.get(f"{VULNS}/{v['Error-Based SQL Injection'].id}/related").json()
    assert dup["possible_duplicates"] == []
    assert {x["title"] for x in dup["same_weakness"]} == {"Time-Based Blind SQL Injection"}


# ============================================================== concurrency
@pytest.mark.skipif(
    not os.environ.get("TEST_DATABASE_URL"), reason="row locks are a PostgreSQL feature"
)
def test_opposite_merges_cannot_create_a_cycle(db, f, team, monkeypatch):
    """A merges X into Y while B merges Y into X. B must wait for A's locks and
    then see that Y is a duplicate; without locks both could succeed (a cycle)."""
    import threading

    a, people = team
    x = f.vuln(a, title="X")
    y = f.vuln(a, title="Y")
    db.commit()
    a_locked, release_a = threading.Event(), threading.Event()
    original = dedup._lock

    def pausing_lock(session, ids, assessment_id):
        out = original(session, ids, assessment_id)
        if threading.current_thread().name == "request-a":
            a_locked.set()
            release_a.wait(10)
        return out

    monkeypatch.setattr(dedup, "_lock", pausing_lock)
    other = Session(bind=db.get_bind(), autoflush=False)
    errors: list[BaseException] = []

    def request_a():
        try:
            other.execute(text("SET LOCAL lock_timeout = '5s'"))
            user = other.get(type(people["lead"]), people["lead"].id)
            dedup.merge(other, Principal(user=user, session=None), y.id, [x.id], None)
            other.commit()
        except Exception as exc:  # noqa: BLE001 — re-raised below
            errors.append(exc)
            other.rollback()

    t = threading.Thread(target=request_a, name="request-a")
    t.start()
    blocked = False
    lead = Principal(user=people["lead"], session=None)
    try:
        assert a_locked.wait(10)
        db.execute(text("SET LOCAL lock_timeout = '500ms'"))
        try:
            dedup.merge(db, lead, x.id, [y.id], None)
        except OperationalError:
            blocked = True
    finally:
        db.rollback()
        release_a.set()
        t.join(15)
        other.close()
    assert blocked and not errors, errors
    with pytest.raises(ConflictError):  # retried: X is now a duplicate of Y
        dedup.merge(db, lead, x.id, [y.id], None)
    db.rollback()
    db.expire_all()
    assert db.get(Vulnerability, x.id).duplicate_of_id == y.id
    assert db.get(Vulnerability, y.id).duplicate_of_id is None


def test_candidates_pair_by_location_before_scoring():
    common = dict(title="SQL injection", cwe="CWE-89", asset_id=ASSET, host=HOST)
    login = F(ref="VX-0001", endpoint="/login", **common)
    search = F(ref="VX-0002", endpoint="/search", **common)
    unknown = F(ref="VX-0003", **common)  # no endpoint: may be either
    r = find_candidates([login, search, unknown])
    pairs = {frozenset((a.ref, b.ref)) for a, b, _ in r.pairs}
    assert pairs == {frozenset({"VX-0001", "VX-0003"}), frozenset({"VX-0002", "VX-0003"})}
    assert r.compared == 2  # /login vs /search was never scored
    focus = find_candidates([login, search, unknown], focus=unknown.id)
    assert len(focus.pairs) == 2
    assert [p[1].ref for p in find_candidates([login, search, unknown], focus=login.id).pairs] == [
        "VX-0003"
    ]


# ============================================================ review fixes
def test_merging_a_more_severe_finding_away_needs_a_reason(scanned, db):
    """A merged duplicate leaves counts and the dashboard, so hiding a
    critical finding behind a high one must be a stated decision."""
    a, _people, c, v = scanned
    high, critical = v["SQL injection"], v["Error-Based SQL Injection"]
    for note in (None, "  short  "):
        r = merge(c, high, critical, note=note)
        assert r.status_code == 422, r.text
        err = r.json()["error"]
        assert "rated critical, higher than" in err["message"]
        assert err["details"][0]["loc"] == ["body", "note"]
    assert db.get(Vulnerability, critical.id).duplicate_of_id is None
    r = merge(c, high, critical, note="Nuclei over-rates this; Burp confirmed impact")
    assert r.status_code == 200
    logged = db.scalars(
        select(AuditLog.details).where(AuditLog.action == "vulnerability.merged")
    ).one()
    assert logged["severity"] == {"kept": "high", "duplicate": "critical"}
    # Keeping the more severe finding needs no reason.
    x, y = v["Cross-site scripting (reflected)"], v["Reflected Cross-Site Scripting"]
    assert merge(c, x, y, note=None).status_code == 200


def test_the_more_severe_finding_is_suggested_as_the_one_to_keep(scanned):
    a, _people, c, v = scanned
    sqli = next(i for i in suggestions(c, a)["items"] if "SQL injection" in pair_titles(i))
    keep = sqli["findings"][0]
    assert keep["id"] == sqli["keep_id"] and keep["severity"] == "critical"
    assert sqli["keep_reason"].endswith("is rated higher (critical)")


def _in_parallel(db, people, n, work):
    """Run `work(session, principal)` in n threads at once; collect outcomes."""
    import threading

    barrier = threading.Barrier(n)
    out: list = []

    def run():
        s = Session(bind=db.get_bind(), autoflush=False)
        try:
            user = s.get(type(people["lead"]), people["lead"].id)
            barrier.wait(5)
            work(s, Principal(user=user, session=None))
            s.commit()
            out.append("ok")
        except Exception as exc:  # noqa: BLE001 — reported to the test
            s.rollback()
            out.append(type(exc).__name__)
        finally:
            s.close()

    threads = [threading.Thread(target=run) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(15)
    return sorted(out)


@pytest.mark.skipif(
    not os.environ.get("TEST_DATABASE_URL"), reason="concurrent writers need PostgreSQL"
)
def test_concurrent_dismissals_record_one_decision_and_log_once(db, f, team):
    a, people = team
    x, y = f.vuln(a, title="X"), f.vuln(a, title="Y")
    db.commit()
    outcomes = _in_parallel(
        db, people, 6, lambda s, p: dedup.dismiss(s, p, a.id, [x.id, y.id], None)
    )
    assert outcomes == ["ok"] * 6
    assert db.scalar(select(func.count()).select_from(DuplicateDismissal)) == 1
    assert (
        db.scalar(select(func.count()).where(AuditLog.action == "vulnerability.not_duplicate")) == 2
    )  # one entry on each finding


def test_merge_never_touches_rows_of_another_assessment(scanned, f, db, monkeypatch):
    a, _people, c, v = scanned
    foreign = f.vuln(f.assessment(f.org("Else"), "Else"), title="Foreign")
    db.commit()
    seen: list = []
    original = dedup._lock

    def spy(session, ids, assessment_id):
        out = original(session, ids, assessment_id)
        seen.extend(out)
        return out

    monkeypatch.setattr(dedup, "_lock", spy)
    assert merge(c, v["SQL injection"], foreign).status_code == 404
    assert foreign.id not in seen


def test_suggestions_for_a_merged_duplicate_are_empty_not_missing(scanned):
    a, _people, c, v = scanned
    keep, dup = v["Error-Based SQL Injection"], v["SQL injection"]
    assert merge(c, keep, dup).status_code == 200
    body = suggestions(c, a, finding_id=str(dup.id))
    assert (body["total"], body["items"]) == (0, [])


def test_large_assessments_keep_only_the_best_suggestions(scanned, monkeypatch):
    a, _people, c, v = scanned
    monkeypatch.setattr(dedup, "MAX_LISTED", 1)
    body = suggestions(c, a)
    assert (body["total"], body["listed"], len(body["items"])) == (2, 1, 1)
    assert body["items"][0]["strength"] == "strong"  # the best one is kept


def test_results_are_reused_until_the_data_changes(scanned, monkeypatch):
    a, _people, c, v = scanned
    dedup._CACHE.clear()
    runs = []
    original = dedup.find_candidates

    def counting(*args, **kw):
        runs.append(kw.get("focus"))
        return original(*args, **kw)

    monkeypatch.setattr(dedup, "find_candidates", counting)
    suggestions(c, a)
    suggestions(c, a, page=2)
    assert len(runs) == 1  # paging reuses the analysis
    dismiss(c, a, v["SQL injection"], v["Error-Based SQL Injection"])
    assert suggestions(c, a)["total"] == 1 and len(runs) == 2  # a decision invalidates it
    c.patch(f"{VULNS}/{v['Cross-site scripting (reflected)'].id}", json={"parameter": "query"})
    assert suggestions(c, a)["total"] == 0 and len(runs) == 3  # so does an edit


def test_a_busy_worker_answers_429_instead_of_queueing_forever(scanned, monkeypatch):
    a, _people, c, _v = scanned
    dedup._CACHE.clear()
    monkeypatch.setattr(dedup, "_ANALYSIS_WAIT_SECONDS", 0.05)
    held = [dedup._ANALYSES.acquire(timeout=1) for _ in range(2)]
    try:
        r = c.get(f"/api/v1/assessments/{a.id}/duplicate-suggestions")
        assert r.status_code == 429 and r.headers["retry-after"] == "5"
    finally:
        for ok in held:
            if ok:
                dedup._ANALYSES.release()
    assert c.get(f"/api/v1/assessments/{a.id}/duplicate-suggestions").status_code == 200


@pytest.mark.skipif(
    not os.environ.get("TEST_DATABASE_URL"), reason="row locks are a PostgreSQL feature"
)
def test_concurrent_withdrawals_delete_and_log_once(db, f, team):
    a, people = team
    x, y = f.vuln(a, title="X"), f.vuln(a, title="Y")
    db.commit()
    lead = Principal(user=people["lead"], session=None)
    out = dedup.dismiss(db, lead, a.id, [x.id, y.id], None)
    db.commit()
    outcomes = _in_parallel(db, people, 4, lambda s, p: dedup.restore_dismissal(s, p, out.id))
    assert outcomes == ["NotFoundError", "NotFoundError", "NotFoundError", "ok"]
    assert (
        db.scalar(
            select(func.count()).where(AuditLog.action == "vulnerability.not_duplicate_withdrawn")
        )
        == 2
    )


def test_finding_page_lists_some_duplicates_but_counts_and_aggregates_all(
    scanned, f, db, monkeypatch
):
    from app.services import vulnerabilities as vsvc

    a, _people, c, v = scanned
    monkeypatch.setattr(vsvc, "DUPLICATES_SHOWN", 1)
    keep = v["Error-Based SQL Injection"]
    assert (
        merge(c, keep, v["SQL injection"], v["Time-Based Blind SQL Injection"]).status_code == 200
    )
    d = c.get(f"{VULNS}/{keep.id}").json()
    assert (len(d["duplicates"]), d["merged_duplicates"]) == (1, 2)
    assert {s["via_finding_ref"] for s in d["sources"]} == {
        None,
        v["SQL injection"].finding_ref,
        v["Time-Based Blind SQL Injection"].finding_ref,
    }
