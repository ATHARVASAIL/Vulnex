"""Dashboard metrics are computed from DB rows, honour every filter, and never
leak across workspaces or assessments."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from app.core.errors import NotFoundError, ValidationFailed
from app.models.enums import AssetType, FindingStatus, Severity
from app.services.dashboard import DashboardFilters, build_dashboard
from tests.conftest import NOW, d, uid


@pytest.fixture()
def world(f):
    """Two workspaces; A has two assessments with known findings, B has noise."""
    org_a = f.org("Alpha")
    org_b = f.org("Bravo")
    web = f.assessment(
        org_a,
        "Web",
        application_name="Portal",
        start_date=d("2026-11-01"),
        end_date=d("2026-11-30"),
    )
    api = f.assessment(
        org_a,
        "API",
        application_name="Gateway",
        start_date=d("2026-06-01"),
        end_date=d("2026-06-30"),
    )
    portal = f.asset(web, "portal.acme.test")
    admin = f.asset(web, "admin.acme.test", asset_type=AssetType.WEB_APPLICATION)
    gw = f.asset(api, "gw.acme.test", asset_type=AssetType.API)

    nov = datetime(2026, 11, 10, 9, tzinfo=UTC)
    jun = datetime(2026, 6, 10, 9, tzinfo=UTC)
    f.vuln(
        web,
        Severity.CRITICAL,
        seen=nov,
        asset_id=portal.id,
        cvss_score=9.8,
        category="Injection",
        title="SQL injection in search",
        cwe="CWE-89",
    )
    f.vuln(
        web,
        Severity.HIGH,
        seen=nov,
        asset_id=portal.id,
        cvss_score=7.5,
        category="Injection",
        status=FindingStatus.CONFIRMED,
    )
    f.vuln(
        web,
        Severity.MEDIUM,
        seen=nov + timedelta(days=3),
        asset_id=admin.id,
        cvss_score=5.0,
        category="Misconfiguration",
        status=FindingStatus.FIXED,
    )
    f.vuln(web, Severity.INFO, seen=nov, asset_id=admin.id, cvss_score=None)
    orig = f.vuln(
        api, Severity.HIGH, seen=jun, asset_id=gw.id, cvss_score=10.0, category="Access Control"
    )
    # Duplicate of `orig` — must never be counted.
    f.vuln(api, Severity.HIGH, seen=jun, asset_id=gw.id, duplicate_of_id=orig.id)

    other = f.assessment(org_b, "Bravo web", application_name="Portal")
    f.vuln(other, Severity.CRITICAL, seen=nov, cvss_score=9.9)
    f.asset(other, "bravo.test")
    f.log(org_a, web, "A web event", at=nov)
    f.log(org_a, api, "A api event", at=jun)
    f.log(org_b, other, "B event", at=nov)
    return dict(org_a=org_a, org_b=org_b, web=web, api=api, portal=portal, admin=admin)


def build(db, org, **kw):
    return build_dashboard(db, org.id, DashboardFilters(**kw), now=NOW)


def test_totals_come_from_rows_and_exclude_duplicates(db, world):
    out = build(db, world["org_a"])
    assert out.totals.assessments == 2
    assert out.totals.assets == 3
    assert out.totals.vulnerabilities == 5
    assert out.totals.active_vulnerabilities == 4  # FIXED excluded
    assert out.totals.severity.model_dump() == {
        "critical": 1,
        "high": 2,
        "medium": 1,
        "low": 0,
        "info": 1,
    }
    assert out.workspace.is_demo is False


def test_workspaces_are_isolated(db, world):
    out_b = build(db, world["org_b"])
    assert out_b.totals.vulnerabilities == 1
    assert out_b.totals.assets == 1
    assert [x.summary for x in out_b.recent_activity] == ["B event"]
    out_a = build(db, world["org_a"])
    assert "B event" not in [x.summary for x in out_a.recent_activity]


def test_assessment_from_other_workspace_is_not_found(db, world):
    bravo_assessment = world["org_b"].assessments[0]
    with pytest.raises(NotFoundError):
        build(db, world["org_a"], assessment_id=bravo_assessment.id)
    with pytest.raises(NotFoundError):
        build(db, world["org_a"], assessment_id=uid())


def test_unknown_workspace(db, world):
    with pytest.raises(NotFoundError):
        build_dashboard(db, uid(), DashboardFilters(), now=NOW)


def test_assessment_filter(db, world):
    out = build(db, world["org_a"], assessment_id=world["web"].id)
    assert out.totals.assessments == 1
    assert out.totals.vulnerabilities == 4
    assert out.totals.assets == 2
    assert [x.summary for x in out.recent_activity] == ["A web event"]


def test_severity_and_status_filters(db, world):
    out = build(db, world["org_a"], severity=(Severity.HIGH, Severity.CRITICAL))
    assert out.totals.vulnerabilities == 3
    out = build(db, world["org_a"], status=(FindingStatus.FIXED,))
    assert out.totals.vulnerabilities == 1
    assert out.totals.active_vulnerabilities == 0


def test_date_range_filters_findings_assessments_and_activity(db, world):
    out = build(db, world["org_a"], date_from=d("2026-11-01"), date_to=d("2026-11-30"))
    assert out.totals.vulnerabilities == 4
    assert out.totals.assessments == 1  # API assessment window is June
    assert [x.summary for x in out.recent_activity] == ["A web event"]
    # Inclusive end date: a finding on the last day counts.
    out = build(db, world["org_a"], date_from=d("2026-11-13"), date_to=d("2026-11-13"))
    assert out.totals.vulnerabilities == 1


def test_search_matches_title_cwe_and_asset(db, world):
    assert build(db, world["org_a"], q="sql injection").totals.vulnerabilities == 1
    assert build(db, world["org_a"], q="CWE-89").totals.vulnerabilities == 1
    out = build(db, world["org_a"], q="admin.acme")
    assert out.totals.vulnerabilities == 2
    assert out.totals.assets == 1


def test_search_wildcards_are_literal(db, world):
    # "%" must not behave as a LIKE wildcard that matches everything.
    assert build(db, world["org_a"], q="%").totals.vulnerabilities == 0
    assert build(db, world["org_a"], q="_").totals.vulnerabilities == 0


def test_cvss_distribution_is_official_scores(db, world):
    out = build(db, world["org_a"])
    bins = {b.label: b.count for b in out.cvss_distribution.bins}
    assert out.cvss_distribution.kind == "official_cvss"
    assert bins["9–10"] == 2  # 9.8 and 10.0 (10.0 lands in the top bin)
    assert bins["7–8"] == 1
    assert bins["5–6"] == 1
    assert out.cvss_distribution.without_score == 1


def test_trend_buckets_cover_range_with_zero_fill(db, world):
    out = build(
        db, world["org_a"], date_from=d("2026-11-09"), date_to=d("2026-11-15"), bucket="day"
    )
    assert len(out.trend) == 7
    by_day = {p.period_start.isoformat(): p for p in out.trend}
    assert by_day["2026-11-10"].total == 3
    assert by_day["2026-11-10"].critical == 1
    assert by_day["2026-11-13"].medium == 1
    assert by_day["2026-11-11"].total == 0
    monthly = build(db, world["org_a"], bucket="month")
    assert [p.period_start.isoformat() for p in monthly.trend][0] == "2026-06-01"
    assert sum(p.total for p in monthly.trend) == 5


def test_most_vulnerable_assets_weighted(db, world):
    out = build(db, world["org_a"])
    names = [a.name for a in out.most_vulnerable_assets]
    assert names[0] == "portal.acme.test"  # critical + high = 15
    assert out.most_vulnerable_assets[0].weighted_score == 15


def test_top_applications_and_categories(db, world):
    out = build(db, world["org_a"])
    assert out.top_applications[0].application_name == "Portal"
    assert out.top_applications[0].critical == 1
    cats = {c.category: c.count for c in out.top_categories}
    assert cats == {"Injection": 2, "Misconfiguration": 1, "Uncategorized": 1, "Access Control": 1}


def test_status_breakdown_lists_every_status(db, world):
    out = build(db, world["org_a"])
    assert [s.status for s in out.status_breakdown] == list(FindingStatus)
    assert sum(s.count for s in out.status_breakdown) == 5


@pytest.mark.parametrize(
    "kw",
    [
        dict(date_from=d("2026-12-02"), date_to=d("2026-12-01")),
        dict(bucket="year"),
        dict(q="x" * 201),
        dict(date_from=d("2000-01-01"), date_to=d("2026-01-01")),
    ],
)
def test_invalid_filters_rejected(db, world, kw):
    with pytest.raises(ValidationFailed):
        build(db, world["org_a"], **kw)


def test_empty_workspace_returns_zeroes(db, f):
    org = f.org("Empty")
    out = build(db, org)
    assert out.totals.vulnerabilities == 0
    assert out.trend == []
    assert out.attack_paths.total == 0
    assert out.most_vulnerable_assets == []


# ------------------------------------------------------------------- HTTP layer
@pytest.fixture()
def client(f, world, as_user):
    from app.models.enums import UserRole

    return as_user(f.user(world["org_a"], "Admin A", UserRole.ADMINISTRATOR))


def test_dashboard_endpoint(client, world):
    org = world["org_a"]
    r = client.get(
        f"/api/v1/workspaces/{org.id}/dashboard",
        params={"severity": ["critical", "high"], "q": "injection"},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["totals"]["vulnerabilities"] == 2
    assert body["filters"]["severity"] == ["critical", "high"]


def test_dashboard_endpoint_validation_shape(client, world):
    org = world["org_a"]
    r = client.get(f"/api/v1/workspaces/{org.id}/dashboard", params={"severity": "nope"})
    assert r.status_code == 422
    err = r.json()["error"]
    assert err["code"] == "validation_failed"
    assert "nope" not in r.text  # submitted input is not echoed back
    r = client.get(
        f"/api/v1/workspaces/{org.id}/dashboard",
        params={"date_from": "2026-12-02", "date_to": "2026-12-01"},
    )
    assert r.status_code == 422


def test_dashboard_endpoint_cross_workspace_404(client, world):
    r = client.get(
        f"/api/v1/workspaces/{world['org_a'].id}/dashboard",
        params={"assessment_id": str(world["org_b"].assessments[0].id)},
    )
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "not_found"
