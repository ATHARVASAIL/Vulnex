"""Dashboard metrics, computed from database rows only.

Every vulnerability widget is computed from **one** filtered row set, so the
KPI cards, charts and tables always agree with each other. Filter semantics:

* `assessment_id` — restricts everything to one assessment of the workspace.
* `severity`, `status`, `q`, `date_from`/`date_to` — restrict vulnerabilities
  (date = `first_seen_at`). `q` also restricts the asset count.
* Assessment count = assessments whose start/end window overlaps the date range.
* Activity is restricted by assessment and date range.
* Attack paths are structural and ignore severity/status/date filters.
* Findings marked as duplicates (`duplicate_of_id` set) are never counted.

At engagement scale (thousands of findings) a single two-column fetch plus
in-process aggregation is fast and dialect-independent; Phase 12 revisits
this with SQL-side aggregation if profiling says so.
"""

from __future__ import annotations

import uuid
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta

from sqlalchemy import and_, func, or_, select, true
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.errors import NotFoundError, ValidationFailed
from app.models import Assessment, Asset, AuditLog, Organization, User, Vulnerability
from app.models.enums import ACTIVE_FINDING_STATUSES, SEVERITY_ORDER, FindingStatus, Severity
from app.schemas.common import is_single_line
from app.schemas.dashboard import (
    ActivityItem,
    ApplicationRisk,
    AppliedFilters,
    AssetRisk,
    AttackPathExampleOut,
    AttackPathsOut,
    CategoryCount,
    ContextualRiskOut,
    CvssBin,
    CvssDistribution,
    DashboardOut,
    SeverityCounts,
    StatusCount,
    Totals,
    TrendPoint,
    WorkspaceOut,
)
from app.services.access import visible_assessment_ids
from app.services.attack_paths import summarize_attack_paths

SEVERITY_WEIGHT = {
    Severity.CRITICAL: 10,
    Severity.HIGH: 5,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}
MAX_TREND_POINTS = 731
TOP_N = 8
ACTIVITY_LIMIT = 10


@dataclass(frozen=True)
class DashboardFilters:
    assessment_id: uuid.UUID | None = None
    severity: tuple[Severity, ...] = ()
    status: tuple[FindingStatus, ...] = ()
    q: str | None = None
    date_from: date | None = None
    date_to: date | None = None
    bucket: str = "week"


def _like(q: str) -> str:
    escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def _as_utc(dt: datetime) -> datetime:
    # SQLite returns naive datetimes; everything is stored as UTC.
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _bucket_start(d: date, bucket: str) -> date:
    if bucket == "day":
        return d
    if bucket == "week":
        return d - timedelta(days=d.weekday())
    return d.replace(day=1)


def _next_bucket(d: date, bucket: str) -> date:
    if bucket == "day":
        return d + timedelta(days=1)
    if bucket == "week":
        return d + timedelta(days=7)
    return (d.replace(day=28) + timedelta(days=4)).replace(day=1)


def _earliest_bucket(end: date, bucket: str, points: int) -> date:
    """Start of the oldest bucket in a window of `points` buckets ending at `end`."""
    last = _bucket_start(end, bucket)
    if bucket == "day":
        return last - timedelta(days=points - 1)
    if bucket == "week":
        return last - timedelta(days=7 * (points - 1))
    months = last.year * 12 + (last.month - 1) - (points - 1)
    return date(months // 12, months % 12 + 1, 1)


def _workspace_out(db: Session, org: Organization, count: int | None = None) -> WorkspaceOut:
    if count is None:
        count = db.scalar(
            select(func.count()).select_from(Assessment).where(Assessment.organization_id == org.id)
        )
    return WorkspaceOut(
        id=org.id, name=org.name, slug=org.slug, is_demo=org.is_demo, assessment_count=count or 0
    )


def list_workspaces(db: Session, principal=None) -> list[WorkspaceOut]:
    """Workspaces the principal may read: their own plus demo workspaces.
    (principal=None lists every workspace — CLI/maintenance use only.)"""
    counts = (
        select(Assessment.organization_id, func.count().label("n"))
        .group_by(Assessment.organization_id)
        .subquery()
    )
    rows = db.execute(
        select(Organization, counts.c.n)
        .outerjoin(counts, counts.c.organization_id == Organization.id)
        .where(
            (Organization.id == principal.org_id) | Organization.is_demo.is_(True)
            if principal is not None
            else true()
        )
        .order_by(Organization.is_demo, Organization.name)
    ).all()
    out = []
    for org, n in rows:
        if principal is not None and org.id == principal.org_id and not principal.org_wide:
            # Restricted roles only learn how many assessments they can see.
            n = len(visible_assessment_ids(db, principal, org) or ())
        out.append(_workspace_out(db, org, n or 0))
    return out


def _validate(filters: DashboardFilters) -> None:
    if filters.bucket not in ("day", "week", "month"):
        raise ValidationFailed("bucket must be one of day, week, month.")
    if filters.date_from and filters.date_to:
        if filters.date_from > filters.date_to:
            raise ValidationFailed("date_from must be on or before date_to.")
        span = (filters.date_to - filters.date_from).days
        if span > get_settings().dashboard_max_range_days:
            raise ValidationFailed("Date range is too large.")
    if filters.q is not None and len(filters.q) > 200:
        raise ValidationFailed("Search text is too long (max 200 characters).")
    if filters.q is not None and not is_single_line(filters.q):
        raise ValidationFailed("Search text contains control characters.")


def build_dashboard(
    db: Session,
    organization_id: uuid.UUID,
    filters: DashboardFilters,
    *,
    now: datetime | None = None,
    allowed_assessment_ids: set[uuid.UUID] | None = None,
) -> DashboardOut:
    """`allowed_assessment_ids`: None = whole workspace visible; otherwise only
    these assessments (Security Analysts / Viewers see member assessments)."""
    _validate(filters)
    now = now or datetime.now(UTC)
    settings = get_settings()

    org = db.get(Organization, organization_id)
    if org is None:
        raise NotFoundError("Workspace not found.")

    # ---- Assessment scope -------------------------------------------------
    a_stmt = select(Assessment).where(Assessment.organization_id == org.id)
    if allowed_assessment_ids is not None:
        a_stmt = a_stmt.where(Assessment.id.in_(allowed_assessment_ids or {uuid.UUID(int=0)}))
    if filters.assessment_id is not None:
        a_stmt = a_stmt.where(Assessment.id == filters.assessment_id)
    assessments = db.scalars(a_stmt).all()
    if filters.assessment_id is not None and not assessments:
        # Same response whether it doesn't exist or belongs to another
        # workspace, so IDs from other tenants cannot be probed.
        raise NotFoundError("Assessment not found.")
    a_by_id = {a.id: a for a in assessments}
    scoped_ids = list(a_by_id)

    def overlaps(a: Assessment) -> bool:
        if filters.date_to and a.start_date and a.start_date > filters.date_to:
            return False
        if filters.date_from and a.end_date and a.end_date < filters.date_from:
            return False
        return True

    assessment_total = sum(1 for a in assessments if overlaps(a))

    # ---- Filtered vulnerability rows (single source for all widgets) -----
    q = (filters.q or "").strip() or None
    v_conds = [Vulnerability.assessment_id.in_(scoped_ids), Vulnerability.duplicate_of_id.is_(None)]
    if filters.severity:
        v_conds.append(Vulnerability.severity.in_(filters.severity))
    if filters.status:
        v_conds.append(Vulnerability.status.in_(filters.status))
    if filters.date_from:
        v_conds.append(
            Vulnerability.first_seen_at >= datetime.combine(filters.date_from, time.min, tzinfo=UTC)
        )
    if filters.date_to:
        v_conds.append(
            Vulnerability.first_seen_at
            < datetime.combine(filters.date_to + timedelta(days=1), time.min, tzinfo=UTC)
        )
    if q:
        pat = _like(q)
        v_conds.append(
            or_(
                Vulnerability.title.ilike(pat, escape="\\"),
                Vulnerability.category.ilike(pat, escape="\\"),
                Vulnerability.cwe.ilike(pat, escape="\\"),
                Vulnerability.endpoint.ilike(pat, escape="\\"),
                Vulnerability.finding_ref.ilike(pat, escape="\\"),
                Asset.name.ilike(pat, escape="\\"),
            )
        )

    rows = db.execute(
        select(
            Vulnerability.assessment_id,
            Vulnerability.asset_id,
            Vulnerability.severity,
            Vulnerability.status,
            Vulnerability.cvss_score,
            Vulnerability.category,
            Vulnerability.first_seen_at,
            Vulnerability.contextual_risk_score,
            Vulnerability.risk_model_version,
            Vulnerability.risk_calculated_at,
        )
        .outerjoin(Asset, Asset.id == Vulnerability.asset_id)
        .where(and_(*v_conds))
    ).all()

    sev_total: Counter[Severity] = Counter(r.severity for r in rows)
    severity_counts = SeverityCounts(**{s.value: sev_total.get(s, 0) for s in Severity})
    active = sum(1 for r in rows if r.status in ACTIVE_FINDING_STATUSES)

    # ---- Assets -----------------------------------------------------------
    asset_stmt = select(func.count()).select_from(Asset).where(Asset.assessment_id.in_(scoped_ids))
    if q:
        pat = _like(q)
        asset_stmt = asset_stmt.where(
            or_(
                Asset.name.ilike(pat, escape="\\"),
                Asset.url.ilike(pat, escape="\\"),
                Asset.ip_address.ilike(pat, escape="\\"),
            )
        )
    asset_total = db.scalar(asset_stmt) or 0

    # ---- CVSS distribution (official scores only) -------------------------
    bins = [0] * 10
    without_score = 0
    for r in rows:
        if r.cvss_score is None:
            without_score += 1
        else:
            bins[min(int(r.cvss_score), 9)] += 1
    cvss = CvssDistribution(
        bins=[
            CvssBin(label=f"{i}–{i + 1}", lower=float(i), upper=float(i + 1), count=c)
            for i, c in enumerate(bins)
        ],
        without_score=without_score,
    )

    # ---- Contextual risk (saved snapshots, Phase 8) ----------------------
    from app.services.risk.model import BANDS, MODEL_VERSION, NOT_LIVE, band_for

    by_band = {code: 0 for _, code, _ in BANDS}
    not_calculated = stale_model = 0
    last_calc: datetime | None = None
    for r in rows:
        if r.status in NOT_LIVE:
            continue
        if r.contextual_risk_score is None:
            not_calculated += 1
            continue
        by_band[band_for(r.contextual_risk_score).code] += 1
        if r.risk_model_version != MODEL_VERSION:
            stale_model += 1
        if r.risk_calculated_at is not None:
            at = _as_utc(r.risk_calculated_at)
            last_calc = at if last_calc is None or at > last_calc else last_calc
    contextual = ContextualRiskOut(
        model_version=MODEL_VERSION,
        by_band=by_band,
        not_calculated=not_calculated,
        stale_model=stale_model,
        last_calculated_at=last_calc,
    )

    # ---- Trend --------------------------------------------------------------
    trend: list[TrendPoint] = []
    seen_dates = [_as_utc(r.first_seen_at).date() for r in rows]
    end = filters.date_to or now.date()
    start = filters.date_from
    if start is None and seen_dates:
        # Without an explicit range the trend covers the data, capped to the most
        # recent window: one very old first-seen date must not break the
        # dashboard for everyone (an explicit too-wide range is still a 422).
        start = max(min(seen_dates), _earliest_bucket(end, filters.bucket, MAX_TREND_POINTS))
    if start is not None and start <= end:
        per: dict[date, Counter[Severity]] = defaultdict(Counter)
        for r, d in zip(rows, seen_dates, strict=True):
            per[_bucket_start(d, filters.bucket)][r.severity] += 1
        cursor = _bucket_start(start, filters.bucket)
        last = _bucket_start(end, filters.bucket)
        while cursor <= last:
            if len(trend) >= MAX_TREND_POINTS:
                raise ValidationFailed(
                    "Too many trend points for this range; choose a coarser bucket."
                )
            c = per.get(cursor, Counter())
            trend.append(
                TrendPoint(
                    period_start=cursor,
                    total=sum(c.values()),
                    **{s.value: c.get(s, 0) for s in Severity},
                )
            )
            cursor = _next_bucket(cursor, filters.bucket)

    # ---- Most vulnerable assets ------------------------------------------
    per_asset: dict[uuid.UUID, Counter[Severity]] = defaultdict(Counter)
    for r in rows:
        if r.asset_id is not None:
            per_asset[r.asset_id][r.severity] += 1
    asset_info = {}
    if per_asset:
        asset_info = {
            a.id: a for a in db.scalars(select(Asset).where(Asset.id.in_(list(per_asset)))).all()
        }
    asset_risks = []
    for asset_id, c in per_asset.items():
        a = asset_info.get(asset_id)
        if a is None:
            continue
        asset_risks.append(
            AssetRisk(
                asset_id=asset_id,
                name=a.name,
                asset_type=a.asset_type.value,
                assessment_name=a_by_id[a.assessment_id].name if a.assessment_id in a_by_id else "",
                severity=SeverityCounts(**{s.value: c.get(s, 0) for s in Severity}),
                total=sum(c.values()),
                weighted_score=sum(SEVERITY_WEIGHT[s] * n for s, n in c.items()),
            )
        )
    asset_risks.sort(key=lambda x: (-x.weighted_score, -x.total, x.name))

    # ---- Top affected applications ---------------------------------------
    app_name = {
        aid: (a.application_name or "Unspecified application") for aid, a in a_by_id.items()
    }
    app_counts: dict[str, Counter[Severity]] = defaultdict(Counter)
    app_assessments: dict[str, set[uuid.UUID]] = defaultdict(set)
    for r in rows:
        name = app_name[r.assessment_id]
        app_counts[name][r.severity] += 1
        app_assessments[name].add(r.assessment_id)
    apps = [
        ApplicationRisk(
            application_name=name,
            assessments=len(app_assessments[name]),
            total=sum(c.values()),
            critical=c.get(Severity.CRITICAL, 0),
            high=c.get(Severity.HIGH, 0),
        )
        for name, c in app_counts.items()
    ]
    apps.sort(key=lambda x: (-x.critical, -x.high, -x.total, x.application_name))

    # ---- Categories / status --------------------------------------------
    cats = Counter((r.category or "Uncategorized") for r in rows)
    top_categories = [
        CategoryCount(category=k, count=v)
        for k, v in sorted(cats.items(), key=lambda kv: (-kv[1], kv[0]))[:TOP_N]
    ]
    status_counts = Counter(r.status for r in rows)
    status_breakdown = [StatusCount(status=s, count=status_counts.get(s, 0)) for s in FindingStatus]

    # ---- Recent activity --------------------------------------------------
    act_stmt = (
        select(AuditLog, User.full_name, Assessment.name)
        .outerjoin(User, User.id == AuditLog.actor_id)
        .outerjoin(Assessment, Assessment.id == AuditLog.assessment_id)
        .where(AuditLog.organization_id == org.id, AuditLog.action.not_like("auth.%"))
    )
    if allowed_assessment_ids is not None:
        # Restricted users only see activity of assessments they belong to.
        act_stmt = act_stmt.where(AuditLog.assessment_id.in_(scoped_ids or [uuid.UUID(int=0)]))
    if filters.assessment_id is not None:
        act_stmt = act_stmt.where(AuditLog.assessment_id == filters.assessment_id)
    if filters.date_from:
        act_stmt = act_stmt.where(
            AuditLog.created_at >= datetime.combine(filters.date_from, time.min, tzinfo=UTC)
        )
    if filters.date_to:
        act_stmt = act_stmt.where(
            AuditLog.created_at
            < datetime.combine(filters.date_to + timedelta(days=1), time.min, tzinfo=UTC)
        )
    activity = [
        ActivityItem(
            id=log.id,
            created_at=_as_utc(log.created_at),
            action=log.action,
            summary=log.summary,
            actor_name=actor,
            assessment_id=log.assessment_id,
            assessment_name=a_name,
        )
        for log, actor, a_name in db.execute(
            act_stmt.order_by(AuditLog.created_at.desc()).limit(ACTIVITY_LIMIT)
        ).all()
    ]

    # ---- Attack paths -----------------------------------------------------
    paths = summarize_attack_paths(
        db,
        scoped_ids,
        max_depth=settings.attack_path_max_depth,
        cap=settings.attack_path_count_cap,
    )

    return DashboardOut(
        workspace=_workspace_out(
            db, org, len(scoped_ids) if allowed_assessment_ids is not None else None
        ),
        filters=AppliedFilters(
            assessment_id=filters.assessment_id,
            severity=list(filters.severity),
            status=list(filters.status),
            q=q,
            date_from=filters.date_from,
            date_to=filters.date_to,
            bucket=filters.bucket,  # type: ignore[arg-type]
        ),
        generated_at=now,
        totals=Totals(
            assessments=assessment_total,
            assets=asset_total,
            vulnerabilities=len(rows),
            active_vulnerabilities=active,
            severity=severity_counts,
        ),
        cvss_distribution=cvss,
        contextual_risk=contextual,
        trend=trend,
        most_vulnerable_assets=asset_risks[:TOP_N],
        top_applications=apps[:TOP_N],
        top_categories=top_categories,
        status_breakdown=status_breakdown,
        recent_activity=activity,
        attack_paths=AttackPathsOut(
            total=paths.total,
            capped=paths.capped,
            by_status=paths.by_status,
            entry_points=paths.entry_points,
            sensitive_resources=paths.sensitive_resources,
            examples=[
                AttackPathExampleOut(
                    assessment_id=e.assessment_id,
                    assessment_name=e.assessment_name,
                    node_labels=e.node_labels,
                    validation_status=e.validation_status,
                    hops=e.hops,
                )
                for e in paths.examples
            ],
        ),
    )


def list_assessment_options(
    db: Session, organization_id: uuid.UUID, allowed_assessment_ids: set[uuid.UUID] | None = None
) -> list[Assessment]:
    if db.get(Organization, organization_id) is None:
        raise NotFoundError("Workspace not found.")
    stmt = select(Assessment).where(Assessment.organization_id == organization_id)
    if allowed_assessment_ids is not None:
        stmt = stmt.where(Assessment.id.in_(allowed_assessment_ids or {uuid.UUID(int=0)}))
    return list(db.scalars(stmt.order_by(Assessment.name)))


__all__ = [
    "SEVERITY_ORDER",
    "DashboardFilters",
    "build_dashboard",
    "list_assessment_options",
    "list_workspaces",
]
