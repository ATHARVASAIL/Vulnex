"""VulnIQ: vulnerability (finding) management.

* Manual creation/editing against the common vulnerability schema.
* CVSS: vectors are validated; v3.x base scores are computed and must agree
  with any score supplied. Official scores are never altered by the platform.
* Status workflow with defined transitions; false-positive and accepted-risk
  decisions require a written justification. Accepting a risk creates a
  RiskAcceptance record (expiry/review arrive with the risk engine, Phase 8).
* Every write is audited in the same transaction.
"""

from __future__ import annotations

import html
import re
import uuid
from datetime import UTC, date, datetime, timedelta
from typing import Any

from sqlalchemy import case, func, or_, select
from sqlalchemy import delete as sql_delete
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, aliased

from app.core.errors import ConflictError, NotFoundError, ValidationFailed
from app.models import (
    Assessment,
    AssessmentMember,
    Asset,
    AttackGraphNode,
    AuditLog,
    Comment,
    Evidence,
    ImportJob,
    ReportFinding,
    RiskAcceptance,
    User,
    Vulnerability,
    VulnerabilitySource,
)
from app.models.enums import (
    NOTE_REQUIRED_STATUSES,
    SEVERITY_ORDER,
    STATUS_TRANSITIONS,
    FindingSource,
    FindingStatus,
    MemberRole,
    NotificationKind,
    Severity,
    human,
)
from app.schemas.vulnerability import (
    Facets,
    HistoryItem,
    MergedDuplicateOut,
    Ref,
    RiskAcceptanceOut,
    SourceOut,
    StatusChange,
    VulnerabilityCreate,
    VulnerabilityDetail,
    VulnerabilityPage,
    VulnerabilitySummary,
    VulnerabilityUpdate,
    VulnPermissions,
)
from app.services import audit
from app.services.access import (
    AssessmentAccess,
    Principal,
    get_readable_org,
    resolve_assessment,
    visible_assessment_ids,
)
from app.services.auth import as_utc
from app.services.cvss import CvssError, parse_vector, severity_for_score
from app.services.evidence.display import evidence_out
from app.services.evidence.library import restricted_records
from app.services.normalize import NormalizationError, finding_fingerprint, normalize_cwe

MAX_PAGE_SIZE = 100
EVIDENCE_SHOWN = 20  # newest items on the finding page; the Evidence Library (P9) lists all
DUPLICATES_SHOWN = 100
EDITABLE = (
    "title",
    "category",
    "asset_id",
    "endpoint",
    "http_method",
    "parameter",
    "severity",
    "cvss_version",
    "cvss_score",
    "cvss_vector",
    "cwe",
    "owasp_category",
    "description",
    "reproduction_steps",
    "business_impact",
    "remediation",
    "references",
    "owner_id",
    "first_seen_at",
    "remediation_due_date",
)
LONG_FIELDS = ("description", "reproduction_steps", "business_impact", "remediation")
_REF_PATTERN = re.compile(r"^VX-(\d+)$")
# A reference is an http(s) link or a plain identifier (CVE-2021-44228,
# A03:2021-Injection). Anything a browser or report renderer would treat as a
# non-http(s) link is refused, including obfuscated forms (entities, whitespace).
_URI_SCHEME = re.compile(r"^([a-z][a-z0-9+.\-]*):")
_LINK_SCHEMES = frozenset(
    "javascript vbscript data file blob filesystem about mailto tel sms ftp ftps sftp ssh "
    "ws wss smb ldap gopher news nntp irc jar intent chrome view-source".split()
)
_EARLIEST_FIRST_SEEN = datetime(1990, 1, 1, tzinfo=UTC)
_EARLIEST_DUE = date(2000, 1, 1)
_DUE_HORIZON_DAYS = 5 * 366
# Statuses in which a finding still needs remediation work (Phase 11).
OPEN_STATUSES = (FindingStatus.OPEN, FindingStatus.CONFIRMED, FindingStatus.RETEST_REQUIRED)


def today_utc() -> date:
    return datetime.now(UTC).date()


def is_overdue(v: Vulnerability, today: date | None = None) -> bool:
    return (
        v.remediation_due_date is not None
        and v.duplicate_of_id is None
        and v.status in OPEN_STATUSES
        and v.remediation_due_date < (today or today_utc())
    )


SEVERITY_RANK = case({s: i for i, s in enumerate(SEVERITY_ORDER)}, value=Vulnerability.severity)


def _err(field: str, msg: str) -> ValidationFailed:
    return ValidationFailed(msg, details=[{"loc": ["body", field], "msg": msg}])


def _like(q: str) -> str:
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


# ---------------------------------------------------------------- validation
def resolve_scoring(
    severity: Severity | None,
    version: str | None,
    score: float | None,
    vector: str | None,
) -> tuple[Severity, str | None, float | None, str | None]:
    if vector:
        try:
            parsed = parse_vector(vector)
        except CvssError as exc:
            raise _err("cvss_vector", str(exc)) from exc
        if version and version != parsed.version:
            raise _err("cvss_version", f"The vector is CVSS {parsed.version}.")
        version, vector = parsed.version, parsed.canonical
        if parsed.base_score is not None:
            if score is not None and abs(score - parsed.base_score) > 0.05:
                raise _err(
                    "cvss_score",
                    f"Score {score} does not match the vector (base score {parsed.base_score}).",
                )
            score = parsed.base_score  # the computed score is the official one
        elif score is None:
            raise _err("cvss_score", f"Enter the score for CVSS {version} vectors (not computed).")
    elif score is not None and version is None:
        raise _err("cvss_version", "Specify the CVSS version for this score.")
    if score is not None:
        score = round(float(score), 1)
    if severity is None:
        if score is None:
            raise _err("severity", "Choose a severity or provide a CVSS score.")
        severity = severity_for_score(score, version)
    return severity, version, score, vector


def _severity_matches(v: Vulnerability) -> bool | None:
    if v.cvss_score is None:
        return None
    return severity_for_score(v.cvss_score, v.cvss_version) == v.severity


def _is_unsafe_reference(ref: str) -> bool:
    # Decode entities and drop whitespace/control characters the way a browser
    # would before reading a scheme ("jav&#x61;script:", "java script:").
    probe = re.sub(r"[\s\x00-\x1f]+", "", html.unescape(ref)).lower()
    if probe.startswith(("http://", "https://")):
        return False
    if probe.startswith(("//", "\\\\")) or "://" in probe:
        return True  # protocol-relative, UNC, or a link with another scheme
    m = _URI_SCHEME.match(probe)
    return bool(m and m.group(1) in _LINK_SCHEMES)


def _check_references(refs: list[str]) -> list[str]:
    out: list[str] = []
    for i, ref in enumerate(refs):
        if _is_unsafe_reference(ref):
            raise ValidationFailed(
                "References must be http(s) links or plain identifiers (e.g. CVE-2021-44228).",
                details=[
                    {"loc": ["body", "references", str(i)], "msg": "Unsupported link scheme."}
                ],
            )
        if ref not in out:
            out.append(ref)
    return out


def _check_asset(db: Session, acc: AssessmentAccess, asset_id: uuid.UUID | None) -> None:
    if asset_id is None:
        return
    asset = db.get(Asset, asset_id)
    if asset is None or asset.assessment_id != acc.assessment.id:
        raise _err("asset_id", "Choose an asset from this assessment.")


def _check_owner(db: Session, acc: AssessmentAccess, owner_id: uuid.UUID | None) -> None:
    if owner_id is None:
        return
    user = db.get(User, owner_id)
    if user is None or user.organization_id != acc.org.id or not user.is_active:
        raise _err("owner_id", "Owner must be an active member of this assessment.")
    if user.role.value in ("administrator", "security_manager"):
        return
    role = db.scalar(
        select(AssessmentMember.role).where(
            AssessmentMember.assessment_id == acc.assessment.id, AssessmentMember.user_id == user.id
        )
    )
    if role not in (MemberRole.LEAD, MemberRole.TESTER, MemberRole.REVIEWER):
        raise _err("owner_id", "Owner must be an active member of this assessment.")


def _check_first_seen(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    # Stored in UTC: SQLite keeps the wall-clock time and drops the offset.
    value = value.astimezone(UTC) if value.tzinfo else value.replace(tzinfo=UTC)
    if value > datetime.now(UTC) + timedelta(minutes=5):
        raise _err("first_seen_at", "First-seen date cannot be in the future.")
    if value < _EARLIEST_FIRST_SEEN:
        raise _err("first_seen_at", "First-seen date must be in 1990 or later.")
    return value


def fingerprint_for(v: Vulnerability) -> str:
    return finding_fingerprint(
        asset_id=str(v.asset_id) if v.asset_id else None,
        endpoint=v.endpoint,
        http_method=v.http_method,
        parameter=v.parameter,
        cwe=v.cwe,
        category=v.category,
        title=v.title,
    )


def _next_ref(db: Session, assessment_id: uuid.UUID) -> str:
    last = db.scalar(
        select(Vulnerability.finding_ref)
        .where(Vulnerability.assessment_id == assessment_id, Vulnerability.finding_ref.like("VX-%"))
        .order_by(func.length(Vulnerability.finding_ref).desc(), Vulnerability.finding_ref.desc())
        .limit(1)
    )
    m = _REF_PATTERN.match(last or "")
    return f"VX-{(int(m.group(1)) if m else 0) + 1:04d}"


# ---------------------------------------------------------------- read model
def resolve_vulnerability(
    db: Session, p: Principal, vuln_id: uuid.UUID, *, lock: bool = False
) -> tuple[Vulnerability, AssessmentAccess]:
    """Load a finding the caller can read. `lock` takes a row lock (PostgreSQL
    SELECT … FOR UPDATE) so concurrent writes to one finding are serialised."""
    stmt = select(Vulnerability).where(Vulnerability.id == vuln_id)
    if lock:
        stmt = stmt.with_for_update().execution_options(populate_existing=True)
    v = db.scalars(stmt).first()
    if v is None:
        raise NotFoundError("Finding not found.")
    try:
        acc = resolve_assessment(db, p, v.assessment_id)
    except NotFoundError as exc:
        raise NotFoundError("Finding not found.") from exc
    return v, acc


def _refs(db: Session, vulns: list[Vulnerability]) -> tuple[dict, dict]:
    asset_ids = {v.asset_id for v in vulns if v.asset_id}
    owner_ids = {v.owner_id for v in vulns if v.owner_id}
    assets = (
        dict(db.execute(select(Asset.id, Asset.name).where(Asset.id.in_(asset_ids))).all())
        if asset_ids
        else {}
    )
    owners = (
        dict(db.execute(select(User.id, User.full_name).where(User.id.in_(owner_ids))).all())
        if owner_ids
        else {}
    )
    return assets, owners


def _dup_info(db: Session, vulns: list[Vulnerability]) -> tuple[dict, dict]:
    """Names of the findings these were merged into, and how many findings were
    merged into each of them."""
    targets = {v.duplicate_of_id for v in vulns if v.duplicate_of_id}
    dup_refs = (
        {
            vid: f"{ref} {title}"
            for vid, ref, title in db.execute(
                select(Vulnerability.id, Vulnerability.finding_ref, Vulnerability.title).where(
                    Vulnerability.id.in_(targets)
                )
            )
        }
        if targets
        else {}
    )
    ids = [v.id for v in vulns]
    merged = (
        dict(
            db.execute(
                select(Vulnerability.duplicate_of_id, func.count())
                .where(Vulnerability.duplicate_of_id.in_(ids))
                .group_by(Vulnerability.duplicate_of_id)
            ).all()
        )
        if ids
        else {}
    )
    return dup_refs, merged


def _summary(
    v: Vulnerability,
    assessment_name: str,
    assets: dict,
    owners: dict,
    dup_refs: dict | None = None,
    merged: dict | None = None,
) -> dict[str, Any]:
    dup_refs = dup_refs or {}
    return dict(
        id=v.id,
        assessment_id=v.assessment_id,
        assessment_name=assessment_name,
        finding_ref=v.finding_ref,
        title=v.title,
        category=v.category,
        severity=v.severity,
        cvss_score=v.cvss_score,
        cvss_version=v.cvss_version,
        status=v.status,
        asset=Ref(id=v.asset_id, name=assets[v.asset_id]) if v.asset_id in assets else None,
        endpoint=v.endpoint,
        http_method=v.http_method,
        owner=Ref(id=v.owner_id, name=owners[v.owner_id]) if v.owner_id in owners else None,
        source=v.source,
        first_seen_at=as_utc(v.first_seen_at),
        updated_at=as_utc(v.updated_at),
        is_duplicate=v.duplicate_of_id is not None,
        duplicate_of=Ref(id=v.duplicate_of_id, name=dup_refs[v.duplicate_of_id])
        if v.duplicate_of_id in dup_refs
        else None,
        merged_duplicates=(merged or {}).get(v.id, 0),
        remediation_due_date=v.remediation_due_date,
        overdue=is_overdue(v),
    )


def get_detail(db: Session, p: Principal, vuln_id: uuid.UUID) -> VulnerabilityDetail:
    v, acc = resolve_vulnerability(db, p, vuln_id)
    return _detail(db, v, acc)


def _acceptance_out(ra: RiskAcceptance, accepted_by: str | None) -> RiskAcceptanceOut:
    from app.services.risk.acceptance import state_of

    expires = as_utc(ra.expires_at) if ra.expires_at else None
    state, days = state_of(expires)
    return RiskAcceptanceOut(
        justification=ra.justification,
        accepted_by=accepted_by,
        accepted_at=as_utc(ra.accepted_at),
        expires_at=expires,
        state=state,
        days_left=days,
    )


def _detail(db: Session, v: Vulnerability, acc: AssessmentAccess) -> VulnerabilityDetail:
    assets, owners = _refs(db, [v])
    acceptance = db.execute(
        select(RiskAcceptance, User.full_name)
        .outerjoin(User, User.id == RiskAcceptance.accepted_by_id)
        .where(RiskAcceptance.vulnerability_id == v.id, RiskAcceptance.revoked_at.is_(None))
        .order_by(RiskAcceptance.accepted_at.desc())
        .limit(1)
    ).first()
    dup_refs, merged = _dup_info(db, [v])
    # Findings merged into this one: their sources and evidence count here too.
    # All of them count for sources and evidence; the first DUPLICATES_SHOWN
    # are listed (the count is in merged_duplicates).
    via = dict(
        db.execute(
            select(Vulnerability.id, Vulnerability.finding_ref).where(
                Vulnerability.duplicate_of_id == v.id
            )
        ).all()
    )
    family = [v.id, *via]
    duplicates = db.scalars(
        select(Vulnerability)
        .where(Vulnerability.duplicate_of_id == v.id)
        .order_by(func.length(Vulnerability.finding_ref), Vulnerability.finding_ref)
        .limit(DUPLICATES_SHOWN)
    ).all()
    marker_ids = {d.duplicate_marked_by_id for d in duplicates if d.duplicate_marked_by_id}
    if v.duplicate_marked_by_id:
        marker_ids.add(v.duplicate_marked_by_id)
    markers = (
        dict(db.execute(select(User.id, User.full_name).where(User.id.in_(marker_ids))).all())
        if marker_ids
        else {}
    )
    history_rows = db.execute(
        select(AuditLog, User.full_name)
        .outerjoin(User, User.id == AuditLog.actor_id)
        .where(AuditLog.entity_type == "vulnerability", AuditLog.entity_id == v.id)
        .order_by(AuditLog.created_at.desc())
        .limit(50)
    ).all()
    caps = acc.caps
    sources = db.execute(
        select(VulnerabilitySource, ImportJob.original_filename)
        .outerjoin(ImportJob, ImportJob.id == VulnerabilitySource.import_job_id)
        .where(VulnerabilitySource.vulnerability_id.in_(family))
        .order_by(VulnerabilitySource.created_at.desc(), VulnerabilitySource.id)
        .limit(50)
    ).all()
    hidden_records = set() if caps.reveal_evidence else restricted_records(db, family)
    # Newest import (or manual item) first; within one import, the order the
    # scanner reported it (request before response).
    evidence_rows = db.scalars(
        select(Evidence)
        .outerjoin(ImportJob, ImportJob.id == Evidence.import_job_id)
        .where(Evidence.vulnerability_id.in_(family))
        .order_by(
            func.coalesce(ImportJob.created_at, Evidence.created_at).desc(),
            Evidence.created_at,
            Evidence.title,
        )
        .limit(EVIDENCE_SHOWN)
    ).all()
    return VulnerabilityDetail(
        **_summary(v, acc.assessment.name, assets, owners, dup_refs, merged),
        parameter=v.parameter,
        cvss_vector=v.cvss_vector,
        cwe=v.cwe,
        owasp_category=v.owasp_category,
        description=v.description,
        reproduction_steps=v.reproduction_steps,
        business_impact=v.business_impact,
        remediation=v.remediation,
        references=v.references or [],
        contextual_risk_score=v.contextual_risk_score,
        severity_matches_cvss=_severity_matches(v),
        fingerprint=v.fingerprint,
        duplicate_marked_at=as_utc(v.duplicate_marked_at),
        duplicate_marked_by=markers.get(v.duplicate_marked_by_id)
        if v.duplicate_marked_by_id
        else None,
        duplicates=[
            MergedDuplicateOut(
                id=d.id,
                finding_ref=d.finding_ref,
                title=d.title,
                severity=d.severity,
                status=d.status,
                source=d.source,
                merged_at=as_utc(d.duplicate_marked_at),
                merged_by=markers.get(d.duplicate_marked_by_id)
                if d.duplicate_marked_by_id
                else None,
            )
            for d in duplicates
        ],
        created_at=as_utc(v.created_at),
        last_seen_at=as_utc(v.last_seen_at),
        permissions=VulnPermissions(
            edit=caps.write_findings,
            triage=caps.triage_findings,
            delete=caps.delete_findings,
            add_evidence=caps.manage_evidence,
            reveal_evidence=caps.reveal_evidence,
            comment=caps.comment,
        ),
        allowed_transitions=list(STATUS_TRANSITIONS[v.status]) if caps.triage_findings else [],
        notes_required_for=list(NOTE_REQUIRED_STATUSES),
        risk_acceptance=_acceptance_out(*acceptance) if acceptance else None,
        source_count=db.scalar(
            select(func.count()).where(VulnerabilitySource.vulnerability_id.in_(family))
        )
        or 0,
        evidence_count=db.scalar(select(func.count()).where(Evidence.vulnerability_id.in_(family)))
        or 0,
        sources=[
            SourceOut(
                id=src.id,
                scanner=src.scanner,
                scanner_ref=src.scanner_ref,
                import_id=src.import_job_id,
                file_name=name,
                imported_at=as_utc(src.created_at),
                via_finding_ref=via.get(src.vulnerability_id),
                has_record=bool(src.raw_record)
                and (
                    caps.reveal_evidence
                    or (src.vulnerability_id, src.import_job_id) not in hidden_records
                ),
            )
            for src, name in sources
        ],
        evidence=[
            evidence_out(e, via.get(e.vulnerability_id), can_reveal=acc.caps.reveal_evidence)
            for e in evidence_rows
        ],
        history=[
            HistoryItem(
                created_at=as_utc(log.created_at),
                action=log.action,
                summary=log.summary,
                actor_name=name,
                details=log.details or {},
            )
            for log, name in history_rows
        ],
    )


def list_vulnerabilities(
    db: Session,
    p: Principal,
    workspace_id: uuid.UUID,
    *,
    assessment_id: uuid.UUID | None = None,
    asset_id: uuid.UUID | None = None,
    import_id: uuid.UUID | None = None,
    q: str | None = None,
    severity: list[Severity] | None = None,
    status: list[FindingStatus] | None = None,
    source: list[FindingSource] | None = None,
    owner_id: uuid.UUID | None = None,
    assigned_to_me: bool = False,
    unassigned: bool = False,
    overdue: bool = False,
    include_duplicates: bool = False,
    only_duplicates: bool = False,
    sort: str = "severity",
    page: int = 1,
    page_size: int = 25,
) -> VulnerabilityPage:
    org = get_readable_org(db, p, workspace_id)
    page_size = min(max(page_size, 1), MAX_PAGE_SIZE)
    page = max(page, 1)
    a_stmt = select(Assessment.id, Assessment.name).where(Assessment.organization_id == org.id)
    visible = visible_assessment_ids(db, p, org)
    if visible is not None:
        a_stmt = a_stmt.where(Assessment.id.in_(visible or {uuid.UUID(int=0)}))
    if assessment_id is not None:
        a_stmt = a_stmt.where(Assessment.id == assessment_id)
    names = dict(db.execute(a_stmt).all())
    if assessment_id is not None and not names:
        raise NotFoundError("Assessment not found.")

    base = [Vulnerability.assessment_id.in_(list(names) or [uuid.UUID(int=0)])]
    if only_duplicates:
        base.append(Vulnerability.duplicate_of_id.is_not(None))
    elif not include_duplicates:
        base.append(Vulnerability.duplicate_of_id.is_(None))
    if asset_id is not None:
        base.append(Vulnerability.asset_id == asset_id)
    if import_id is not None:
        # Findings the import reported, or that a reported finding was merged into.
        reported = select(VulnerabilitySource.vulnerability_id).where(
            VulnerabilitySource.import_job_id == import_id
        )
        dup = aliased(Vulnerability)
        base.append(
            or_(
                Vulnerability.id.in_(reported),
                Vulnerability.id.in_(
                    select(dup.duplicate_of_id).where(
                        dup.id.in_(reported), dup.duplicate_of_id.is_not(None)
                    )
                ),
            )
        )
    if source:
        base.append(Vulnerability.source.in_(source))
    if owner_id is not None:
        base.append(Vulnerability.owner_id == owner_id)
    if assigned_to_me:
        base.append(Vulnerability.owner_id == p.user.id)
    if unassigned:
        base.append(Vulnerability.owner_id.is_(None))
    if overdue:
        base.extend(
            [
                Vulnerability.remediation_due_date < today_utc(),
                Vulnerability.status.in_(OPEN_STATUSES),
                Vulnerability.duplicate_of_id.is_(None),
            ]
        )
    if q and q.strip():
        pat = _like(q.strip())
        base.append(
            or_(
                Vulnerability.title.ilike(pat, escape="\\"),
                Vulnerability.finding_ref.ilike(pat, escape="\\"),
                Vulnerability.cwe.ilike(pat, escape="\\"),
                Vulnerability.category.ilike(pat, escape="\\"),
                Vulnerability.endpoint.ilike(pat, escape="\\"),
                Vulnerability.parameter.ilike(pat, escape="\\"),
            )
        )
    sev_cond = [Vulnerability.severity.in_(severity)] if severity else []
    status_cond = [Vulnerability.status.in_(status)] if status else []

    # Facets: each dimension counts with every *other* filter applied.
    status_counts = dict(
        db.execute(
            select(Vulnerability.status, func.count())
            .where(*base, *sev_cond)
            .group_by(Vulnerability.status)
        ).all()
    )
    sev_counts = dict(
        db.execute(
            select(Vulnerability.severity, func.count())
            .where(*base, *status_cond)
            .group_by(Vulnerability.severity)
        ).all()
    )
    where = [*base, *sev_cond, *status_cond]
    total = db.scalar(select(func.count()).select_from(Vulnerability).where(*where)) or 0
    order = {
        "severity": (
            SEVERITY_RANK,
            Vulnerability.cvss_score.desc().nulls_last(),
            Vulnerability.finding_ref,
        ),
        "cvss": (
            Vulnerability.cvss_score.desc().nulls_last(),
            SEVERITY_RANK,
            Vulnerability.finding_ref,
        ),
        "updated": (Vulnerability.updated_at.desc(), Vulnerability.id),
        "ref": (
            func.length(Vulnerability.finding_ref),
            Vulnerability.finding_ref,
            Vulnerability.id,
        ),
        "first_seen": (Vulnerability.first_seen_at.desc(), Vulnerability.id),
        "title": (func.lower(Vulnerability.title), Vulnerability.id),
        "due": (
            Vulnerability.remediation_due_date.asc().nulls_last(),
            SEVERITY_RANK,
            Vulnerability.id,
        ),
    }.get(sort)
    if order is None:
        raise ValidationFailed("Unsupported sort.")
    rows = db.scalars(
        select(Vulnerability)
        .where(*where)
        .order_by(*order)
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    assets, owners = _refs(db, list(rows))
    dup_refs, merged = _dup_info(db, list(rows))
    return VulnerabilityPage(
        items=[
            VulnerabilitySummary(
                **_summary(v, names[v.assessment_id], assets, owners, dup_refs, merged)
            )
            for v in rows
        ],
        total=total,
        page=page,
        page_size=page_size,
        facets=Facets(
            status={s: status_counts.get(s, 0) for s in FindingStatus},
            severity={s: sev_counts.get(s, 0) for s in Severity},
        ),
    )


# ------------------------------------------------------------------ writes
def _apply_validated(
    db: Session, acc: AssessmentAccess, v: Vulnerability, values: dict[str, Any]
) -> None:
    # Only a new asset/owner is checked: an owner who has since left the
    # assessment must not block unrelated edits (reassign them explicitly).
    if values.get("asset_id") != v.asset_id:
        _check_asset(db, acc, values.get("asset_id"))
    if values.get("owner_id") != v.owner_id:
        _check_owner(db, acc, values.get("owner_id"))
    if values.get("cwe"):
        try:
            values["cwe"] = normalize_cwe(values["cwe"])
        except NormalizationError as exc:
            raise _err("cwe", exc.message) from exc
    values["references"] = _check_references(values.get("references") or [])
    sev, ver, score, vec = resolve_scoring(
        values.get("severity"),
        values.get("cvss_version"),
        values.get("cvss_score"),
        values.get("cvss_vector"),
    )
    values.update(severity=sev, cvss_version=ver, cvss_score=score, cvss_vector=vec)
    values["first_seen_at"] = _check_first_seen(values.get("first_seen_at"))
    due = values.get("remediation_due_date")
    if due is not None and due != v.remediation_due_date:
        if due < _EARLIEST_DUE or due > today_utc() + timedelta(days=_DUE_HORIZON_DAYS):
            raise _err(
                "remediation_due_date",
                "Choose a due date between 2000-01-01 and five years from today.",
            )


def _notify_owner(
    db: Session, p: Principal, acc: AssessmentAccess, v: Vulnerability, previous: uuid.UUID | None
) -> None:
    if v.owner_id and v.owner_id != previous:
        from app.services.notifications import notify

        notify(
            db,
            organization_id=acc.org.id,
            user_ids=[v.owner_id],
            kind=NotificationKind.FINDING_ASSIGNED,
            title=f"{p.user.full_name} assigned {v.finding_ref} “{v.title}” to you",
            entity_type="vulnerability",
            entity_id=v.id,
            assessment_id=v.assessment_id,
            actor=p.user,
        )


def create_vulnerability(
    db: Session, p: Principal, data: VulnerabilityCreate
) -> VulnerabilityDetail:
    acc = resolve_assessment(db, p, data.assessment_id)
    acc.require("write_findings", "You do not have permission to add findings to this assessment.")
    # Same lock as scanner imports, so manual and imported findings never race
    # for a VX number.
    # FOR NO KEY UPDATE: serialises the writers that take it, but doesn't block
    # the share lock an insert referencing this row takes (an audit entry),
    # which deadlocked with a change holding a finding row (Phase 8 review).
    db.execute(
        select(Assessment.id)
        .where(Assessment.id == acc.assessment.id)
        .with_for_update(key_share=True)
    )
    values = {f: getattr(data, f) for f in EDITABLE}
    v = Vulnerability(assessment_id=acc.assessment.id, source=FindingSource.MANUAL)
    _apply_validated(db, acc, v, values)
    now = datetime.now(UTC)
    first_seen = values.pop("first_seen_at") or now
    for k, val in values.items():
        setattr(v, k, val)
    v.first_seen_at = first_seen
    v.last_seen_at = first_seen
    v.status = FindingStatus(data.status)
    v.fingerprint = fingerprint_for(v)

    for _attempt in range(5):  # concurrent creates may race for the same VX number
        v.finding_ref = _next_ref(db, acc.assessment.id)
        try:
            with db.begin_nested():
                db.add(v)
                db.flush()
            break
        except IntegrityError:
            continue
    else:
        raise ConflictError("Could not allocate a finding ID. Try again.")

    audit.record(
        db,
        organization_id=acc.org.id,
        assessment_id=acc.assessment.id,
        actor=p.user,
        action="vulnerability.created",
        entity_type="vulnerability",
        entity_id=v.id,
        summary=f"Logged {v.finding_ref} “{v.title}” ({v.severity.value})",
        details={
            "severity": v.severity.value,
            "cvss_score": v.cvss_score,
            "status": v.status.value,
        },
        ip_address=p.ip,
    )
    _notify_owner(db, p, acc, v, None)
    db.flush()
    return _detail(db, v, acc)


def _fmt(val: Any) -> Any:
    if isinstance(val, datetime):
        return as_utc(val).isoformat()
    if isinstance(val, date):
        return val.isoformat()
    if isinstance(val, uuid.UUID):
        return str(val)
    return getattr(val, "value", val)


def update_vulnerability(
    db: Session, p: Principal, vuln_id: uuid.UUID, data: VulnerabilityUpdate
) -> VulnerabilityDetail:
    v, acc = resolve_vulnerability(db, p, vuln_id, lock=True)
    acc.require("write_findings", "You do not have permission to edit findings in this assessment.")
    fields = data.model_fields_set
    if "title" in fields and not data.title:
        raise _err("title", "Title is required.")
    values = {f: getattr(data, f) if f in fields else getattr(v, f) for f in EDITABLE}
    # A severity that followed its CVSS band keeps following it when the score
    # changes; an explicit override (different band) is left alone.
    scoring = {"cvss_score", "cvss_vector", "cvss_version"} & fields
    if scoring and "severity" not in fields and _severity_matches(v):
        values["severity"] = None
    # A new vector without a score means "use the vector's score".
    if "cvss_vector" in fields and "cvss_score" not in fields and data.cvss_vector:
        values["cvss_score"] = None
    if "cvss_vector" in fields and "cvss_version" not in fields:
        values["cvss_version"] = None if data.cvss_vector else values["cvss_version"]
    if "first_seen_at" not in fields:
        values["first_seen_at"] = None  # unchanged; skip validation
    _apply_validated(db, acc, v, values)
    if values["first_seen_at"] is None:
        values.pop("first_seen_at")
    elif as_utc(v.last_seen_at) < values["first_seen_at"]:
        v.last_seen_at = values["first_seen_at"]  # keep first_seen ≤ last_seen

    changes: dict[str, Any] = {}
    previous_owner = v.owner_id
    for k, new in values.items():
        old = getattr(v, k)
        if k == "first_seen_at":
            same = old is not None and as_utc(old) == new
        else:
            same = old == new
        if not same:
            changes[k] = (
                {"changed": True} if k in LONG_FIELDS else {"from": _fmt(old), "to": _fmt(new)}
            )
            setattr(v, k, new)
    if changes:
        v.fingerprint = fingerprint_for(v)
        audit.record(
            db,
            organization_id=acc.org.id,
            assessment_id=v.assessment_id,
            actor=p.user,
            action="vulnerability.updated",
            entity_type="vulnerability",
            entity_id=v.id,
            summary=f"Updated {v.finding_ref} ({', '.join(sorted(changes))})",
            details={"changes": changes},
            ip_address=p.ip,
        )
        _notify_owner(db, p, acc, v, previous_owner)
    db.flush()
    db.refresh(v)
    return _detail(db, v, acc)


def change_status(
    db: Session, p: Principal, vuln_id: uuid.UUID, data: StatusChange
) -> VulnerabilityDetail:
    # Locked: two concurrent decisions on one finding must not both apply
    # (e.g. two "accept risk" requests creating two active acceptances).
    v, acc = resolve_vulnerability(db, p, vuln_id, lock=True)
    acc.require("triage_findings", "You do not have permission to change finding status.")
    current, target = v.status, data.status
    if target == current:
        raise ConflictError(f"The finding is already {human(current)}.")
    if target not in STATUS_TRANSITIONS[current]:
        raise ConflictError(
            f"A finding cannot move from {human(current)} to {human(target)}.",
            details={"allowed": [s.value for s in STATUS_TRANSITIONS[current]]},
        )
    note = (data.note or "").strip() or None
    if target in NOTE_REQUIRED_STATUSES and (not note or len(note) < 10):
        raise _err(
            "note", "Explain this decision (at least 10 characters). It is kept in the audit trail."
        )
    if data.expires_on is not None and target != FindingStatus.ACCEPTED_RISK:
        raise _err("expires_on", "An expiry date only applies when accepting a risk.")
    from app.services.risk.acceptance import expiry_from

    expires_at = expiry_from(data.expires_on) if target == FindingStatus.ACCEPTED_RISK else None
    now = datetime.now(UTC)
    if current == FindingStatus.ACCEPTED_RISK:
        for ra in db.scalars(
            select(RiskAcceptance).where(
                RiskAcceptance.vulnerability_id == v.id, RiskAcceptance.revoked_at.is_(None)
            )
        ):
            ra.revoked_at = now
            ra.revoked_by_id = p.user.id
            ra.revoked_reason = "status_changed"
        db.flush()  # leave the one-active index before a new acceptance could enter it
    if target == FindingStatus.ACCEPTED_RISK:
        db.add(
            RiskAcceptance(
                assessment_id=v.assessment_id,
                vulnerability_id=v.id,
                justification=note,
                accepted_by_id=p.user.id,
                accepted_at=now,
                expires_at=expires_at,
            )
        )
    v.status = target
    audit.record(
        db,
        organization_id=acc.org.id,
        assessment_id=v.assessment_id,
        actor=p.user,
        action="vulnerability.status_changed",
        entity_type="vulnerability",
        entity_id=v.id,
        summary=f"{v.finding_ref}: {human(current)} → {human(target)}",
        details={
            "from": current.value,
            "to": target.value,
            "note": note,
            **({"expires_at": expires_at.isoformat()} if expires_at else {}),
        },
        ip_address=p.ip,
    )
    db.flush()
    db.refresh(v)
    return _detail(db, v, acc)


def delete_vulnerability(db: Session, p: Principal, vuln_id: uuid.UUID) -> None:
    v, acc = resolve_vulnerability(db, p, vuln_id, lock=True)
    acc.require("delete_findings", "Only leads and managers can delete findings.")
    # A node the graph builder drew and nobody worked on is derived data; it
    # goes with the finding. Nodes analysts worked on still block the delete.
    from app.services.attackgraph.graph import prune_derived_nodes

    prune_derived_nodes(db, vulnerability_ids=[v.id])
    blockers = {
        # Risk decisions are audit-grade records and report inclusions are part
        # of issued reports; both would be lost with the finding (FK cascade).
        "risk_acceptances": db.scalar(
            select(func.count()).where(RiskAcceptance.vulnerability_id == v.id)
        )
        or 0,
        "reports": db.scalar(select(func.count()).where(ReportFinding.vulnerability_id == v.id))
        or 0,
        "evidence": db.scalar(select(func.count()).where(Evidence.vulnerability_id == v.id)) or 0,
        "graph_nodes": db.scalar(
            select(func.count()).where(AttackGraphNode.vulnerability_id == v.id)
        )
        or 0,
        "duplicates": db.scalar(select(func.count()).where(Vulnerability.duplicate_of_id == v.id))
        or 0,
    }
    if any(blockers.values()):
        raise ConflictError(
            f"{v.finding_ref} has a risk decision on record or is referenced by evidence, "
            "reports, attack-graph nodes or duplicates. Mark it false positive or closed instead.",
            details=blockers,
        )
    audit.record(
        db,
        organization_id=acc.org.id,
        assessment_id=v.assessment_id,
        actor=p.user,
        action="vulnerability.deleted",
        entity_type="vulnerability",
        entity_id=v.id,
        summary=f"Deleted {v.finding_ref} “{v.title}”",
        details={
            "finding_ref": v.finding_ref,
            "title": v.title,
            "severity": v.severity.value,
            "status": v.status.value,
        },
        ip_address=p.ip,
    )
    # Comments belong to the finding (polymorphic rows, no foreign key).
    db.execute(
        sql_delete(Comment).where(Comment.entity_type == "vulnerability", Comment.entity_id == v.id)
    )
    db.delete(v)
    db.flush()
