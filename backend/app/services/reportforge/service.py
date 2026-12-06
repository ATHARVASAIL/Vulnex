"""ReportForge: creating and editing reports (Phase 10).

Rules:
* A report belongs to one assessment and lists exactly the findings chosen for
  it (`report_findings`); nothing else is ever exported. Merged duplicates and
  false positives can't be chosen, and are flagged and left out if a finding
  becomes one after it was chosen.
* Every change takes the version it was based on and is refused (409) if the
  report changed since, so two people can't silently overwrite each other.
* A report never changes a finding: per-report wording lives in overrides.
* AI drafts are copied from validated analyses into the report, marked as AI
  drafts, and must be confirmed by a person before the report can be final.
* Evidence is chosen per report; restricted evidence only by people who may
  reveal it, and a report holding it can only be opened by them.
* Final reports are locked: reopening (leads, managers) is needed to change them.
"""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime

from pydantic import ValidationError as PydanticValidationError
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session

from app.core.errors import ConflictError, ForbiddenError, NotFoundError, ValidationFailed
from app.models import (
    AIAnalysis,
    Assessment,
    AssessmentMember,
    Asset,
    Evidence,
    Organization,
    Report,
    ReportArtifact,
    ReportEvidence,
    ReportFinding,
    User,
    Vulnerability,
)
from app.models.enums import (
    SEVERITY_ORDER,
    AIAnalysisStatus,
    FindingStatus,
    MemberRole,
    ReportStatus,
    ReportType,
)
from app.schemas.ai import AnalysisOutput
from app.schemas.common import Page
from app.schemas.report import (
    AIDraftIn,
    AIOption,
    CatalogOut,
    EvidenceChange,
    FindingOption,
    FindingsChange,
    OverrideIn,
    OverrideOut,
    ReportCreate,
    ReportDetail,
    ReportEvidenceOut,
    ReportFindingOut,
    ReportPatch,
    ReportPermissions,
    ReportSettings,
    ReportSummary,
    SectionOut,
    SectionSpecOut,
    StatusIn,
    TypeOut,
)
from app.services import audit
from app.services.access import AssessmentAccess, Principal, resolve_assessment
from app.services.reportforge.catalog import (
    EVIDENCE_PER_FINDING_DEFAULT,
    FINDING_FIELDS,
    IMAGES_EMBEDDED_MAX,
    MAX_EVIDENCE,
    MAX_FINDINGS,
    SECTION_BY_KEY,
    SECTIONS,
    TYPES,
)
from app.services.reportforge.content import (
    ai_draft_text,
    as_uuid,
    default_body,
    default_sections,
    default_settings,
    merge_sections,
    normalized,
    own_text,
    section_with_ai,
    unreviewed_ai,
)
from app.services.vulniq.redact import redact

EVIDENCE_LISTED = 25  # per finding in the editor (selected items always listed)
_SEV_RANK = {s: i for i, s in enumerate(SEVERITY_ORDER)}
_WRITE_MSG = "Only testers, leads and managers of this assessment can change its reports."


# ------------------------------------------------------------------ access
def _resolve(
    db: Session, p: Principal, report_id: uuid.UUID, *, lock: bool = False
) -> tuple[Report, AssessmentAccess]:
    q = select(Report).where(Report.id == report_id)
    if lock:
        q = q.with_for_update().execution_options(populate_existing=True)
    r = db.scalars(q).first()
    if r is None:
        raise NotFoundError("Report not found.")
    try:
        acc = resolve_assessment(db, p, r.assessment_id)
    except NotFoundError:
        raise NotFoundError("Report not found.") from None
    return r, acc


def _editable(
    db: Session, p: Principal, report_id: uuid.UUID, base_version: int
) -> tuple[Report, AssessmentAccess]:
    r, acc = _resolve(db, p, report_id, lock=True)
    acc.require("write_reports", _WRITE_MSG)
    if r.status == ReportStatus.FINAL:
        raise ConflictError("This report is final. Reopen it to make changes.")
    _check_version(db, r, base_version)
    return r, acc


def _check_version(db: Session, r: Report, base_version: int) -> None:
    if base_version != r.version:
        who = db.get(User, r.updated_by_id) if r.updated_by_id else None
        raise ConflictError(
            f"The report was changed{f' by {who.full_name}' if who else ''} since you opened it "
            f"(version {r.version}, yours {base_version}). Reload it and make your change again."
        )


def _bump(r: Report, p: Principal) -> None:
    r.version += 1
    r.updated_by_id = p.user.id
    r.updated_at = datetime.now(UTC)


def permissions(r: Report, acc: AssessmentAccess) -> ReportPermissions:
    c = acc.caps
    final = r.status == ReportStatus.FINAL
    return ReportPermissions(
        edit=c.write_reports and not final,
        finalize=c.finalize_reports and not final,
        reopen=c.reopen_reports and r.status != ReportStatus.DRAFT,
        delete=c.delete_reports and not final,
        export=c.export_reports,
        issue=c.issue_reports,
        restricted=c.reveal_evidence,
    )


def _audit(
    db, acc: AssessmentAccess, p: Principal, r: Report, action: str, summary: str, **details
):
    audit.record(
        db,
        organization_id=acc.org.id,
        assessment_id=r.assessment_id,
        actor=p.user,
        action=action,
        entity_type="report",
        entity_id=r.id,
        summary=summary,
        details=details or None,
        ip_address=p.ip,
    )


# --------------------------------------------------------------- catalogue
def _selects(t) -> str:
    statuses = ", ".join(
        s.value.replace("_", " ") for s in sorted(t.statuses, key=lambda s: s.value)
    )
    where = (
        "on " + ", ".join(sorted(a.value.replace("_", " ") for a in t.asset_types)) + " assets"
        if t.asset_types
        else "on any asset"
    )
    return f"Findings {where} with status {statuses} (merged duplicates and false positives never)."


def catalog() -> CatalogOut:
    return CatalogOut(
        types=[
            TypeOut(
                key=t.key,
                label=t.label,
                description=t.description,
                sections=[s.key for s in SECTIONS if s.key in t.sections],
                selects=_selects(t),
            )
            for t in TYPES.values()
        ],
        sections=[
            SectionSpecOut(
                key=s.key, title=s.title, kind=s.kind, help=s.help, ai_types=list(s.ai_types)
            )
            for s in SECTIONS
        ],
        finding_fields={k: v[0] for k, v in FINDING_FIELDS.items()},
        formats=["pdf", "docx", "xlsx"],  # type: ignore[list-item]
        limits={
            "findings": MAX_FINDINGS,
            "evidence": MAX_EVIDENCE,
            "images_embedded": IMAGES_EMBEDDED_MAX,
        },
    )


# ---------------------------------------------------------------- selection
def _blocked(v: Vulnerability) -> str | None:
    if v.duplicate_of_id is not None:
        return "merged into another finding; use the kept finding"
    if v.status == FindingStatus.FALSE_POSITIVE:
        return "marked as a false positive"
    return None


def _severity_order():
    return case({s.value: i for i, s in enumerate(SEVERITY_ORDER)}, value=Vulnerability.severity)


def _default_findings(db: Session, a: Assessment, rtype: ReportType) -> list[uuid.UUID]:
    spec = TYPES[rtype]
    q = select(Vulnerability.id).where(
        Vulnerability.assessment_id == a.id,
        Vulnerability.duplicate_of_id.is_(None),
        Vulnerability.status.in_(list(spec.statuses)),
    )
    if spec.asset_types:
        q = q.join(Asset, Asset.id == Vulnerability.asset_id).where(
            Asset.asset_type.in_(list(spec.asset_types))
        )
    q = q.order_by(
        _severity_order(), Vulnerability.cvss_score.desc().nulls_last(), Vulnerability.finding_ref
    ).limit(MAX_FINDINGS)
    return list(db.scalars(q))


def _families(db: Session, finding_ids: list[uuid.UUID]) -> dict[uuid.UUID, uuid.UUID]:
    """Finding or merged duplicate id -> the chosen finding it belongs to."""
    out = {fid: fid for fid in finding_ids}
    for dup, kept in db.execute(
        select(Vulnerability.id, Vulnerability.duplicate_of_id).where(
            Vulnerability.duplicate_of_id.in_(finding_ids or [uuid.UUID(int=0)])
        )
    ).all():
        out[dup] = kept
    return out


def _auto_evidence(db: Session, r: Report, finding_ids: list[uuid.UUID], per_finding: int) -> int:
    """Choose the newest unrestricted text and image evidence of each finding."""
    if not finding_ids:
        return 0
    fam = _families(db, finding_ids)
    rows = db.execute(
        select(Evidence.id, Evidence.vulnerability_id, Evidence.mime_type,
               Evidence.content_text.is_not(None))
        .where(
            Evidence.assessment_id == r.assessment_id,
            Evidence.vulnerability_id.in_(list(fam)),
            Evidence.restricted.is_(False),
        )
        .order_by(Evidence.created_at.desc(), Evidence.id)
    ).all()  # fmt: skip
    have = set(
        db.scalars(select(ReportEvidence.evidence_id).where(ReportEvidence.report_id == r.id))
    )
    count = db.scalar(select(func.count()).where(ReportEvidence.report_id == r.id)) or 0
    taken: dict[uuid.UUID, int] = {}
    added = 0
    for eid, vid, mime, has_text in rows:
        kept = fam[vid]
        kind = (
            "image"
            if (mime or "").startswith("image/")
            else ("pdf" if mime == "application/pdf" else "text")
        )
        if kind == "pdf" or (kind == "text" and not has_text) or eid in have:
            continue
        if taken.get(kept, 0) >= per_finding or count + added >= MAX_EVIDENCE:
            continue
        taken[kept] = taken.get(kept, 0) + 1
        db.add(ReportEvidence(assessment_id=r.assessment_id, report_id=r.id, evidence_id=eid,
                              position=count + added))  # fmt: skip
        added += 1
    return added


# ------------------------------------------------------------------- create
def build_report(
    db: Session,
    a: Assessment,
    org_name: str,
    report_type: ReportType,
    *,
    by_id: uuid.UUID | None,
    title: str | None = None,
    select_findings: bool = True,
    today: date | None = None,
) -> tuple[Report, int, int]:
    """A new draft with the type's defaults: sections, settings, and (unless
    `select_findings` is off) its findings and their evidence. Returns the report
    and how many findings and pieces of evidence were chosen. No rights checks:
    `create` (and the demo seed) do those."""
    spec = TYPES[report_type]
    settings = default_settings(a, org_name, today or datetime.now(UTC).date())
    r = Report(
        assessment_id=a.id,
        report_type=report_type,
        title=title or f"{spec.label} — {a.name}"[:300],
        status=ReportStatus.DRAFT,
        content={"settings": settings, "sections": default_sections(report_type, a, settings)},
        version=1,
        created_by_id=by_id,
        updated_by_id=by_id,
    )
    db.add(r)
    db.flush()
    chosen = _default_findings(db, a, report_type) if select_findings else []
    for i, fid in enumerate(chosen):
        db.add(ReportFinding(assessment_id=a.id, report_id=r.id, vulnerability_id=fid, position=i))
    db.flush()
    ev = _auto_evidence(db, r, chosen, EVIDENCE_PER_FINDING_DEFAULT)
    return r, len(chosen), ev


def create(db: Session, p: Principal, body: ReportCreate) -> Report:
    acc = resolve_assessment(db, p, body.assessment_id)
    acc.require("write_reports", _WRITE_MSG)
    r, findings, ev = build_report(
        db,
        acc.assessment,
        acc.org.name,
        body.report_type,
        by_id=p.user.id,
        title=body.title,
        select_findings=body.select_findings,
    )
    _audit(db, acc, p, r, "report.created", f"Report “{r.title}” created",
           report_type=r.report_type.value, findings=findings, evidence=ev)  # fmt: skip
    db.flush()
    return r


# --------------------------------------------------------------------- read
def _names(db: Session, ids) -> dict[uuid.UUID, str]:
    ids = {i for i in ids if i}
    if not ids:
        return {}
    return dict(db.execute(select(User.id, User.full_name).where(User.id.in_(ids))).all())


def _summaries(
    db: Session, reports: list[Report], names_a: dict[uuid.UUID, str]
) -> list[ReportSummary]:
    ids = [r.id for r in reports] or [uuid.UUID(int=0)]
    fcount = dict(
        db.execute(
            select(ReportFinding.report_id, func.count())
            .where(ReportFinding.report_id.in_(ids))
            .group_by(ReportFinding.report_id)
        ).all()
    )
    acount = dict(
        db.execute(
            select(ReportArtifact.report_id, func.count())
            .where(ReportArtifact.report_id.in_(ids))
            .group_by(ReportArtifact.report_id)
        ).all()
    )
    names = _names(
        db, [x for r in reports for x in (r.created_by_id, r.updated_by_id, r.finalized_by_id)]
    )
    return [
        ReportSummary(
            id=r.id,
            assessment_id=r.assessment_id,
            assessment_name=names_a.get(r.assessment_id, ""),
            report_type=r.report_type,
            type_label=TYPES[r.report_type].label,
            title=r.title,
            status=r.status,
            version=r.version,
            findings_count=fcount.get(r.id, 0),
            artifacts_count=acount.get(r.id, 0),
            created_at=_utc(r.created_at),
            created_by=names.get(r.created_by_id),  # type: ignore[arg-type]
            updated_at=_utc(r.updated_at),
            updated_by=names.get(r.updated_by_id),  # type: ignore[arg-type]
            finalized_at=_utc(r.finalized_at) if r.finalized_at else None,
            finalized_by=names.get(r.finalized_by_id),  # type: ignore[arg-type]
        )
        for r in reports
    ]


def _utc(d: datetime) -> datetime:
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def _like(q: str) -> str:
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def list_reports(
    db: Session,
    p: Principal,
    assessment_id: uuid.UUID,
    *,
    q: str | None,
    status: ReportStatus | None,
    report_type: ReportType | None,
    page: int,
    page_size: int,
) -> Page[ReportSummary]:
    acc = resolve_assessment(db, p, assessment_id)
    where = [Report.assessment_id == assessment_id]
    if q and q.strip():
        where.append(Report.title.ilike(_like(q.strip()), escape="\\"))
    if status:
        where.append(Report.status == status)
    if report_type:
        where.append(Report.report_type == report_type)
    total = db.scalar(select(func.count()).select_from(Report).where(*where)) or 0
    rows = list(
        db.scalars(
            select(Report)
            .where(*where)
            .order_by(Report.updated_at.desc(), Report.id)
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    return Page(
        items=_summaries(db, rows, {acc.assessment.id: acc.assessment.name}),
        total=total,
        page=page,
        page_size=page_size,
    )


def _settings_of(r: Report, a: Assessment, org_name: str) -> ReportSettings:
    stored, _ = normalized(r.content)
    base = default_settings(a, org_name, _utc(r.created_at).date())
    try:
        return ReportSettings.model_validate({**base, **stored})
    except ValueError:
        return ReportSettings.model_validate(base)


def detail(db: Session, p: Principal, report_id: uuid.UUID) -> ReportDetail:
    r, acc = _resolve(db, p, report_id)
    return detail_of(db, r, acc)


def detail_of(db: Session, r: Report, acc: AssessmentAccess) -> ReportDetail:
    a = acc.assessment
    settings = _settings_of(r, a, acc.org.name)
    _, sections = normalized(r.content)

    rf = list(
        db.scalars(
            select(ReportFinding)
            .where(ReportFinding.report_id == r.id)
            .order_by(ReportFinding.position, ReportFinding.id)
        )
    )
    fids = [x.vulnerability_id for x in rf]
    vulns = {
        v.id: v
        for v in db.scalars(
            select(Vulnerability).where(Vulnerability.id.in_(fids or [uuid.UUID(int=0)]))
        )
    }
    assets = dict(
        db.execute(
            select(Asset.id, Asset.name).where(
                Asset.id.in_(
                    {v.asset_id for v in vulns.values() if v.asset_id} or {uuid.UUID(int=0)}
                )
            )
        ).all()
    )
    fam = _families(db, fids)
    refs = dict(
        db.execute(
            select(Vulnerability.id, Vulnerability.finding_ref).where(
                Vulnerability.id.in_(list(fam) or [uuid.UUID(int=0)])
            )
        ).all()
    )
    chosen = set(
        db.scalars(select(ReportEvidence.evidence_id).where(ReportEvidence.report_id == r.id))
    )
    ev_rows = db.execute(
        select(Evidence.id, Evidence.vulnerability_id, Evidence.title, Evidence.evidence_type,
               Evidence.mime_type, Evidence.storage_key, Evidence.content_text.is_not(None),
               Evidence.restricted, Evidence.created_at)
        .where(Evidence.assessment_id == r.assessment_id,
               Evidence.vulnerability_id.in_(list(fam) or [uuid.UUID(int=0)]))
        .order_by(Evidence.created_at.desc(), Evidence.id)
    ).all()  # fmt: skip
    per: dict[uuid.UUID, list] = {}
    totals: dict[uuid.UUID, int] = {}
    contains_restricted = False
    for eid, vid, title, etype, mime, _key, _text, restricted, _created in ev_rows:
        kept = fam[vid]
        totals[kept] = totals.get(kept, 0) + 1
        selected = eid in chosen
        contains_restricted |= selected and restricted
        lst = per.setdefault(kept, [])
        if selected or sum(1 for x in lst if not x.selected) < EVIDENCE_LISTED:
            kind = (
                "image"
                if (mime or "").startswith("image/")
                else ("pdf" if mime == "application/pdf" else "text")
            )
            lst.append(
                ReportEvidenceOut(
                    id=eid,
                    title=title,
                    evidence_type=etype,
                    kind=kind,
                    restricted=restricted,
                    selected=selected,
                    via_finding_ref=refs.get(vid) if vid != kept else None,
                )
            )

    mask = not acc.caps.reveal_evidence  # observers see report text masked
    findings: list[ReportFindingOut] = []
    excluded: list[str] = []
    for x in rf:
        v = vulns.get(x.vulnerability_id)
        if v is None:
            continue
        why = _blocked(v)
        if why:
            excluded.append(f"{v.finding_ref} ({why})")
        findings.append(
            ReportFindingOut(
                id=v.id,
                finding_ref=v.finding_ref,
                title=v.title,
                severity=v.severity,
                status=v.status,
                cvss_score=v.cvss_score,
                asset_name=assets.get(v.asset_id) if v.asset_id else None,
                position=x.position,
                excluded=why,
                overrides={
                    k: OverrideOut(
                        text=(redact(o["text"], prose=True)[0] if mask else o["text"]),
                        source=o.get("source") or "analyst",
                        ai_analysis_id=as_uuid(o.get("ai_analysis_id")),
                        reviewed=bool(o.get("reviewed", o.get("source") != "ai")),
                    )
                    for k, o in (x.overrides or {}).items()
                    if k in FINDING_FIELDS and o.get("text")
                },
                evidence=per.get(v.id, []),
                evidence_total=totals.get(v.id, 0),
            )
        )

    unrev = unreviewed_ai(sections, [x.overrides or {} for x in rf])
    warnings: list[str] = []
    blockers: list[str] = []
    if excluded:
        warnings.append(
            "Left out when exported: "
            + "; ".join(excluded[:10])
            + (f" and {len(excluded) - 10} more" if len(excluded) > 10 else "")
            + ". Remove them from the report."
        )
        blockers.append("Remove the findings that are merged duplicates or false positives.")
    if unrev:
        warnings.append(f"{unrev} AI draft(s) still need a person to review them.")
        blockers.append("Review every AI draft (or replace it with your own text).")
    if contains_restricted:
        warnings.append(
            "This report includes restricted evidence (masked). Only people who may reveal "
            "evidence can open its files."
        )
    changed = False
    if r.status == ReportStatus.FINAL and (r.content or {}).get("final_fingerprint"):
        # Does the approved content still match the findings and evidence?
        from app.services.reportforge.document import build, drift_warning

        changed = bool(build(db, r, acc, generated_by=None, with_images=False).meta.get(
            "changed_since_final"
        ))  # fmt: skip
        if changed:
            warnings.append(drift_warning(r))
    sec_out = []
    st_json = settings.model_dump(mode="json")
    for s in sections:
        spec = SECTION_BY_KEY[s["key"]]
        body = own_text(s)
        if body and mask:  # as everywhere: people who can't reveal see text masked
            body = redact(body, prose=True)[0]
        sec_out.append(
            SectionOut(
                key=s["key"],
                title=s.get("title") or spec.title,
                default_title=spec.title,
                kind=spec.kind,
                help=spec.help,
                enabled=bool(s.get("enabled")),
                body=body,
                default_body=default_body(s["key"], r.report_type, a, st_json),
                source=s.get("source"),
                ai_analysis_id=as_uuid(s.get("ai_analysis_id")),
                ai_reviewed=s.get("ai_reviewed") if s.get("source") == "ai" else None,
                ai_types=list(spec.ai_types),
            )
        )
    live = db.scalar(
        select(func.count()).where(
            Vulnerability.assessment_id == a.id,
            Vulnerability.duplicate_of_id.is_(None),
            Vulnerability.status != FindingStatus.FALSE_POSITIVE,
        )
    )
    summary = _summaries(db, [r], {a.id: a.name})[0]
    return ReportDetail(
        **summary.model_dump(),
        settings=settings,
        sections=sec_out,
        findings=findings,
        permissions=permissions(r, acc),
        warnings=warnings,
        blockers=blockers if r.status != ReportStatus.FINAL else [],
        unreviewed_ai=unrev,
        contains_restricted=contains_restricted,
        assessment_findings=live or 0,
        changed_since_final=changed,
    )


# ------------------------------------------------------------------ editing
def update(db: Session, p: Principal, report_id: uuid.UUID, body: ReportPatch) -> Report:
    r, acc = _editable(db, p, report_id, body.base_version)
    settings, sections = normalized(r.content)
    changed: list[str] = []
    if body.title is not None and body.title != r.title:
        r.title = body.title
        changed.append("title")
    if body.settings is not None:
        new = body.settings.model_dump(mode="json")
        if new != settings:
            settings = new
            changed.append("settings")
    if body.sections is not None:
        a = acc.assessment
        defaults = {k: default_body(k, r.report_type, a, settings) for k in SECTION_BY_KEY}
        try:
            merged = merge_sections(sections, body.sections, defaults)
        except ValueError as exc:
            raise ValidationFailed(
                str(exc), details=[{"loc": ["body", "sections"], "msg": str(exc)}]
            ) from None
        diff = [m["key"] for m, o in zip(merged, sections, strict=False) if m != o] or (
            ["order"] if [m["key"] for m in merged] != [o["key"] for o in sections] else []
        )
        if diff:
            sections = merged
            changed.append("sections: " + ", ".join(sorted(set(diff))[:8]))
    if not changed:
        return r
    r.content = {"settings": settings, "sections": sections}
    _bump(r, p)
    _audit(db, acc, p, r, "report.updated", f"Report “{r.title}” edited ({'; '.join(changed)})")
    db.flush()
    return r


_TRANSITIONS = {
    (ReportStatus.DRAFT, ReportStatus.IN_REVIEW): "write_reports",
    (ReportStatus.IN_REVIEW, ReportStatus.DRAFT): "write_reports",
    (ReportStatus.DRAFT, ReportStatus.FINAL): "finalize_reports",
    (ReportStatus.IN_REVIEW, ReportStatus.FINAL): "finalize_reports",
    (ReportStatus.FINAL, ReportStatus.DRAFT): "reopen_reports",
}


def change_status(db: Session, p: Principal, report_id: uuid.UUID, body: StatusIn) -> Report:
    r, acc = _resolve(db, p, report_id, lock=True)
    _check_version(db, r, body.base_version)
    current, target = r.status, body.status
    right = _TRANSITIONS.get((current, target))
    if right is None:
        raise ConflictError(f"A report can't go from {current.value} to {target.value}.")
    acc.require(
        right,
        {
            "write_reports": _WRITE_MSG,
            "finalize_reports": "Only reviewers, leads and managers can make a report final.",
            "reopen_reports": "Only leads and managers can reopen a final report.",
        }[right],
    )
    if target == ReportStatus.FINAL:
        d = detail_of(db, r, acc)
        if d.blockers:
            raise ConflictError("The report can't be final yet: " + " ".join(d.blockers))
        from app.services.reportforge.document import build, fingerprint

        # What was approved: a later export compares against this and says when
        # the findings or evidence behind the report have changed since.
        approved = fingerprint(build(db, r, acc, generated_by=None, with_images=False))
        r.content = {**(r.content or {}), "final_fingerprint": approved}
        r.finalized_at = datetime.now(UTC)
        r.finalized_by_id = p.user.id
    elif current == ReportStatus.FINAL:
        if not body.note:
            raise ValidationFailed(
                "Say why the final report is reopened.",
                details=[
                    {
                        "loc": ["body", "note"],
                        "msg": "A reason is required to reopen a final report.",
                    }
                ],
            )
        r.finalized_at = None
        r.finalized_by_id = None
        r.content = {k: v for k, v in (r.content or {}).items() if k != "final_fingerprint"}
    r.status = target
    _bump(r, p)
    _audit(db, acc, p, r, "report.status_changed",
           f"Report “{r.title}”: {current.value} → {target.value}",
           **{"from": current.value, "to": target.value, "note": body.note})  # fmt: skip
    _notify_status(db, acc, p, r, target)
    db.flush()
    return r


def _notify_status(
    db: Session, acc: AssessmentAccess, p: Principal, r: Report, target: ReportStatus
) -> None:
    from app.models.enums import NotificationKind
    from app.services.notifications import notify

    if target == ReportStatus.IN_REVIEW:
        # The people who can approve it: the assessment's reviewers and leads.
        reviewers = db.scalars(
            select(AssessmentMember.user_id).where(
                AssessmentMember.assessment_id == r.assessment_id,
                AssessmentMember.role.in_((MemberRole.REVIEWER, MemberRole.LEAD)),
            )
        ).all()
        notify(
            db,
            organization_id=acc.org.id,
            user_ids=reviewers,
            kind=NotificationKind.REPORT_REVIEW,
            title=f"{p.user.full_name} sent the report “{r.title}” for review",
            entity_type="report",
            entity_id=r.id,
            assessment_id=r.assessment_id,
            actor=p.user,
        )
    elif target == ReportStatus.FINAL:
        notify(
            db,
            organization_id=acc.org.id,
            user_ids=[r.created_by_id],
            kind=NotificationKind.REPORT_APPROVED,
            title=f"{p.user.full_name} approved the report “{r.title}” as final",
            entity_type="report",
            entity_id=r.id,
            assessment_id=r.assessment_id,
            actor=p.user,
        )


def delete(db: Session, p: Principal, report_id: uuid.UUID) -> list[str]:
    r, acc = _resolve(db, p, report_id, lock=True)
    acc.require("delete_reports", "Only leads and managers can delete reports.")
    if r.status == ReportStatus.FINAL:
        raise ConflictError("A final report can't be deleted. Reopen it first.")
    keys = list(
        db.scalars(select(ReportArtifact.storage_key).where(ReportArtifact.report_id == r.id))
    )
    _audit(db, acc, p, r, "report.deleted", f"Report “{r.title}” deleted",
           artifacts=len(keys))  # fmt: skip
    db.delete(r)
    db.flush()
    return keys


def _vulns_in(db: Session, a_id: uuid.UUID, ids: list[uuid.UUID]) -> dict[uuid.UUID, Vulnerability]:
    return {
        v.id: v
        for v in db.scalars(
            select(Vulnerability).where(
                Vulnerability.id.in_(ids or [uuid.UUID(int=0)]), Vulnerability.assessment_id == a_id
            )
        )
    }


def change_findings(
    db: Session, p: Principal, report_id: uuid.UUID, body: FindingsChange
) -> Report:
    r, acc = _editable(db, p, report_id, body.base_version)
    rows = {
        x.vulnerability_id: x
        for x in db.scalars(select(ReportFinding).where(ReportFinding.report_id == r.id))
    }
    add = [i for i in dict.fromkeys(body.add) if i not in rows]
    remove = [i for i in dict.fromkeys(body.remove) if i in rows]
    vulns = _vulns_in(db, r.assessment_id, add)
    errors = []
    for i, fid in enumerate(add):
        v = vulns.get(fid)
        if v is None:
            errors.append({"loc": ["body", "add", i], "msg": "No such finding in this assessment."})
        elif why := _blocked(v):
            errors.append({"loc": ["body", "add", i], "msg": f"{v.finding_ref} is {why}."})
    if errors:
        raise ValidationFailed("Some findings can't be added.", details=errors)
    if len(rows) + len(add) - len(remove) > MAX_FINDINGS:
        raise ValidationFailed(
            f"A report holds at most {MAX_FINDINGS} findings.",
            details=[{"loc": ["body", "add"], "msg": f"At most {MAX_FINDINGS} findings."}],
        )
    for fid in remove:
        db.delete(rows.pop(fid))
    if remove:
        # Their evidence goes with them (and that of their merged duplicates).
        fam = _families(db, remove)
        ev_ids = list(
            db.scalars(
                select(Evidence.id).where(
                    Evidence.assessment_id == r.assessment_id,
                    Evidence.vulnerability_id.in_(list(fam)),
                )
            )
        )
        if ev_ids:
            for re_ in db.scalars(
                select(ReportEvidence).where(
                    ReportEvidence.report_id == r.id, ReportEvidence.evidence_id.in_(ev_ids)
                )
            ):
                db.delete(re_)
    nxt = max((x.position for x in rows.values()), default=-1) + 1
    for fid in sorted(add, key=lambda f: (_SEV_RANK[vulns[f].severity], vulns[f].finding_ref)):
        rows[fid] = ReportFinding(
            assessment_id=r.assessment_id, report_id=r.id, vulnerability_id=fid, position=nxt
        )
        db.add(rows[fid])
        nxt += 1
    if body.order is not None:
        if sorted(body.order) != sorted(rows):
            raise ValidationFailed(
                "The order must list every finding in the report once.",
                details=[
                    {"loc": ["body", "order"], "msg": "List every finding in the report once."}
                ],
            )
        for i, fid in enumerate(body.order):
            rows[fid].position = i
    if not (add or remove or body.order is not None):
        return r
    db.flush()
    ev = _auto_evidence(db, r, add, EVIDENCE_PER_FINDING_DEFAULT)
    _bump(r, p)
    _audit(db, acc, p, r, "report.findings_changed",
           f"Report “{r.title}”: {len(add)} finding(s) added, {len(remove)} removed"
           + (", reordered" if body.order is not None else ""),
           added=[vulns[f].finding_ref for f in add][:50], removed=len(remove),
           evidence_added=ev)  # fmt: skip
    db.flush()
    return r


def finding_options(
    db: Session, p: Principal, report_id: uuid.UUID, *, q: str | None, page: int, page_size: int
) -> Page[FindingOption]:
    r, _ = _resolve(db, p, report_id)
    in_report = set(
        db.scalars(select(ReportFinding.vulnerability_id).where(ReportFinding.report_id == r.id))
    )
    where = [Vulnerability.assessment_id == r.assessment_id]
    if q and q.strip():
        pat = _like(q.strip())
        where.append(
            or_(
                Vulnerability.title.ilike(pat, escape="\\"),
                Vulnerability.finding_ref.ilike(pat, escape="\\"),
                Vulnerability.endpoint.ilike(pat, escape="\\"),
            )
        )
    total = db.scalar(select(func.count()).select_from(Vulnerability).where(*where)) or 0
    rows = db.execute(
        select(Vulnerability, Asset.name)
        .outerjoin(Asset, Asset.id == Vulnerability.asset_id)
        .where(*where)
        .order_by(Vulnerability.duplicate_of_id.is_not(None), _severity_order(),
                  Vulnerability.finding_ref)
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()  # fmt: skip
    return Page(
        items=[
            FindingOption(
                id=v.id,
                finding_ref=v.finding_ref,
                title=v.title,
                severity=v.severity,
                status=v.status,
                asset_name=name,
                in_report=v.id in in_report,
                blocked=_blocked(v),
            )
            for v, name in rows
        ],
        total=total,
        page=page,
        page_size=page_size,
    )


def _report_finding(db: Session, r: Report, finding_id: uuid.UUID) -> ReportFinding:
    x = db.scalars(
        select(ReportFinding).where(
            ReportFinding.report_id == r.id, ReportFinding.vulnerability_id == finding_id
        )
    ).first()
    if x is None:
        raise NotFoundError("That finding isn't in this report.")
    return x


def set_override(
    db: Session,
    p: Principal,
    report_id: uuid.UUID,
    finding_id: uuid.UUID,
    field: str,
    body: OverrideIn,
) -> Report:
    r, acc = _editable(db, p, report_id, body.base_version)
    x = _report_finding(db, r, finding_id)
    current = dict(x.overrides or {})
    old = current.get(field) or {}
    text = (body.text or "").strip("\n")
    if body.text is not None and not text.strip():
        current.pop(field, None)  # back to the finding's own text
    elif body.text is not None and text != old.get("text"):
        keep_ai = old.get("source") == "ai"
        current[field] = {
            "text": text,
            "source": "ai" if keep_ai else "analyst",
            "ai_analysis_id": old.get("ai_analysis_id") if keep_ai else None,
            "reviewed": bool(body.reviewed) if keep_ai else True,
        }
    if field in current and body.reviewed is not None and current[field].get("source") == "ai":
        current[field] = {**current[field], "reviewed": body.reviewed}
    if current == (x.overrides or {}):
        return r
    x.overrides = current
    _bump(r, p)
    v = db.get(Vulnerability, finding_id)
    _audit(db, acc, p, r, "report.finding_wording_changed",
           f"Report “{r.title}”: {FINDING_FIELDS[field][0].lower()} of "
           f"{v.finding_ref if v else '?'}"
           + (" set" if field in current else " reset to the finding's"), field=field)  # fmt: skip
    db.flush()
    return r


def change_evidence(
    db: Session, p: Principal, report_id: uuid.UUID, finding_id: uuid.UUID, body: EvidenceChange
) -> Report:
    r, acc = _editable(db, p, report_id, body.base_version)
    _report_finding(db, r, finding_id)
    fam = _families(db, [finding_id])
    wanted = set(body.add) | set(body.remove)
    rows = {
        e.id: e
        for e in db.scalars(
            select(Evidence).where(
                Evidence.id.in_(wanted or {uuid.UUID(int=0)}),
                Evidence.assessment_id == r.assessment_id,
                Evidence.vulnerability_id.in_(list(fam)),
            )
        )
    }
    errors = []
    for i, eid in enumerate(body.add):
        e = rows.get(eid)
        if e is None:
            errors.append({"loc": ["body", "add", i], "msg": "Not evidence of this finding."})
        elif e.restricted and not acc.caps.reveal_evidence:
            errors.append(
                {
                    "loc": ["body", "add", i],
                    "msg": "Restricted evidence can only be added by people who may reveal it.",
                }
            )
    if errors:
        raise ValidationFailed("Some evidence can't be added.", details=errors)
    have = {
        x.evidence_id: x
        for x in db.scalars(select(ReportEvidence).where(ReportEvidence.report_id == r.id))
    }
    added = [e for e in dict.fromkeys(body.add) if e not in have]
    removed = [e for e in dict.fromkeys(body.remove) if e in have and e in rows]
    if len(have) + len(added) - len(removed) > MAX_EVIDENCE:
        raise ValidationFailed(
            f"A report holds at most {MAX_EVIDENCE} evidence items.",
            details=[{"loc": ["body", "add"], "msg": f"At most {MAX_EVIDENCE} evidence items."}],
        )
    for eid in removed:
        db.delete(have[eid])
    nxt = max((x.position for x in have.values()), default=-1) + 1
    for i, eid in enumerate(added):
        db.add(
            ReportEvidence(
                assessment_id=r.assessment_id, report_id=r.id, evidence_id=eid, position=nxt + i
            )
        )
    if not (added or removed):
        return r
    _bump(r, p)
    restricted = sum(1 for e in added if rows[e].restricted)
    _audit(db, acc, p, r, "report.evidence_changed",
           f"Report “{r.title}”: {len(added)} evidence item(s) added, {len(removed)} removed",
           added=[str(e) for e in added], removed=[str(e) for e in removed],
           restricted_added=restricted)  # fmt: skip
    db.flush()
    return r


# -------------------------------------------------------------- AI drafts
def _analysis(db: Session, r: Report, analysis_id: uuid.UUID) -> AIAnalysis:
    an = db.get(AIAnalysis, analysis_id)
    if an is None or an.assessment_id != r.assessment_id:
        raise NotFoundError("AI analysis not found in this assessment.")
    if an.status != AIAnalysisStatus.SUCCEEDED or not (an.output or {}).get("analysis"):
        raise ConflictError("Only analyses that passed validation can be used as drafts.")
    return an


def ai_options(
    db: Session,
    p: Principal,
    report_id: uuid.UUID,
    *,
    section: str | None,
    finding_id: uuid.UUID | None,
    field: str | None,
) -> list[AIOption]:
    r, _ = _resolve(db, p, report_id)
    if section:
        types = SECTION_BY_KEY[section].ai_types
    elif finding_id and field:
        types = FINDING_FIELDS[field][1]
    else:
        raise ValidationFailed("Say which section or finding field the draft is for.")
    if not types:
        return []
    rows = list(
        db.scalars(
            select(AIAnalysis)
            .where(
                AIAnalysis.assessment_id == r.assessment_id,
                AIAnalysis.status == AIAnalysisStatus.SUCCEEDED,
                AIAnalysis.analysis_type.in_(list(types)),
            )
            .order_by(AIAnalysis.created_at.desc())
            .limit(200)
        )
    )
    if finding_id:
        rows = [a for a in rows if str(finding_id) in {str(x) for x in (a.input_finding_ids or [])}]
    names = _names(db, [a.created_by_id for a in rows])
    out = []
    for a in rows[:30]:
        analysis = (a.output or {}).get("analysis") or {}
        out.append(
            AIOption(
                id=a.id,
                analysis_type=a.analysis_type,
                created_at=_utc(a.created_at),
                created_by=names.get(a.created_by_id),  # type: ignore[arg-type]
                summary=(analysis.get("summary") or "")[:300],
                finding_refs=list(((a.output or {}).get("refs") or {}).get("findings", {}))[:20],
            )
        )
    return out


def ai_draft(db: Session, p: Principal, report_id: uuid.UUID, body: AIDraftIn) -> Report:
    r, acc = _editable(db, p, report_id, body.base_version)
    an = _analysis(db, r, body.analysis_id)
    try:
        out = AnalysisOutput.model_validate((an.output or {}).get("analysis"))
    except (PydanticValidationError, TypeError) as exc:
        raise ConflictError(
            "That analysis can't be read any more. Run it again in AI Security Analyst."
        ) from exc
    ev_refs = ((an.output or {}).get("refs") or {}).get("evidence") or {}
    titles: dict[str, str] = {}
    if ev_refs:
        found = dict(
            db.execute(
                select(Evidence.id, Evidence.title).where(
                    Evidence.id.in_([as_uuid(v) for v in ev_refs.values() if as_uuid(v)])
                )
            ).all()
        )
        titles = {k: found.get(as_uuid(v), k) for k, v in ev_refs.items()}
    if body.section:
        spec = SECTION_BY_KEY[body.section]
        if an.analysis_type not in spec.ai_types:
            raise ValidationFailed(
                f"A {an.analysis_type.value.replace('_', ' ')} analysis can't draft "
                f"“{spec.title}”.",
                details=[
                    {
                        "loc": ["body", "analysis_id"],
                        "msg": "Wrong kind of analysis for this section.",
                    }
                ],
            )
        text = ai_draft_text(an.analysis_type, out, titles)
        settings, sections = normalized(r.content)
        sections = [
            section_with_ai(s, text, an.id) if s["key"] == body.section else s for s in sections
        ]
        r.content = {"settings": settings, "sections": sections}
        target = spec.title
    elif body.finding_id and body.field:
        x = _report_finding(db, r, body.finding_id)
        if an.analysis_type not in FINDING_FIELDS[body.field][1]:
            raise ValidationFailed(
                "That kind of analysis can't draft this field.",
                details=[
                    {
                        "loc": ["body", "analysis_id"],
                        "msg": "Wrong kind of analysis for this field.",
                    }
                ],
            )
        if str(body.finding_id) not in {str(i) for i in (an.input_finding_ids or [])}:
            raise ValidationFailed(
                "That analysis wasn't about this finding.",
                details=[
                    {
                        "loc": ["body", "analysis_id"],
                        "msg": "The analysis didn't cover this finding.",
                    }
                ],
            )
        v = db.get(Vulnerability, body.finding_id)
        several = len({str(i) for i in (an.input_finding_ids or [])}) > 1
        text = ai_draft_text(
            an.analysis_type,
            out,
            titles,
            finding_field=body.field,
            only_ref=v.finding_ref if (v and several) else None,
        )
        if not text.strip():
            raise ValidationFailed(
                f"That analysis covers several findings and says nothing specific about "
                f"{v.finding_ref if v else 'this finding'} for this field.",
                details=[
                    {"loc": ["body", "analysis_id"], "msg": "Nothing specific to this finding."}
                ],
            )
        x.overrides = {
            **(x.overrides or {}),
            body.field: {
                "text": text,
                "source": "ai",
                "ai_analysis_id": str(an.id),
                "reviewed": False,
            },
        }
        target = f"{FINDING_FIELDS[body.field][0].lower()} of {v.finding_ref if v else '?'}"
    else:
        raise ValidationFailed(
            "Say which section, or which finding and field, the draft is for.",
            details=[
                {"loc": ["body", "section"], "msg": "Give a section, or a finding and a field."}
            ],
        )
    _bump(r, p)
    _audit(db, acc, p, r, "report.ai_draft_inserted",
           f"Report “{r.title}”: AI draft inserted into {target}",
           analysis_id=str(an.id), analysis_type=an.analysis_type.value)  # fmt: skip
    db.flush()
    return r


def ensure_readable_files(r: Report, acc: AssessmentAccess, contains_restricted: bool) -> None:
    if contains_restricted and not acc.caps.reveal_evidence:
        raise ForbiddenError(
            "This report includes restricted evidence; only people who may reveal evidence "
            "can open it."
        )


def org_name(db: Session, org_id: uuid.UUID) -> str:
    return db.scalar(select(Organization.name).where(Organization.id == org_id)) or ""
