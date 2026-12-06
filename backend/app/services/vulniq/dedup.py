"""Correlation and deduplication (Phase 5).

* **Suggestions** are computed on request from the assessment's findings
  (`similarity.py` explains the scoring). Nothing is merged automatically.
* **Merge** marks findings as duplicates of one kept finding. The duplicates
  keep every field, source and evidence item; reads aggregate them into the
  kept finding, and they leave lists, counts and the dashboard. The kept
  finding is not changed (its severity and official CVSS stay as they are).
* **Unmerge** reverses a merge exactly. It can also record "not a duplicate".
* **Not a duplicate** decisions stop a pair from being suggested; they can be
  withdrawn.
* **Correlation groups** are factual groupings of active findings by shared
  weakness, endpoint or asset. They do not claim the findings can be chained.

Every decision is audited on each finding involved, so it shows in the
finding's history (and counts as "worked on" for import undo).
"""

from __future__ import annotations

import threading
import time
import uuid
from collections import Counter, OrderedDict, defaultdict
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.errors import ConflictError, NotFoundError, RateLimitedError, ValidationFailed
from app.models import Asset, DuplicateDismissal, User, Vulnerability, VulnerabilitySource
from app.models.enums import ACTIVE_FINDING_STATUSES, SEVERITY_ORDER, FindingStatus, Severity
from app.schemas.dedup import (
    CorrelationGroup,
    CorrelationPage,
    DismissalOut,
    DismissalPage,
    FindingBrief,
    GroupFinding,
    ReasonOut,
    RelatedOut,
    SuggestionOut,
    SuggestionPage,
)
from app.schemas.vulnerability import Ref
from app.services import audit
from app.services.access import AssessmentAccess, Principal, resolve_assessment
from app.services.auth import as_utc
from app.services.vulniq.similarity import (
    SUGGEST_AT,
    CandidateResult,
    FindingFacts,
    PairScore,
    category_key,
    cwe_family,
    find_candidates,
    host_identity,
    match_path,
    ordered_pair,
    ref_num,
)

GROUP_FINDINGS_SHOWN = 20
RELATED_SHOWN = 10
MAX_MERGE = 50
MAX_LISTED = 2_000  # suggestions kept per assessment (the best ones; totals stay exact)
JUSTIFY_MIN = 10  # characters of reason needed to merge a more severe finding away
_SEV_RANK = {s: i for i, s in enumerate(SEVERITY_ORDER)}  # 0 = critical
_TRIAGE_MSG = "Only testers, reviewers, leads and managers can manage duplicates."

# A full comparison of a large assessment costs seconds of CPU. Each worker
# runs at most two at a time and keeps recent results for a few minutes,
# keyed by a version of the assessment's data, so paging and repeated views
# are cheap and readers can't pile up expensive work.
_ANALYSES = threading.BoundedSemaphore(2)
_ANALYSIS_WAIT_SECONDS = 20
_CACHE: OrderedDict[tuple, tuple[float, CandidateResult]] = OrderedDict()
_CACHE_LOCK = threading.Lock()
_CACHE_SIZE = 8
_CACHE_TTL_SECONDS = 300


def _human(status: FindingStatus) -> str:
    return status.value.replace("_", " ")


_ref_num = ref_num


# -------------------------------------------------------------------- loading
_FACT_COLUMNS = (
    Vulnerability.id,
    Vulnerability.finding_ref,
    Vulnerability.title,
    Vulnerability.category,
    Vulnerability.cwe,
    Vulnerability.asset_id,
    Vulnerability.endpoint,
    Vulnerability.http_method,
    Vulnerability.parameter,
    Vulnerability.fingerprint,
)


def _load_facts(
    db: Session, assessment_id: uuid.UUID
) -> tuple[list[FindingFacts], set[tuple[uuid.UUID, uuid.UUID]]]:
    """What matching needs, and only that: no descriptions or evidence."""
    hosts = {
        aid: host_identity(getattr(kind, "value", kind), name, url, ip)
        for aid, kind, name, url, ip in db.execute(
            select(Asset.id, Asset.asset_type, Asset.name, Asset.url, Asset.ip_address).where(
                Asset.assessment_id == assessment_id
            )
        )
    }
    facts = [
        FindingFacts.build(
            id=r.id,
            ref=r.finding_ref,
            title=r.title,
            category=r.category,
            cwe=r.cwe,
            asset_id=r.asset_id,
            host=hosts.get(r.asset_id) if r.asset_id else None,
            endpoint=r.endpoint,
            method=r.http_method,
            parameter=r.parameter,
            fingerprint=r.fingerprint,
        )
        for r in db.execute(
            select(*_FACT_COLUMNS).where(
                Vulnerability.assessment_id == assessment_id,
                Vulnerability.duplicate_of_id.is_(None),
            )
        )
    ]
    skip = {
        (a, b)
        for a, b in db.execute(
            select(DuplicateDismissal.finding_a_id, DuplicateDismissal.finding_b_id).where(
                DuplicateDismissal.assessment_id == assessment_id
            )
        )
    }
    return facts, skip


def _data_version(db: Session, assessment_id: uuid.UUID) -> tuple:
    """Changes whenever a finding, asset or decision of the assessment does."""
    v = db.execute(
        select(func.count(), func.max(Vulnerability.updated_at)).where(
            Vulnerability.assessment_id == assessment_id
        )
    ).one()
    a = db.execute(
        select(func.count(), func.max(Asset.updated_at)).where(Asset.assessment_id == assessment_id)
    ).one()
    d = db.execute(
        select(func.count(), func.max(DuplicateDismissal.created_at)).where(
            DuplicateDismissal.assessment_id == assessment_id
        )
    ).one()
    return (*v, *a, *d)


def _cached(key: tuple) -> CandidateResult | None:
    with _CACHE_LOCK:
        hit = _CACHE.get(key)
        if hit is None:
            return None
        if time.monotonic() - hit[0] > _CACHE_TTL_SECONDS:
            del _CACHE[key]
            return None
        _CACHE.move_to_end(key)
        return hit[1]


def _remember(key: tuple, result: CandidateResult) -> None:
    with _CACHE_LOCK:
        _CACHE[key] = (time.monotonic(), result)
        _CACHE.move_to_end(key)
        while len(_CACHE) > _CACHE_SIZE:
            _CACHE.popitem(last=False)


def _ranked(db: Session, assessment_id: uuid.UUID, min_score: int) -> CandidateResult:
    key = (assessment_id, min_score, _data_version(db, assessment_id))
    hit = _cached(key)
    if hit is not None:
        return hit
    if not _ANALYSES.acquire(timeout=_ANALYSIS_WAIT_SECONDS):
        raise RateLimitedError(
            "Duplicate analysis is busy. Try again in a few seconds.",
            headers={"Retry-After": "5"},
        )
    try:
        hit = _cached(key)  # finished by a concurrent request meanwhile
        if hit is not None:
            return hit
        facts, skip = _load_facts(db, assessment_id)
        result = find_candidates(facts, min_score=min_score, skip=skip, keep_top=MAX_LISTED)
        _remember(key, result)
        return result
    finally:
        _ANALYSES.release()


class _Rows:
    """Full data for the few findings shown on one page."""

    def __init__(self, db: Session, ids: set[uuid.UUID]) -> None:
        self.rows: dict[uuid.UUID, Vulnerability] = (
            {v.id: v for v in db.scalars(select(Vulnerability).where(Vulnerability.id.in_(ids)))}
            if ids
            else {}
        )
        asset_ids = {v.asset_id for v in self.rows.values() if v.asset_id}
        self.assets: dict[uuid.UUID, str] = (
            dict(db.execute(select(Asset.id, Asset.name).where(Asset.id.in_(asset_ids))).all())
            if asset_ids
            else {}
        )
        self.scanners: dict[uuid.UUID, set] = defaultdict(set)
        self.merged: Counter[uuid.UUID] = Counter()
        if ids:
            for vid, scanner in db.execute(
                select(VulnerabilitySource.vulnerability_id, VulnerabilitySource.scanner).where(
                    VulnerabilitySource.vulnerability_id.in_(ids)
                )
            ):
                self.scanners[vid].add(scanner)
            self.merged.update(
                dict(
                    db.execute(
                        select(Vulnerability.duplicate_of_id, func.count())
                        .where(Vulnerability.duplicate_of_id.in_(ids))
                        .group_by(Vulnerability.duplicate_of_id)
                    ).all()
                )
            )

    def _sources(self, v: Vulnerability) -> set:
        return self.scanners.get(v.id, set()) | {v.source}

    def brief(self, vid: uuid.UUID) -> FindingBrief:
        v = self.rows[vid]
        return FindingBrief(
            id=v.id,
            finding_ref=v.finding_ref,
            title=v.title,
            severity=v.severity,
            status=v.status,
            cvss_score=v.cvss_score,
            cvss_version=v.cvss_version,
            category=v.category,
            cwe=v.cwe,
            asset=Ref(id=v.asset_id, name=self.assets[v.asset_id])
            if v.asset_id in self.assets
            else None,
            endpoint=v.endpoint,
            http_method=v.http_method,
            parameter=v.parameter,
            source=v.source,
            scanners=sorted(self._sources(v), key=lambda s: s.value),
            first_seen_at=as_utc(v.first_seen_at),
            merged_duplicates=self.merged.get(v.id, 0),
        )

    # Which of two findings to keep: one that already has duplicates (it must
    # stay), then the more severe one (merging must not hide the worse rating),
    # then one already triaged, reported by more sources, scored, found first.
    def _keep_key(self, v: Vulnerability) -> tuple:
        return (
            -self.merged.get(v.id, 0),
            _SEV_RANK[v.severity],
            0 if v.status != FindingStatus.OPEN else 1,
            -len(self._sources(v)),
            0 if v.cvss_score is not None else 1,
            as_utc(v.first_seen_at),
            ref_num(v.finding_ref),
        )

    def suggestion(self, a: FindingFacts, b: FindingFacts, s: PairScore) -> SuggestionOut:
        va, vb = self.rows[a.id], self.rows[b.id]
        keep, other = sorted((va, vb), key=self._keep_key)
        if self.merged.get(keep.id, 0):
            why = f"{keep.finding_ref} already has merged duplicates"
        elif _SEV_RANK[keep.severity] < _SEV_RANK[other.severity]:
            why = f"{keep.finding_ref} is rated higher ({keep.severity.value})"
        elif keep.status != FindingStatus.OPEN and other.status == FindingStatus.OPEN:
            why = f"{keep.finding_ref} has already been triaged ({_human(keep.status)})"
        elif len(self._sources(keep)) > len(self._sources(other)):
            why = f"{keep.finding_ref} is reported by more sources"
        elif keep.cvss_score is not None and other.cvss_score is None:
            why = f"{keep.finding_ref} has a CVSS score"
        else:
            why = f"{keep.finding_ref} was found first"
        warnings: list[str] = []
        if va.severity != vb.severity:
            note = (
                f"Merging {other.finding_ref} away needs a reason, because it is rated higher."
                if _SEV_RANK[other.severity] < _SEV_RANK[keep.severity]
                else "Merging changes neither; adjust the kept finding if needed."
            )
            warnings.append(
                f"Severity differs ({keep.finding_ref}: {keep.severity.value}, "
                f"{other.finding_ref}: {other.severity.value}). {note}"
            )
        if (va.cvss_score, va.cvss_vector) != (vb.cvss_score, vb.cvss_vector) and (
            va.cvss_score is not None and vb.cvss_score is not None
        ):
            warnings.append(
                f"Official CVSS differs ({keep.finding_ref}: {keep.cvss_score}, "
                f"{other.finding_ref}: {other.cvss_score}). The kept finding's score stays."
            )
        active_a = va.status in ACTIVE_FINDING_STATUSES
        active_b = vb.status in ACTIVE_FINDING_STATUSES
        if active_a != active_b:
            act, res = (va, vb) if active_a else (vb, va)
            warnings.append(
                f"{act.finding_ref} is {_human(act.status)} but {res.finding_ref} is "
                f"{_human(res.status)}."
            )
        x, y = ordered_pair(a.id, b.id)
        return SuggestionOut(
            key=f"{x}:{y}",
            score=s.score,
            strength=s.strength,  # type: ignore[arg-type]
            reasons=[ReasonOut(code=r.code, label=r.label, points=r.points) for r in s.reasons],
            warnings=warnings,
            keep_id=keep.id,
            keep_reason=why,
            findings=[self.brief(keep.id), self.brief(other.id)],
        )


def _render(db: Session, pairs: list[tuple[FindingFacts, FindingFacts, PairScore]]) -> list:
    rows = _Rows(db, {f.id for a, b, _ in pairs for f in (a, b)})
    return [rows.suggestion(a, b, s) for a, b, s in pairs]


# ---------------------------------------------------------------- suggestions
def suggestions(
    db: Session,
    p: Principal,
    assessment_id: uuid.UUID,
    *,
    page: int = 1,
    page_size: int = 25,
    min_score: int = SUGGEST_AT,
    finding_id: uuid.UUID | None = None,
) -> SuggestionPage:
    acc = resolve_assessment(db, p, assessment_id)
    if finding_id is not None:
        target = db.execute(
            select(Vulnerability.id, Vulnerability.duplicate_of_id).where(
                Vulnerability.id == finding_id, Vulnerability.assessment_id == assessment_id
            )
        ).first()
        if target is None:
            raise NotFoundError("Finding not found.")
        if target.duplicate_of_id is not None:  # merged: its pairs belong to the kept finding
            result = CandidateResult([], 0, False)
        else:
            facts, skip = _load_facts(db, assessment_id)
            result = find_candidates(
                facts, min_score=min_score, focus=finding_id, skip=skip, keep_top=MAX_LISTED
            )
    else:
        result = _ranked(db, assessment_id, min_score)
    start = (page - 1) * page_size
    return SuggestionPage(
        items=_render(db, result.pairs[start : start + page_size]),
        total=result.total,
        listed=len(result.pairs),
        strong=result.strong,
        page=page,
        page_size=page_size,
        compared=result.compared,
        capped=result.capped,
        min_score=min_score,
        can_triage=acc.caps.triage_findings,
    )


# ---------------------------------------------------------------------- merge
def _lock(
    db: Session, ids: list[uuid.UUID], assessment_id: uuid.UUID
) -> dict[uuid.UUID, Vulnerability]:
    """Lock findings of one assessment in id order (no deadlocks between
    opposite merges). IDs from elsewhere are neither locked nor returned."""
    rows = db.scalars(
        select(Vulnerability)
        .where(Vulnerability.id.in_(sorted(set(ids))), Vulnerability.assessment_id == assessment_id)
        .order_by(Vulnerability.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).all()
    return {v.id: v for v in rows}


def _readable_finding(db: Session, p: Principal, vid: uuid.UUID) -> tuple[Vulnerability, Any]:
    v = db.get(Vulnerability, vid)
    if v is None:
        raise NotFoundError("Finding not found.")
    try:
        acc = resolve_assessment(db, p, v.assessment_id)
    except NotFoundError as exc:
        raise NotFoundError("Finding not found.") from exc
    return v, acc


def _record(
    db: Session,
    p: Principal,
    acc: AssessmentAccess,
    v: Vulnerability,
    action: str,
    summary: str,
    details: dict,
) -> None:
    audit.record(
        db,
        organization_id=acc.org.id,
        assessment_id=v.assessment_id,
        actor=p.user,
        action=action,
        entity_type="vulnerability",
        entity_id=v.id,
        summary=summary,
        details=details,
        ip_address=p.ip,
    )


def merge(
    db: Session,
    p: Principal,
    keep_id: uuid.UUID,
    duplicate_ids: list[uuid.UUID],
    note: str | None,
) -> Vulnerability:
    """Merge `duplicate_ids` into `keep_id`. All or nothing."""
    dup_ids = list(dict.fromkeys(duplicate_ids))
    if keep_id in dup_ids:
        raise ValidationFailed(
            "A finding can't be merged into itself.",
            details=[{"loc": ["body", "duplicate_ids"], "msg": "Remove the kept finding."}],
        )
    if len(dup_ids) > MAX_MERGE:
        raise ValidationFailed(f"Merge at most {MAX_MERGE} findings at a time.")
    keep, acc = _readable_finding(db, p, keep_id)
    acc.require("triage_findings", _TRIAGE_MSG)
    rows = _lock(db, [keep_id, *dup_ids], keep.assessment_id)
    keep = rows[keep_id]
    dups = [rows.get(d) for d in dup_ids]
    if any(d is None for d in dups):
        raise NotFoundError("One or more findings were not found in this assessment.")
    if keep.duplicate_of_id is not None:
        raise ConflictError(
            f"{keep.finding_ref} is itself merged into another finding. Merge into that "
            "finding instead, or unmerge it first.",
            details={"duplicate_of_id": str(keep.duplicate_of_id)},
        )
    with_children = dict(
        db.execute(
            select(Vulnerability.duplicate_of_id, func.count())
            .where(Vulnerability.duplicate_of_id.in_(dup_ids))
            .group_by(Vulnerability.duplicate_of_id)
        ).all()
    )
    for d in dups:
        assert d is not None
        if d.duplicate_of_id == keep.id:
            raise ConflictError(f"{d.finding_ref} is already merged into {keep.finding_ref}.")
        if d.duplicate_of_id is not None:
            raise ConflictError(f"{d.finding_ref} is already merged into another finding.")
        if with_children.get(d.id):
            raise ConflictError(
                f"{d.finding_ref} has {with_children[d.id]} merged duplicate(s) of its own. "
                f"Keep {d.finding_ref} instead, or unmerge its duplicates first."
            )
    # A merged duplicate leaves counts and the dashboard. Hiding a finding
    # rated worse than the kept one needs a stated reason.
    worse = [d for d in dups if d is not None and _SEV_RANK[d.severity] < _SEV_RANK[keep.severity]]
    if worse and len((note or "").strip()) < JUSTIFY_MIN:
        w = worse[0]
        raise ValidationFailed(
            f"{w.finding_ref} is rated {w.severity.value}, higher than {keep.finding_ref} "
            f"({keep.severity.value}). Merging takes it out of counts, so give a reason of at "
            f"least {JUSTIFY_MIN} characters, or keep {w.finding_ref} instead.",
            details=[
                {
                    "loc": ["body", "note"],
                    "msg": f"Give a reason of at least {JUSTIFY_MIN} characters.",
                }
            ],
        )
    now = datetime.now(UTC)
    for d in dups:
        assert d is not None
        d.duplicate_of_id = keep.id
        d.duplicate_marked_at = now
        d.duplicate_marked_by_id = p.user.id
        a, b = ordered_pair(keep.id, d.id)
        db.execute(
            delete(DuplicateDismissal).where(
                DuplicateDismissal.finding_a_id == a, DuplicateDismissal.finding_b_id == b
            )
        )
        details = {
            "kept": keep.finding_ref,
            "duplicate": d.finding_ref,
            "note": note,
            "severity": {"kept": keep.severity.value, "duplicate": d.severity.value},
        }
        _record(
            db,
            p,
            acc,
            d,
            "vulnerability.merged",
            f"{d.finding_ref} merged into {keep.finding_ref} as a duplicate",
            details,
        )
        _record(
            db,
            p,
            acc,
            keep,
            "vulnerability.duplicate_merged_in",
            f"{d.finding_ref} merged into {keep.finding_ref} as a duplicate",
            details,
        )
    db.flush()
    return keep


def unmerge(
    db: Session, p: Principal, duplicate_id: uuid.UUID, note: str | None, dismiss: bool
) -> Vulnerability:
    d, acc = _readable_finding(db, p, duplicate_id)
    acc.require("triage_findings", _TRIAGE_MSG)
    if d.duplicate_of_id is None:
        raise ConflictError(f"{d.finding_ref} is not merged into another finding.")
    rows = _lock(db, [d.id, d.duplicate_of_id], d.assessment_id)
    d = rows[duplicate_id]
    if d.duplicate_of_id is None:  # changed while we waited for the lock
        raise ConflictError(f"{d.finding_ref} is not merged into another finding.")
    keep = rows.get(d.duplicate_of_id) or db.get(Vulnerability, d.duplicate_of_id)
    assert keep is not None
    d.duplicate_of_id = None
    d.duplicate_marked_at = None
    d.duplicate_marked_by_id = None
    if dismiss:
        _add_dismissal(db, p, keep, d, note)
    details = {"kept": keep.finding_ref, "duplicate": d.finding_ref, "note": note}
    summary = f"{d.finding_ref} unmerged from {keep.finding_ref}" + (
        " and marked not a duplicate" if dismiss else ""
    )
    _record(db, p, acc, d, "vulnerability.unmerged", summary, details)
    _record(db, p, acc, keep, "vulnerability.duplicate_unmerged", summary, details)
    db.flush()
    return d


# --------------------------------------------------------- not-a-duplicate
def _add_dismissal(
    db: Session, p: Principal, x: Vulnerability, y: Vulnerability, note: str | None
) -> tuple[DuplicateDismissal, bool]:
    """The pair's decision, and whether this call created it."""
    a, b = ordered_pair(x.id, y.id)
    existing = db.scalar(
        select(DuplicateDismissal).where(
            DuplicateDismissal.finding_a_id == a, DuplicateDismissal.finding_b_id == b
        )
    )
    if existing:
        return existing, False
    row = DuplicateDismissal(
        assessment_id=x.assessment_id,
        finding_a_id=a,
        finding_b_id=b,
        note=note,
        dismissed_by_id=p.user.id,
    )
    try:
        with db.begin_nested():
            db.add(row)
            db.flush()
    except IntegrityError:  # recorded concurrently
        existing = db.scalar(
            select(DuplicateDismissal).where(
                DuplicateDismissal.finding_a_id == a, DuplicateDismissal.finding_b_id == b
            )
        )
        if existing is None:
            raise
        return existing, False
    return row, True


def dismiss(
    db: Session,
    p: Principal,
    assessment_id: uuid.UUID,
    finding_ids: list[uuid.UUID],
    note: str | None,
) -> DismissalOut:
    acc = resolve_assessment(db, p, assessment_id)
    acc.require("triage_findings", _TRIAGE_MSG)
    if len(set(finding_ids)) != 2:
        raise ValidationFailed(
            "Choose two different findings.",
            details=[{"loc": ["body", "finding_ids"], "msg": "Choose two different findings."}],
        )
    rows = db.scalars(
        select(Vulnerability).where(
            Vulnerability.id.in_(finding_ids), Vulnerability.assessment_id == assessment_id
        )
    ).all()
    if len(rows) != 2:
        raise NotFoundError("One or more findings were not found in this assessment.")
    x, y = rows
    if x.duplicate_of_id == y.id or y.duplicate_of_id == x.id:
        raise ConflictError("These findings are merged. Unmerge them instead.")
    row, created = _add_dismissal(db, p, x, y, note)
    if created:
        summary = f"{x.finding_ref} and {y.finding_ref} marked not duplicates"
        details = {"findings": [x.finding_ref, y.finding_ref], "note": note}
        for v in (x, y):
            _record(db, p, acc, v, "vulnerability.not_duplicate", summary, details)
    db.flush()
    return _dismissal_out(db, row)


def _briefs(db: Session, ids: set[uuid.UUID]) -> dict[uuid.UUID, FindingBrief]:
    rows = _Rows(db, ids)
    return {vid: rows.brief(vid) for vid in rows.rows}


def _dismissal_out(
    db: Session, row: DuplicateDismissal, briefs: dict | None = None, names: dict | None = None
) -> DismissalOut:
    briefs = briefs or _briefs(db, {row.finding_a_id, row.finding_b_id})
    if names is None:
        names = (
            dict(
                db.execute(
                    select(User.id, User.full_name).where(User.id == row.dismissed_by_id)
                ).all()
            )
            if row.dismissed_by_id
            else {}
        )
    return DismissalOut(
        id=row.id,
        assessment_id=row.assessment_id,
        findings=[briefs[row.finding_a_id], briefs[row.finding_b_id]],
        note=row.note,
        dismissed_by=names.get(row.dismissed_by_id) if row.dismissed_by_id else None,
        created_at=as_utc(row.created_at),
    )


def list_dismissals(
    db: Session, p: Principal, assessment_id: uuid.UUID, *, page: int, page_size: int
) -> DismissalPage:
    acc = resolve_assessment(db, p, assessment_id)
    base = DuplicateDismissal.assessment_id == assessment_id
    total = db.scalar(select(func.count()).select_from(DuplicateDismissal).where(base)) or 0
    rows = db.scalars(
        select(DuplicateDismissal)
        .where(base)
        .order_by(DuplicateDismissal.created_at.desc(), DuplicateDismissal.id)
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    ids = {r.finding_a_id for r in rows} | {r.finding_b_id for r in rows}
    briefs = _briefs(db, ids)
    user_ids = {r.dismissed_by_id for r in rows if r.dismissed_by_id}
    names = (
        dict(db.execute(select(User.id, User.full_name).where(User.id.in_(user_ids))).all())
        if user_ids
        else {}
    )
    return DismissalPage(
        items=[_dismissal_out(db, r, briefs, names) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
        can_triage=acc.caps.triage_findings,
    )


def restore_dismissal(db: Session, p: Principal, dismissal_id: uuid.UUID) -> None:
    found = db.get(DuplicateDismissal, dismissal_id)
    if found is None:
        raise NotFoundError("Decision not found.")
    try:
        acc = resolve_assessment(db, p, found.assessment_id)
    except NotFoundError as exc:
        raise NotFoundError("Decision not found.") from exc
    acc.require("triage_findings", _TRIAGE_MSG)
    # Lock it: of concurrent withdrawals, one deletes and writes history; the
    # others then find nothing.
    row = db.scalar(
        select(DuplicateDismissal)
        .where(DuplicateDismissal.id == dismissal_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if row is None:
        raise NotFoundError("Decision not found.")
    x = db.get(Vulnerability, row.finding_a_id)
    y = db.get(Vulnerability, row.finding_b_id)
    db.delete(row)
    if x and y:
        summary = f"{x.finding_ref} and {y.finding_ref} may be suggested as duplicates again"
        details = {"findings": [x.finding_ref, y.finding_ref]}
        for v in (x, y):
            _record(db, p, acc, v, "vulnerability.not_duplicate_withdrawn", summary, details)
    db.flush()


# ---------------------------------------------------------------- correlation
def _weakness_key(v: Vulnerability) -> str | None:
    if v.cwe:
        return v.cwe
    cat = category_key(v.category)
    return f"category:{cat}" if cat else None


def _group_finding(v: Vulnerability, assets: dict) -> GroupFinding:
    return GroupFinding(
        id=v.id,
        finding_ref=v.finding_ref,
        title=v.title,
        severity=v.severity,
        status=v.status,
        cwe=v.cwe,
        asset=Ref(id=v.asset_id, name=assets[v.asset_id]) if v.asset_id in assets else None,
        endpoint=v.endpoint,
        http_method=v.http_method,
        parameter=v.parameter,
    )


def _active(db: Session, assessment_id: uuid.UUID) -> tuple[list[Any], dict]:
    """Active, non-duplicate findings: only the columns grouping needs."""
    vulns = db.execute(
        select(
            Vulnerability.id,
            Vulnerability.finding_ref,
            Vulnerability.title,
            Vulnerability.severity,
            Vulnerability.status,
            Vulnerability.cwe,
            Vulnerability.category,
            Vulnerability.asset_id,
            Vulnerability.endpoint,
            Vulnerability.http_method,
            Vulnerability.parameter,
        ).where(
            Vulnerability.assessment_id == assessment_id,
            Vulnerability.duplicate_of_id.is_(None),
            Vulnerability.status.in_(ACTIVE_FINDING_STATUSES),
        )
    ).all()
    asset_ids = {v.asset_id for v in vulns if v.asset_id}
    assets = (
        dict(db.execute(select(Asset.id, Asset.name).where(Asset.id.in_(asset_ids))).all())
        if asset_ids
        else {}
    )
    return list(vulns), assets


def _by_severity(v: Vulnerability) -> tuple:
    return (_SEV_RANK[v.severity], _ref_num(v.finding_ref))


def correlations(
    db: Session,
    p: Principal,
    assessment_id: uuid.UUID,
    *,
    by: str,
    page: int,
    page_size: int,
) -> CorrelationPage:
    """Active, non-duplicate findings grouped by a shared attribute (groups of
    two or more), most severe first."""
    resolve_assessment(db, p, assessment_id)
    vulns, assets = _active(db, assessment_id)
    groups: dict[Any, list[Vulnerability]] = defaultdict(list)
    for v in vulns:
        if by == "weakness":
            key = _weakness_key(v)
        elif by == "endpoint":
            path = match_path(v.endpoint)
            key = (v.asset_id, path) if path else None
        else:
            key = v.asset_id
        if key is not None:
            groups[key].append(v)

    out: list[CorrelationGroup] = []
    for key, members in groups.items():
        if len(members) < 2:
            continue
        members.sort(key=_by_severity)
        counts = Counter(m.severity for m in members)
        first = members[0]
        cwe = first.cwe if by == "weakness" and first.cwe else None
        asset = (
            Ref(id=first.asset_id, name=assets[first.asset_id])
            if by != "weakness" and first.asset_id in assets
            else None
        )
        endpoint = first.endpoint if by == "endpoint" else None
        if by == "weakness":
            # Name the weakness, not one finding: CWE family, else the most
            # common category, else the most common title.
            named = Counter(m.category for m in members if m.category).most_common(1)
            name = (
                cwe_family(cwe)
                or (named[0][0] if named else None)
                or Counter(m.title for m in members).most_common(1)[0][0]
            )
            label = f"{cwe} · {name}" if cwe else name
            group_key = str(key)
        elif by == "endpoint":
            label = f"{asset.name if asset else 'No asset'} · {first.endpoint}"
            group_key = f"{key[0] or '-'}:{key[1]}"
        else:
            label = asset.name if asset else "No asset"
            group_key = str(key)
        out.append(
            CorrelationGroup(
                key=group_key,
                label=label,
                cwe=cwe,
                asset=asset,
                endpoint=endpoint,
                finding_count=len(members),
                asset_count=len({m.asset_id for m in members if m.asset_id}),
                endpoint_count=len(
                    {(m.asset_id, match_path(m.endpoint)) for m in members if m.endpoint}
                ),
                weakness_count=len({_weakness_key(m) or m.title.lower() for m in members}),
                max_severity=first.severity,
                severity_counts={s: counts.get(s, 0) for s in Severity},
                findings=[_group_finding(m, assets) for m in members[:GROUP_FINDINGS_SHOWN]],
            )
        )
    out.sort(key=lambda g: (_SEV_RANK[g.max_severity], -g.finding_count, g.label.lower()))
    start = (page - 1) * page_size
    return CorrelationPage(
        by=by,  # type: ignore[arg-type]
        items=out[start : start + page_size],
        total=len(out),
        page=page,
        page_size=page_size,
        findings_considered=len(vulns),
    )


def related(db: Session, p: Principal, vuln_id: uuid.UUID) -> RelatedOut:
    """What else in the assessment relates to one finding."""
    v, _acc = _readable_finding(db, p, vuln_id)
    focus = v if v.duplicate_of_id is None else db.get(Vulnerability, v.duplicate_of_id)
    assert focus is not None
    possible: list[SuggestionOut] = []
    if v.duplicate_of_id is None:
        facts, skip = _load_facts(db, v.assessment_id)
        result = find_candidates(facts, focus=v.id, skip=skip, keep_top=5)
        possible = _render(db, result.pairs)
    vulns, assets = _active(db, v.assessment_id)
    others = [o for o in vulns if o.id not in (v.id, focus.id)]
    path = match_path(focus.endpoint)
    same_endpoint = sorted(
        (
            o
            for o in others
            if path and o.asset_id == focus.asset_id and match_path(o.endpoint) == path
        ),
        key=_by_severity,
    )
    wk = _weakness_key(focus)
    same_weakness = sorted((o for o in others if wk and _weakness_key(o) == wk), key=_by_severity)
    return RelatedOut(
        possible_duplicates=possible,
        same_endpoint=[_group_finding(o, assets) for o in same_endpoint[:RELATED_SHOWN]],
        same_endpoint_total=len(same_endpoint),
        same_weakness=[_group_finding(o, assets) for o in same_weakness[:RELATED_SHOWN]],
        same_weakness_total=len(same_weakness),
    )
