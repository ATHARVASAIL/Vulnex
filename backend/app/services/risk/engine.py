"""Risk intelligence engine (Phase 8): gathers the inputs of every finding of
one assessment from the database in a handful of queries, scores them with the
pure model in `model.py`, and serves the results.

Nothing here writes to the official CVSS fields or to the severity. The only
writes are the analyst's risk context, the saved score snapshot
(`contextual_risk_score`, `risk_model_version`, `risk_calculated_at`) and risk
acceptances — each audited.
"""

from __future__ import annotations

import threading
import time
import uuid
from collections import OrderedDict
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import (
    Float,
    Row,
    Uuid,
    and_,
    bindparam,
    cast,
    column,
    func,
    or_,
    select,
    update,
    values,
)
from sqlalchemy.orm import Session

from app.core.errors import ConflictError, RateLimitedError
from app.models import (
    Asset,
    AttackGraphNode,
    AttackGraphRelationship,
    Evidence,
    FindingRiskContext,
    RelationshipEvidence,
    RiskAcceptance,
    User,
    Vulnerability,
)
from app.models.enums import VALIDATION_STRENGTH, FindingStatus
from app.schemas.risk import (
    AcceptanceHistory,
    AcceptanceOut,
    AcceptancePage,
    AcceptanceRow,
    BandOut,
    BucketOut,
    FactorOut,
    FindingRisk,
    OfficialCvss,
    PathFinding,
    PathRisk,
    PathRiskPage,
    RecalcOut,
    RenewIn,
    RiskContextIn,
    RiskContextOut,
    RiskPage,
    RiskRow,
    RiskSummary,
    StoredScore,
)
from app.services import audit
from app.services.access import Principal, resolve_assessment
from app.services.attackgraph.paths import GraphData, PathResult, find_paths, load_graphs
from app.services.cvss import severity_for_score
from app.services.risk import acceptance as acc_rules
from app.services.risk import model
from app.services.risk.model import MODEL_VERSION, RiskInput, RiskResult
from app.services.vulnerabilities import resolve_vulnerability

PATHS_LISTED = 50

# Assessment-wide views (summary, ranked list, path risk) are reused per worker
# until any input changes; at most two are computed at once per worker.
_CACHE: OrderedDict[tuple, tuple[float, Any]] = OrderedDict()
_CACHE_LOCK = threading.Lock()
_CACHE_SIZE = 4  # about 25 MB each for a 20,000-finding assessment
_CACHE_TTL_SECONDS = 300
_BUILDS = threading.BoundedSemaphore(2)
_BUILD_WAIT_SECONDS = 20


@dataclass
class Bulk:
    rows: dict[uuid.UUID, Row]
    results: dict[uuid.UUID, RiskResult]
    contexts: dict[uuid.UUID, Row]  # FindingRiskContext columns
    acceptances: dict[uuid.UUID, Row]  # active RiskAcceptance columns
    assets: dict[uuid.UUID, str]
    graph: GraphData
    paths: PathResult
    node_vuln: dict[uuid.UUID, uuid.UUID] = field(default_factory=dict)


def _aware(d: datetime | None) -> datetime | None:
    return d if d is None or d.tzinfo else d.replace(tzinfo=UTC)


def _gather(
    db: Session,
    aid: uuid.UUID,
    only: set[uuid.UUID] | None = None,
    *,
    paths_from: Bulk | None = None,
) -> Bulk:
    """`paths_from`: a cached view of the same data version, whose attack graph
    and potential paths are reused (the path search is the expensive part)."""
    V = Vulnerability
    cols = (
        V.id, V.finding_ref, V.title, V.status, V.severity, V.cvss_version, V.cvss_score,
        V.cvss_vector, V.asset_id, V.contextual_risk_score, V.risk_model_version,
        V.risk_calculated_at,
    )  # fmt: skip
    where = [V.assessment_id == aid, V.duplicate_of_id.is_(None)]
    if only is not None:
        where.append(V.id.in_(only))
    rows = {r.id: r for r in db.execute(select(*cols).where(*where)).all()}
    # Merged duplicates count towards the finding they were merged into.
    dup_q = select(V.id, V.duplicate_of_id).where(
        V.assessment_id == aid, V.duplicate_of_id.is_not(None)
    )
    if only is not None:
        dup_q = dup_q.where(V.duplicate_of_id.in_(only))
    dup_map = dict(db.execute(dup_q).all())
    family = set(rows) | set(dup_map)
    ev_q = (
        select(Evidence.vulnerability_id, func.count())
        .where(Evidence.assessment_id == aid, Evidence.vulnerability_id.is_not(None))
        .group_by(Evidence.vulnerability_id)
    )
    if only is not None:
        ev_q = ev_q.where(Evidence.vulnerability_id.in_(family))
    evidence: dict[uuid.UUID, int] = {}
    for vid, n in db.execute(ev_q).all():
        kept = dup_map.get(vid, vid)
        evidence[kept] = evidence.get(kept, 0) + n
    asset_ids = {r.asset_id for r in rows.values() if r.asset_id}
    assets = (
        {
            a.id: a
            for a in db.execute(
                select(Asset.id, Asset.name, Asset.business_criticality, Asset.exposure).where(
                    Asset.id.in_(asset_ids)
                )
            ).all()
        }
        if asset_ids
        else {}
    )
    # Columns, not ORM objects: a large assessment has thousands of each.
    C = FindingRiskContext
    ctx_q = select(
        C.vulnerability_id, C.data_sensitivity, C.exploit_maturity, C.business_impact,
        C.authentication, C.note, C.updated_by_id, C.updated_at,
    ).where(C.assessment_id == aid)  # fmt: skip
    if only is not None:
        ctx_q = ctx_q.where(C.vulnerability_id.in_(only))
    contexts = {c.vulnerability_id: c for c in db.execute(ctx_q).all()}
    A = RiskAcceptance
    acc_q = select(
        A.id, A.vulnerability_id, A.justification, A.accepted_by_id, A.accepted_at,
        A.expires_at, A.revoked_at, A.revoked_by_id, A.revoked_reason,
    ).where(A.assessment_id == aid, A.revoked_at.is_(None))  # fmt: skip
    if only is not None:
        acc_q = acc_q.where(A.vulnerability_id.in_(only))
    acceptances = {a.vulnerability_id: a for a in db.execute(acc_q).all()}

    if paths_from is not None:
        graph, paths, node_vuln = paths_from.graph, paths_from.paths, paths_from.node_vuln
    else:
        graph = load_graphs(db, [aid])[aid]
        paths = find_paths([graph])
        node_vuln = {}
        for nid, vid in db.execute(
            select(AttackGraphNode.id, AttackGraphNode.vulnerability_id).where(
                AttackGraphNode.assessment_id == aid,
                AttackGraphNode.vulnerability_id.is_not(None),
            )
        ).all():
            node_vuln[nid] = dup_map.get(vid, vid)  # duplicates count for their kept finding
    in_graph = set(node_vuln.values())
    on_paths: dict[uuid.UUID, list] = {}
    for path in paths.paths:
        seen = set()
        for nid in path.node_ids:
            vid = node_vuln.get(nid)
            if vid is not None and vid not in seen:
                seen.add(vid)
                on_paths.setdefault(vid, []).append(path.status)

    results: dict[uuid.UUID, RiskResult] = {}
    for vid, r in rows.items():
        ctx = contexts.get(vid)
        a = assets.get(r.asset_id) if r.asset_id else None
        st = on_paths.get(vid)
        results[vid] = model.score(
            RiskInput(
                status=r.status,
                severity=r.severity,
                cvss_version=r.cvss_version,
                cvss_score=r.cvss_score,
                cvss_vector=r.cvss_vector,
                has_asset=a is not None,
                criticality=a.business_criticality if a else None,
                exposure=a.exposure if a else None,
                evidence_count=evidence.get(vid, 0),
                exploit_maturity=ctx.exploit_maturity if ctx else None,
                data_sensitivity=ctx.data_sensitivity if ctx else None,
                business_impact=ctx.business_impact if ctx else None,
                authentication=ctx.authentication if ctx else None,
                path_status=max(st, key=lambda s: VALIDATION_STRENGTH[s]) if st else None,
                on_paths=len(st) if st else 0,
                in_graph=vid in in_graph,
            )
        )
    return Bulk(rows, results, contexts, acceptances, {k: v.name for k, v in assets.items()},
                graph, paths, node_vuln)  # fmt: skip


def _data_version(db: Session, aid: uuid.UUID) -> tuple:
    """Changes whenever any input of the score changes: findings (and their saved
    scores), assets, evidence, risk context, acceptances and the attack graph."""

    def agg(model, *cols):
        where = model.assessment_id == aid
        return [select(func.count()).select_from(model).where(where).scalar_subquery()] + [
            select(func.max(c)).where(where).scalar_subquery() for c in cols
        ]

    V, C, A = Vulnerability, FindingRiskContext, RiskAcceptance
    parts = [
        *agg(V, V.updated_at, V.risk_calculated_at),
        *agg(Asset, Asset.updated_at),
        *agg(Evidence, Evidence.updated_at),
        *agg(C, C.updated_at),
        *agg(A, A.accepted_at, A.revoked_at),
        *agg(AttackGraphNode, AttackGraphNode.updated_at),
        *agg(AttackGraphRelationship, AttackGraphRelationship.updated_at),
        *agg(RelationshipEvidence, RelationshipEvidence.linked_at),
    ]
    return tuple(db.execute(select(*parts)).one())


def _compact(bulk: Bulk) -> Bulk:
    """What the assessment-wide views need: no factor texts, no context rows."""
    return replace(
        bulk,
        results={k: replace(r, factors=[]) for k, r in bulk.results.items()},
        contexts={},
    )


def _view(db: Session, aid: uuid.UUID) -> Bulk:
    key = (aid, MODEL_VERSION, _data_version(db, aid))
    hit = _cached(key)
    if hit is not None:
        return hit
    if not _BUILDS.acquire(timeout=_BUILD_WAIT_SECONDS):
        raise RateLimitedError(
            "Risk calculation is busy. Try again in a few seconds.",
            headers={"Retry-After": "5"},
        )
    try:
        hit = _cached(key)  # finished by a concurrent request meanwhile
        if hit is not None:
            return hit
        bulk = _compact(_gather(db, aid))
        with _CACHE_LOCK:
            _CACHE[key] = (time.monotonic(), bulk)
            _CACHE.move_to_end(key)
            while len(_CACHE) > _CACHE_SIZE:
                _CACHE.popitem(last=False)
        return bulk
    finally:
        _BUILDS.release()


def _cached(key: tuple) -> Bulk | None:
    with _CACHE_LOCK:
        hit = _CACHE.get(key)
        if hit is None:
            return None
        if time.monotonic() - hit[0] > _CACHE_TTL_SECONDS:
            del _CACHE[key]
            return None
        _CACHE.move_to_end(key)
        return hit[1]


def clear_cache() -> None:
    with _CACHE_LOCK:
        _CACHE.clear()


def _stale(row: Row, res: RiskResult) -> bool:
    stored = row.contextual_risk_score
    if res.score is None:
        return stored is not None
    return (
        stored is None or abs(stored - res.score) > 0.05 or row.risk_model_version != MODEL_VERSION
    )


def _acceptance_state(a: Any, now: datetime) -> tuple[str | None, int | None]:
    if a is None:
        return None, None
    return acc_rules.state_of(_aware(a.expires_at), now)


# ------------------------------------------------------------------ finding
def _names(db: Session, ids: set[uuid.UUID | None]) -> dict[uuid.UUID, str]:
    ids = {i for i in ids if i}
    if not ids:
        return {}
    return dict(db.execute(select(User.id, User.full_name).where(User.id.in_(ids))).all())


def _acceptance_out(a: Any, names: dict, now: datetime) -> AcceptanceOut:
    ended = a.revoked_at is not None
    state, days = (None, None) if ended else acc_rules.state_of(_aware(a.expires_at), now)
    return AcceptanceOut(
        id=a.id,
        justification=a.justification,
        accepted_by=names.get(a.accepted_by_id),
        accepted_at=_aware(a.accepted_at),
        expires_at=_aware(a.expires_at),
        state=state,
        days_left=days,
        ended_at=_aware(a.revoked_at),
        ended_by=names.get(a.revoked_by_id),
        ended_reason=a.revoked_reason,
    )


def _finding_risk(db: Session, v: Vulnerability, acc: Any, bulk: Bulk | None = None) -> FindingRisk:
    bulk = bulk or _gather(db, v.assessment_id, {v.id})
    res = bulk.results.get(v.id)
    now = datetime.now(UTC)
    ctx = bulk.contexts.get(v.id)
    names = _names(db, {ctx.updated_by_id if ctx else None})
    if res is None:  # a merged duplicate: its risk is the kept finding's
        kept = db.get(Vulnerability, v.duplicate_of_id)
        res = RiskResult(
            live=False,
            score=None,
            band=None,
            note=f"Merged into {kept.finding_ref if kept else 'another finding'}: "
            "see that finding for the risk.",
        )
        row = None
    else:
        row = bulk.rows[v.id]
    a = bulk.acceptances.get(v.id)
    a_names = _names(db, {a.accepted_by_id} if a else set())
    return FindingRisk(
        finding_id=v.id,
        finding_ref=v.finding_ref,
        title=v.title,
        status=v.status,
        live=res.live,
        score=res.score,
        band=BandOut(code=res.band.code, label=res.band.label) if res.band else None,
        factors=[FactorOut(**asdict(f)) for f in res.factors],
        recorded=res.recorded,
        total=res.total,
        note=res.note,
        model_version=res.model_version,
        official=OfficialCvss(
            score=v.cvss_score,
            version=v.cvss_version,
            vector=v.cvss_vector,
            severity=v.severity,
            severity_matches_cvss=(
                v.cvss_score is None
                or severity_for_score(v.cvss_score, v.cvss_version) == v.severity
            ),
        ),
        stored=StoredScore(
            score=v.contextual_risk_score,
            model_version=v.risk_model_version,
            calculated_at=_aware(v.risk_calculated_at),
            stale=_stale(row, res) if row is not None else False,
        ),
        context=RiskContextOut(
            data_sensitivity=ctx.data_sensitivity if ctx else None,
            exploit_maturity=ctx.exploit_maturity if ctx else None,
            business_impact=ctx.business_impact if ctx else None,
            authentication=ctx.authentication if ctx else None,
            note=ctx.note if ctx else None,
            updated_by=names.get(ctx.updated_by_id) if ctx else None,
            updated_at=_aware(ctx.updated_at) if ctx else None,
        ),
        acceptance=_acceptance_out(a, a_names, now) if a else None,
        can_edit=acc.caps.triage_findings and v.duplicate_of_id is None,
    )


def finding_risk(db: Session, p: Principal, vuln_id: uuid.UUID) -> FindingRisk:
    v, acc = resolve_vulnerability(db, p, vuln_id)
    aid = v.assessment_id
    view = _cached((aid, MODEL_VERSION, _data_version(db, aid)))
    if view is not None:
        return _finding_risk(db, v, acc, _gather(db, aid, {v.id}, paths_from=view))
    # Not cached: the path search runs here, within the same per-worker limit.
    if not _BUILDS.acquire(timeout=_BUILD_WAIT_SECONDS):
        raise RateLimitedError(
            "Risk calculation is busy. Try again in a few seconds.",
            headers={"Retry-After": "5"},
        )
    try:
        bulk = _gather(db, aid, {v.id})
    finally:
        _BUILDS.release()
    return _finding_risk(db, v, acc, bulk)


_MSG = "You do not have permission to change risk settings."


def _fmt(x: Any) -> Any:
    return x.value if hasattr(x, "value") else x


_WRITE_CHUNK = 2000


def _write_scores(db: Session, rows: list[dict[str, Any]], now: datetime) -> None:
    """Saved score of each row (and the model and time). A snapshot is not an
    edit of the finding, so `updated_at` is left as it was. PostgreSQL gets
    batches of UPDATE … FROM (VALUES …); SQLite (development) row by row."""
    if not rows:
        return
    t = Vulnerability.__table__
    stamp = {"risk_model_version": MODEL_VERSION, "risk_calculated_at": now}
    if db.get_bind().dialect.name != "postgresql":
        db.execute(
            update(t)
            .where(t.c.id == bindparam("b_id"))
            .values(contextual_risk_score=bindparam("b_score"), updated_at=t.c.updated_at, **stamp),
            [{"b_id": r["id"], "b_score": r["score"]} for r in rows],
        )
        return
    for k in range(0, len(rows), _WRITE_CHUNK):
        chunk = rows[k : k + _WRITE_CHUNK]
        data = values(column("vid", Uuid), column("score", Float), name="risk_scores").data(
            [(r["id"], r["score"]) for r in chunk]
        )
        db.execute(
            update(t)
            .where(t.c.id == data.c.vid)
            # Cast: a batch of only NULL scores would otherwise be typed as text.
            .values(
                contextual_risk_score=cast(data.c.score, Float),
                updated_at=t.c.updated_at,
                **stamp,
            )
        )


def set_context(db: Session, p: Principal, vuln_id: uuid.UUID, body: RiskContextIn) -> FindingRisk:
    v, acc = resolve_vulnerability(db, p, vuln_id, lock=True)
    acc.require("triage_findings", _MSG)
    if v.duplicate_of_id is not None:
        raise ConflictError("This finding was merged into another one; set its risk there.")
    ctx = db.scalar(select(FindingRiskContext).where(FindingRiskContext.vulnerability_id == v.id))
    fields = ("data_sensitivity", "exploit_maturity", "business_impact", "authentication")
    new = {k: getattr(body, k) for k in fields}
    old = {k: getattr(ctx, k) if ctx else None for k in fields}
    if ctx is None:
        ctx = FindingRiskContext(assessment_id=v.assessment_id, vulnerability_id=v.id)
        db.add(ctx)
    changes = {k: {"from": _fmt(old[k]), "to": _fmt(new[k])} for k in fields if old[k] != new[k]}
    note = (body.note or "").strip() or None
    if note != ctx.note:
        changes["note"] = {"changed": True}
    for k, val in new.items():
        setattr(ctx, k, val)
    ctx.note = note
    ctx.updated_by_id = p.user.id
    ctx.updated_at = datetime.now(UTC)
    db.flush()
    if changes:
        audit.record(
            db,
            organization_id=acc.org.id,
            assessment_id=v.assessment_id,
            actor=p.user,
            action="risk.context_updated",
            entity_type="vulnerability",
            entity_id=v.id,
            summary=f"Updated the risk context of {v.finding_ref} ({', '.join(sorted(changes))})",
            details={"changes": changes},
            ip_address=p.ip,
        )
    # Refresh this finding's saved score so the list matches what was just recorded.
    bulk = _gather(db, v.assessment_id, {v.id})
    res = bulk.results[v.id]
    now = datetime.now(UTC)
    _write_scores(db, [{"id": v.id, "score": res.score}], now)
    db.flush()
    db.refresh(v)
    # Same inputs as the score just saved: reuse them (the path search is the
    # expensive part), with the saved score now matching.
    bulk.rows[v.id] = db.execute(
        select(
            Vulnerability.contextual_risk_score,
            Vulnerability.risk_model_version,
            Vulnerability.risk_calculated_at,
        ).where(Vulnerability.id == v.id)
    ).one()
    return _finding_risk(db, v, acc, bulk)


# --------------------------------------------------------------- assessment
def snapshot(db: Session, assessment_id: uuid.UUID, now: datetime) -> tuple[int, int, int]:
    """Save every finding's current score; returns (scored, not live, changed).

    Only scores that changed (or were saved by another model version) are
    written, so a recalculation locks as few finding rows as it can and a
    repeated one writes nothing. A saved score's time is when it was written."""
    bulk = _gather(db, assessment_id)
    changed = [
        {"id": vid, "score": res.score}
        for vid, res in bulk.results.items()
        if _stale(bulk.rows[vid], res)
    ]
    _write_scores(db, changed, now)
    scored = sum(1 for r in bulk.results.values() if r.live)
    return scored, len(bulk.results) - scored, len(changed)


def recalculate(db: Session, p: Principal, assessment_id: uuid.UUID) -> RecalcOut:
    from app.models import Assessment

    acc = resolve_assessment(db, p, assessment_id)
    acc.require("triage_findings", _MSG)
    # One recalculation at a time per assessment.
    # FOR NO KEY UPDATE: serialises the writers that take it, but doesn't block
    # the share lock an insert referencing this row takes (an audit entry),
    # which deadlocked with a change holding a finding row (Phase 8 review).
    db.execute(
        select(Assessment.id).where(Assessment.id == assessment_id).with_for_update(key_share=True)
    )
    now = datetime.now(UTC)
    scored, not_live, changed = snapshot(db, assessment_id, now)
    audit.record(
        db,
        organization_id=acc.org.id,
        assessment_id=assessment_id,
        actor=p.user,
        action="risk.recalculated",
        entity_type="assessment",
        entity_id=assessment_id,
        summary=f"Recalculated contextual risk for {scored} finding(s) ({changed} changed)",
        details={"model_version": MODEL_VERSION, "scored": scored, "changed": changed},
        ip_address=p.ip,
    )
    db.flush()
    return RecalcOut(
        model_version=MODEL_VERSION,
        scored=scored,
        not_live=not_live,
        changed=changed,
        calculated_at=now,
    )


def _acceptance_counts(db: Session, aid: uuid.UUID, now: datetime) -> dict[str, int]:
    A = RiskAcceptance
    soon = now + timedelta(days=acc_rules.EXPIRING_DAYS)
    base = and_(A.assessment_id == aid, A.revoked_at.is_(None))
    expired = func.count().filter(A.expires_at <= now)
    expiring = func.count().filter(and_(A.expires_at > now, A.expires_at <= soon))
    total = func.count()
    e, x, t = db.execute(select(expired, expiring, total).where(base)).one()
    return {"active": t - e - x, "expiring": x, "expired": e}


def summary(db: Session, p: Principal, assessment_id: uuid.UUID) -> RiskSummary:
    acc = resolve_assessment(db, p, assessment_id)
    bulk = _view(db, assessment_id)
    now = datetime.now(UTC)
    by_band = {b[1]: 0 for b in model.BANDS}
    buckets = [0] * 10
    unrecorded = {k: 0 for k in model.MAX_POINTS}
    stale = 0
    last: datetime | None = None
    scored = 0
    for vid, res in bulk.results.items():
        row = bulk.rows[vid]
        if _stale(row, res):
            stale += 1
        if row.risk_calculated_at and (last is None or _aware(row.risk_calculated_at) > last):
            last = _aware(row.risk_calculated_at)
        if not res.live:
            continue
        scored += 1
        by_band[res.band.code] += 1
        buckets[min(9, int(res.score // 10))] += 1
        for k in res.missing:
            unrecorded[k] += 1
    path_counts = {b[1]: 0 for b in model.BANDS}
    n_paths = 0
    for pr in _path_risks(bulk):
        n_paths += 1
        if pr.band:
            path_counts[pr.band.code] += 1
    return RiskSummary(
        model_version=MODEL_VERSION,
        findings=len(bulk.rows),
        scored=scored,
        not_live=len(bulk.rows) - scored,
        by_band=by_band,
        distribution=[
            BucketOut(label=f"{i * 10}–{i * 10 + 9 if i < 9 else 100}", count=n)
            for i, n in enumerate(buckets)
        ],
        unrecorded=unrecorded,
        stale=stale,
        last_calculated_at=last,
        acceptances=_acceptance_counts(db, assessment_id, now),
        paths={"total": n_paths, **path_counts},
        paths_capped=bulk.paths.capped,
        can_recalculate=acc.caps.triage_findings,
    )


_SORTS = {"score", "cvss", "ref"}


def ranked(
    db: Session,
    p: Principal,
    assessment_id: uuid.UUID,
    *,
    q: str | None = None,
    band: str | None = None,
    include_not_live: bool = False,
    sort: str = "score",
    page: int = 1,
    page_size: int = 25,
) -> RiskPage:
    resolve_assessment(db, p, assessment_id)
    bulk = _view(db, assessment_id)
    now = datetime.now(UTC)
    needle = (q or "").strip().lower()
    picked: list[uuid.UUID] = []
    for vid, res in bulk.results.items():
        r = bulk.rows[vid]
        if not res.live and not include_not_live:
            continue
        if band and (res.band is None or res.band.code != band):
            continue
        if needle and needle not in r.title.lower() and needle not in r.finding_ref.lower():
            continue
        picked.append(vid)

    def cvss(vid: uuid.UUID) -> float:
        c = bulk.rows[vid].cvss_score
        return -1.0 if c is None else c

    def risk_of(vid: uuid.UUID) -> float:
        sc = bulk.results[vid].score
        return -1.0 if sc is None else sc

    ref = {vid: bulk.rows[vid].finding_ref for vid in picked}
    if sort == "cvss":
        picked.sort(key=lambda x: (-cvss(x), ref[x]))
    elif sort == "ref":
        picked.sort(key=lambda x: ref[x])
    else:
        picked.sort(key=lambda x: (-risk_of(x), -cvss(x), ref[x]))
    start = (page - 1) * page_size
    items = []
    for vid in picked[start : start + page_size]:  # build only the page shown
        r, res = bulk.rows[vid], bulk.results[vid]
        state, _ = _acceptance_state(bulk.acceptances.get(vid), now)
        items.append(
            RiskRow(
                finding_id=vid,
                finding_ref=r.finding_ref,
                title=r.title,
                status=r.status,
                severity=r.severity,
                asset=bulk.assets.get(r.asset_id) if r.asset_id else None,
                official_cvss=r.cvss_score,
                cvss_version=r.cvss_version,
                score=res.score,
                band=BandOut(code=res.band.code, label=res.band.label) if res.band else None,
                recorded=res.recorded,
                stored_score=r.contextual_risk_score,
                acceptance_state=state,  # type: ignore[arg-type]
            )
        )
    return RiskPage(items=items, total=len(picked), page=page, page_size=page_size)


def _path_risks(bulk: Bulk) -> list[PathRisk]:
    out = []
    refs = {vid: r.finding_ref for vid, r in bulk.rows.items()}
    titles = {vid: r.title for vid, r in bulk.rows.items()}
    for path in bulk.paths.paths:
        vids = []
        for nid in path.node_ids:
            vid = bulk.node_vuln.get(nid)
            if vid in bulk.results and vid not in vids:
                vids.append(vid)
        scores = [bulk.results[v].score for v in vids if bulk.results[v].score is not None]
        pr = model.path_risk(scores, path.status)
        out.append(
            PathRisk(
                relationship_ids=path.relationship_ids,
                labels=[bulk.graph.nodes[n].label for n in path.node_ids if n in bulk.graph.nodes],
                status=path.status,
                hops=path.hops,
                score=pr[0] if pr else None,
                band=BandOut(code=pr[1].code, label=pr[1].label) if pr else None,
                weight=model.PATH_WEIGHT[path.status],
                findings=[
                    PathFinding(
                        finding_id=v,
                        finding_ref=refs[v],
                        title=titles[v],
                        score=bulk.results[v].score,
                    )
                    for v in vids
                ],
            )
        )
    out.sort(key=lambda x: (-(x.score if x.score is not None else -1), x.hops))
    return out


def path_risks(db: Session, p: Principal, assessment_id: uuid.UUID) -> PathRiskPage:
    resolve_assessment(db, p, assessment_id)
    bulk = _view(db, assessment_id)
    items = _path_risks(bulk)
    return PathRiskPage(
        items=items[:PATHS_LISTED],
        total=bulk.paths.total,
        capped=bulk.paths.capped,
        listed=min(PATHS_LISTED, len(items)),
    )


# -------------------------------------------------------------- acceptances
def list_acceptances(
    db: Session,
    p: Principal,
    assessment_id: uuid.UUID,
    *,
    state: str | None = None,
    page: int = 1,
    page_size: int = 25,
) -> AcceptancePage:
    resolve_assessment(db, p, assessment_id)
    A, V = RiskAcceptance, Vulnerability
    now = datetime.now(UTC)
    soon = now + timedelta(days=acc_rules.EXPIRING_DAYS)
    where = [A.assessment_id == assessment_id, A.revoked_at.is_(None)]
    if state == "expired":
        where.append(A.expires_at <= now)
    elif state == "expiring":
        where.append(and_(A.expires_at > now, A.expires_at <= soon))
    elif state == "active":
        where.append(or_(A.expires_at.is_(None), A.expires_at > soon))
    total = db.scalar(select(func.count()).select_from(A).where(*where)) or 0
    rows = db.execute(
        select(A, V.finding_ref, V.title, V.severity)
        .join(V, V.id == A.vulnerability_id)
        .where(*where)
        # Expired first, then the soonest to expire, then open-ended ones.
        .order_by(A.expires_at.is_(None), A.expires_at, A.accepted_at.desc(), A.id)
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    names = _names(db, {a.accepted_by_id for a, *_ in rows})
    items = []
    for a, ref, title, sev in rows:
        st, days = acc_rules.state_of(_aware(a.expires_at), now)
        items.append(
            AcceptanceRow(
                acceptance_id=a.id,
                finding_id=a.vulnerability_id,
                finding_ref=ref,
                title=title,
                severity=sev,
                justification=a.justification,
                accepted_by=names.get(a.accepted_by_id),
                accepted_at=_aware(a.accepted_at),
                expires_at=_aware(a.expires_at),
                state=st,  # type: ignore[arg-type]
                days_left=days,
            )
        )
    return AcceptancePage(
        items=items, total=total, page=page, page_size=page_size,
        counts=_acceptance_counts(db, assessment_id, now),
    )  # fmt: skip


HISTORY_LISTED = 100


def acceptance_history(db: Session, p: Principal, vuln_id: uuid.UUID) -> AcceptanceHistory:
    """The newest acceptances first; renewals add rows, so the list is capped."""
    v, _ = resolve_vulnerability(db, p, vuln_id)
    total = db.scalar(
        select(func.count())
        .select_from(RiskAcceptance)
        .where(RiskAcceptance.vulnerability_id == v.id)
    )
    rows = db.scalars(
        select(RiskAcceptance)
        .where(RiskAcceptance.vulnerability_id == v.id)
        .order_by(RiskAcceptance.accepted_at.desc(), RiskAcceptance.id)
        .limit(HISTORY_LISTED)
    ).all()
    names = _names(db, {x for a in rows for x in (a.accepted_by_id, a.revoked_by_id)})
    now = datetime.now(UTC)
    return AcceptanceHistory(items=[_acceptance_out(a, names, now) for a in rows], total=total or 0)


def renew_acceptance(db: Session, p: Principal, vuln_id: uuid.UUID, body: RenewIn) -> FindingRisk:
    """Review an acceptance: the old one ends ("renewed") and a new one starts with
    a new justification and expiry. Both stay on record."""
    v, acc = resolve_vulnerability(db, p, vuln_id, lock=True)
    acc.require("triage_findings", _MSG)
    current = db.scalar(
        select(RiskAcceptance).where(
            RiskAcceptance.vulnerability_id == v.id, RiskAcceptance.revoked_at.is_(None)
        )
    )
    if v.status != FindingStatus.ACCEPTED_RISK or current is None:
        raise ConflictError("Only a finding with an accepted risk can have its acceptance renewed.")
    expires = acc_rules.expiry_from(body.expires_on)
    now = datetime.now(UTC)
    current.revoked_at = now
    current.revoked_by_id = p.user.id
    current.revoked_reason = "renewed"
    db.flush()  # the old row must leave the unique index before the new one enters
    db.add(
        RiskAcceptance(
            assessment_id=v.assessment_id,
            vulnerability_id=v.id,
            justification=body.justification,
            accepted_by_id=p.user.id,
            accepted_at=now,
            expires_at=expires,
        )
    )
    audit.record(
        db,
        organization_id=acc.org.id,
        assessment_id=v.assessment_id,
        actor=p.user,
        action="risk.acceptance_renewed",
        entity_type="vulnerability",
        entity_id=v.id,
        summary=f"Renewed the risk acceptance of {v.finding_ref}",
        details={
            "note": body.justification,
            "expires_from": current.expires_at.isoformat() if current.expires_at else None,
            "expires_to": expires.isoformat() if expires else None,
        },
        ip_address=p.ip,
    )
    db.flush()
    db.refresh(v)
    return _finding_risk(db, v, acc)
