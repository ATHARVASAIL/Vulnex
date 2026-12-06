"""AI Security Analyst service (Phase 7).

Runs one analysis: checks rights, builds the grounded context, reuses an
identical recent analysis, enforces the cost controls, calls the provider
outside any database transaction, validates the answer and stores the
attempt — succeeded, rejected or failed — with its inputs and token usage.

Cost controls, in the order they apply:
1. Reuse: the same type, subject and data within `AI_REUSE_HOURS` returns
   the stored analysis instead of a new call (unless `force`).
2. Per-user rate limit (`AI_REQUESTS_PER_USER_PER_MINUTE`), counted from the
   database, so it holds across workers and servers.
3. Daily token budget per workspace (`AI_DAILY_TOKEN_BUDGET`). Before the
   call a `running` row reserves an estimate of its tokens (input estimate +
   the whole output limit); afterwards the actual usage replaces it. Steps 2
   and 3 run under a lock on the organization row, so concurrent requests
   see each other's reservations and can't overrun the budget together.
4. At most four calls at once per worker; others wait up to 30 s, then 429.
5. Per call: bounded context (`AI_MAX_INPUT_CHARS`) and output
   (`AI_MAX_OUTPUT_TOKENS`).

A `running` row left behind by a server that stopped mid-call is shown as
failed ("interrupted") once the call can no longer be in progress; its
reservation keeps counting, because the provider may have charged for it.
"""

from __future__ import annotations

import json
import math
import threading
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import String, cast, delete, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.errors import (
    AINotConfiguredError,
    ConflictError,
    NotFoundError,
    RateLimitedError,
    ValidationFailed,
)
from app.models import (
    AIAnalysis,
    Assessment,
    AttackGraphNode,
    AttackGraphRelationship,
    Evidence,
    Organization,
    User,
    Vulnerability,
)
from app.models.enums import (
    AIAnalysisStatus,
    AIAnalysisType,
    GraphNodeType,
    RelationshipOrigin,
    ValidationStatus,
    human,
)
from app.schemas.ai import (
    ANALYSIS_TOOL,
    AIPermissions,
    AIStatusOut,
    AITypeOut,
    AnalysisDetail,
    AnalysisOutput,
    AnalysisPage,
    AnalysisRequest,
    AnalysisSummary,
    EvidenceRefOut,
    FindingRefOut,
    SuggestionState,
)
from app.schemas.attack_graph import RelationshipDetail
from app.services import audit
from app.services.access import AssessmentAccess, Principal, resolve_assessment
from app.services.ai import context as ctx_builder
from app.services.ai.prompts import PROMPT_VERSION, SPECS
from app.services.ai.provider import FAILURE_MESSAGES, AIFailure, get_provider
from app.services.ai.validate import check
from app.services.auth import as_utc
from app.services.vulniq.redact import redact

CALL_SLOTS = threading.BoundedSemaphore(4)
CALL_WAIT_SECONDS = 30
RAW_KEPT = 20_000
_TOOL_CHARS = len(json.dumps(ANALYSIS_TOOL))
_RUN_MSG = "Only assessment leads, testers, reviewers and managers can run AI analyses."
_GRAPH_MSG = "Only assessment leads, testers and managers can change the attack graph."


def _stale_after() -> timedelta:
    """After this long a `running` row can't still be waiting for the provider."""
    s = get_settings()
    attempts = s.ai_max_retries + 1
    per_attempt = s.ai_timeout_seconds + 10  # timeout plus the SDK's retry back-off
    return timedelta(seconds=per_attempt * attempts + CALL_WAIT_SECONDS + 60)


def _is_stale(row: AIAnalysis, now: datetime | None = None) -> bool:
    return (
        row.status == AIAnalysisStatus.RUNNING
        and as_utc(row.created_at) < (now or datetime.now(UTC)) - _stale_after()
    )


def _expire_stale(db: Session, org_id: uuid.UUID, now: datetime) -> None:
    """Record left-over `running` rows as interrupted (their reservation stays)."""
    stale = db.scalars(
        select(AIAnalysis)
        .join(Assessment, Assessment.id == AIAnalysis.assessment_id)
        .where(
            Assessment.organization_id == org_id,
            AIAnalysis.status == AIAnalysisStatus.RUNNING,
            AIAnalysis.created_at < now - _stale_after(),
        )
    ).all()
    for row in stale:
        row.status = AIAnalysisStatus.FAILED
        row.failure_reason = AIFailure.INTERRUPTED.value


def _today() -> datetime:
    now = datetime.now(UTC)
    return now.replace(hour=0, minute=0, second=0, microsecond=0)


def used_today(db: Session, org_id: uuid.UUID) -> int:
    return int(
        db.scalar(
            select(func.coalesce(func.sum(AIAnalysis.input_tokens + AIAnalysis.output_tokens), 0))
            .join(Assessment, Assessment.id == AIAnalysis.assessment_id)
            .where(Assessment.organization_id == org_id, AIAnalysis.created_at >= _today())
        )
        or 0
    )


def _cost(input_tokens: int, output_tokens: int) -> float | None:
    s = get_settings()
    if s.ai_price_input_per_mtok is None or s.ai_price_output_per_mtok is None:
        return None
    return round(
        (input_tokens * s.ai_price_input_per_mtok + output_tokens * s.ai_price_output_per_mtok)
        / 1_000_000,
        4,
    )


def status(db: Session, p: Principal) -> AIStatusOut:
    s = get_settings()
    provider = get_provider()
    return AIStatusOut(
        configured=provider.is_configured,
        provider=provider.name,
        model=s.anthropic_model if provider.is_configured else None,
        max_output_tokens=s.ai_max_output_tokens,
        daily_token_budget=s.ai_daily_token_budget,
        used_today=used_today(db, p.org_id),
        reuse_hours=s.ai_reuse_hours,
        includes_evidence=s.ai_include_evidence,
        cost_estimates=_cost(0, 0) is not None,
        types=[
            AITypeOut(
                analysis_type=k,
                label=v.label,
                description=v.description,
                subject=v.subject,  # type: ignore[arg-type]
                min_findings=v.min_findings,
                max_findings=v.max_findings,
            )
            for k, v in SPECS.items()
        ],
    )


def _permissions(acc: AssessmentAccess) -> AIPermissions:
    return AIPermissions(run=acc.caps.run_ai, add_to_graph=acc.caps.edit_graph)


# ---------------------------------------------------------------------- run
def run(
    db: Session, p: Principal, assessment_id: uuid.UUID, body: AnalysisRequest
) -> tuple[AnalysisDetail, bool]:
    """Returns (analysis, created). `created` is False when an identical
    recent analysis was reused."""
    s = get_settings()
    acc = resolve_assessment(db, p, assessment_id)
    acc.require("run_ai", _RUN_MSG)
    provider = get_provider()
    if not provider.is_configured:
        raise AINotConfiguredError(FAILURE_MESSAGES[AIFailure.NOT_CONFIGURED])
    ctx = ctx_builder.build(
        db, acc.assessment, body.analysis_type, body.finding_ids, body.path_relationship_ids
    )
    if not body.force and s.ai_reuse_hours:
        previous = db.scalar(
            select(AIAnalysis)
            .where(
                AIAnalysis.assessment_id == assessment_id,
                AIAnalysis.analysis_type == body.analysis_type,
                AIAnalysis.context_sha256 == ctx.sha256,
                AIAnalysis.status == AIAnalysisStatus.SUCCEEDED,
                AIAnalysis.created_at >= datetime.now(UTC) - timedelta(hours=s.ai_reuse_hours),
            )
            .order_by(AIAnalysis.created_at.desc())
            .limit(1)
        )
        if previous is not None:
            return _detail(db, previous, acc, reused=True), False

    org_id = acc.org.id
    stored: dict[str, Any] = {
        "refs": {
            "findings": {k: str(v) for k, v in ctx.findings.items()},
            "evidence": {k: str(v) for k, v in ctx.evidence.items()},
        },
        "subject_label": ctx.subject_label,
        "omitted_findings": ctx.omitted_findings,
    }
    row = AIAnalysis(
        assessment_id=assessment_id,
        analysis_type=body.analysis_type,
        subject_type=ctx.subject_type,
        subject_id=ctx.subject_id,
        model=(provider.model or "unknown")[:100],
        prompt_version=PROMPT_VERSION,
        input_finding_ids=[str(v) for v in ctx.findings.values()],
        input_evidence_ids=[str(v) for v in ctx.evidence.values()],
        output=stored,
        status=AIAnalysisStatus.RUNNING,
        # The reservation: an input estimate plus the whole output limit.
        input_tokens=(len(ctx.system) + len(ctx.user) + _TOOL_CHARS) // 3,
        output_tokens=s.ai_max_output_tokens,
        context_sha256=ctx.sha256,
        created_by_id=p.user.id,
    )
    _reserve(db, row, org_id)
    row_id = row.id
    # Committing releases the organization lock: no transaction stays open
    # and no lock is held while the provider call runs.
    db.commit()

    if not CALL_SLOTS.acquire(timeout=CALL_WAIT_SECONDS):
        db.execute(delete(AIAnalysis).where(AIAnalysis.id == row_id))
        db.commit()  # nothing was sent: drop the reservation
        raise RateLimitedError(
            "The AI analyst is busy on this server. Try again in a minute.",
            headers={"Retry-After": "30"},
        )
    try:
        result = provider.complete(
            ctx.system, ctx.user, tool=ANALYSIS_TOOL, max_tokens=s.ai_max_output_tokens
        )
    except BaseException:
        _mark_failed(db, row_id)  # keeps the reservation: the call may have been charged
        raise
    finally:
        CALL_SLOTS.release()

    try:
        return _finish(db, p, row_id, body, ctx, stored, result, org_id), True
    except Exception:
        _mark_failed(db, row_id, result)
        raise


def _reserve(db: Session, row: AIAnalysis, org_id: uuid.UUID) -> None:
    """Checks the per-user rate limit and the daily budget, then inserts the
    `running` row. The organization row is locked first, so concurrent
    requests on any worker count each other's reservations."""
    s = get_settings()
    # FOR NO KEY UPDATE: serialises the writers that take it, but doesn't block
    # the share lock an insert referencing this row takes (an audit entry),
    # which deadlocked with a change holding a finding row (Phase 8 review).
    db.execute(
        select(Organization.id).where(Organization.id == org_id).with_for_update(key_share=True)
    )
    now = datetime.now(UTC)
    _expire_stale(db, org_id, now)
    limit = s.ai_requests_per_user_per_minute
    recent = sorted(
        as_utc(t)
        for t in db.scalars(
            select(AIAnalysis.created_at).where(
                AIAnalysis.created_by_id == row.created_by_id,
                AIAnalysis.created_at > now - timedelta(seconds=60),
            )
        )
    )
    if len(recent) >= limit:
        frees_at = recent[len(recent) - limit] + timedelta(seconds=60)
        raise RateLimitedError(
            f"At most {limit} AI analyses per minute. Try again shortly.",
            headers={"Retry-After": str(max(1, math.ceil((frees_at - now).total_seconds())))},
        )
    if s.ai_daily_token_budget:
        used = used_today(db, org_id)
        estimate = row.input_tokens + row.output_tokens
        if used + estimate > s.ai_daily_token_budget:
            raise RateLimitedError(
                f"The workspace's AI budget for today is used up ({used:,} of "
                f"{s.ai_daily_token_budget:,} tokens, including analyses in progress; this "
                f"analysis needs up to about {estimate:,}). It resets at 00:00 UTC.",
                headers={"Retry-After": "3600"},
            )
    row.created_at = now
    db.add(row)
    db.flush()


def _finish(
    db: Session,
    p: Principal,
    row_id: uuid.UUID,
    body: AnalysisRequest,
    ctx: Any,
    stored: dict[str, Any],
    result: Any,
    org_id: uuid.UUID,
) -> AnalysisDetail:
    """Validates the answer and replaces the reservation with the outcome."""
    row = db.get(AIAnalysis, row_id)
    if row is None:  # pragma: no cover - the assessment was deleted meanwhile
        raise NotFoundError("The assessment was deleted while the analysis ran.")
    stored = dict(stored)
    failure: str | None = None
    if result.ok:
        checked = check(result.data or {}, ctx, body.analysis_type)
        if checked.output is not None:
            state = AIAnalysisStatus.SUCCEEDED
            stored["analysis"] = checked.output.model_dump(mode="json")
            stored["masked"] = checked.masked
        else:
            state = AIAnalysisStatus.REJECTED
            stored["problems"] = [redact(x, prose=True)[0] for x in checked.problems]
            raw = json.dumps(result.data, ensure_ascii=False)[:RAW_KEPT]
            stored["raw"] = redact(raw, prose=True)[0]  # kept for audit, never shown as analysis
            failure = "rejected"
    else:
        state = AIAnalysisStatus.FAILED
        failure = (result.failure or AIFailure.EMPTY_RESPONSE).value
    row.status = state
    row.failure_reason = failure
    row.output = stored
    row.model = (result.model or row.model or "unknown")[:100]
    row.input_tokens = result.input_tokens
    row.output_tokens = result.output_tokens
    spec = SPECS[body.analysis_type]
    audit.record(
        db,
        organization_id=org_id,
        assessment_id=row.assessment_id,
        actor=p.user,
        action="ai.analysis_run",
        entity_type="ai_analysis",
        entity_id=row.id,
        summary=f"AI {spec.label.lower()} ({human(state)}): {ctx.subject_label}"[:500],
        details={
            "analysis_type": body.analysis_type.value,
            "status": state.value,
            "failure": failure,
            "model": row.model,
            "input_tokens": row.input_tokens,
            "output_tokens": row.output_tokens,
            "findings": list(ctx.findings)[:60],
        },
        ip_address=p.ip,
    )
    db.flush()
    acc = resolve_assessment(db, p, row.assessment_id)
    return _detail(db, row, acc)


def _mark_failed(db: Session, row_id: uuid.UUID, result: Any = None) -> None:
    """Best effort: record an internal failure instead of leaving `running`.
    Without a result the reservation stays (the call may have been charged)."""
    try:
        db.rollback()
        values: dict[str, Any] = {
            "status": AIAnalysisStatus.FAILED,
            "failure_reason": AIFailure.INTERNAL.value,
        }
        if result is not None:
            values.update(input_tokens=result.input_tokens, output_tokens=result.output_tokens)
        db.execute(update(AIAnalysis).where(AIAnalysis.id == row_id).values(**values))
        db.commit()
    except Exception:  # noqa: BLE001  # pragma: no cover - the original error is re-raised
        db.rollback()


# -------------------------------------------------------------------- reads
def _names(db: Session, ids: set[uuid.UUID | None]) -> dict[uuid.UUID, str]:
    ids = {i for i in ids if i}
    if not ids:
        return {}
    return dict(db.execute(select(User.id, User.full_name).where(User.id.in_(ids))).all())


def _summary(row: AIAnalysis, names: dict[uuid.UUID, str]) -> dict[str, Any]:
    out = row.output or {}
    return dict(
        id=row.id,
        assessment_id=row.assessment_id,
        analysis_type=row.analysis_type,
        label=SPECS[row.analysis_type].label,
        status=AIAnalysisStatus.FAILED if _is_stale(row) else row.status,
        subject_type=row.subject_type,
        subject_label=out.get("subject_label") or row.subject_type,
        finding_refs=list((out.get("refs") or {}).get("findings", {}))[:60],
        model=row.model,
        input_tokens=row.input_tokens,
        output_tokens=row.output_tokens,
        cost_estimate=_cost(row.input_tokens, row.output_tokens),
        created_by=names.get(row.created_by_id) if row.created_by_id else None,
        created_at=as_utc(row.created_at),
    )


def _failure_text(row: AIAnalysis) -> str | None:
    if _is_stale(row):
        return FAILURE_MESSAGES[AIFailure.INTERRUPTED]
    if row.status in (AIAnalysisStatus.SUCCEEDED, AIAnalysisStatus.RUNNING):
        return None
    if row.status == AIAnalysisStatus.REJECTED:
        return (
            "VULNEX rejected the AI's answer because it broke the analysis rules, so it is not "
            "shown. The reasons are listed."
        )
    try:
        return FAILURE_MESSAGES[AIFailure(row.failure_reason)]
    except ValueError:
        return row.failure_reason


def _detail(
    db: Session, row: AIAnalysis, acc: AssessmentAccess, *, reused: bool = False
) -> AnalysisDetail:
    out = row.output or {}
    refs = out.get("refs") or {}
    f_refs = {k: uuid.UUID(v) for k, v in (refs.get("findings") or {}).items()}
    e_refs = {k: uuid.UUID(v) for k, v in (refs.get("evidence") or {}).items()}
    vulns = {
        v.id: v
        for v in db.scalars(
            select(Vulnerability).where(
                Vulnerability.id.in_(list(f_refs.values()) or [uuid.UUID(int=0)])
            )
        )
    }
    findings = {}
    for ref, fid in f_refs.items():
        v = vulns.get(fid)
        findings[ref] = (
            FindingRefOut(
                id=fid, finding_ref=ref, title=v.title, severity=v.severity, status=v.status
            )
            if v is not None
            else FindingRefOut(id=fid, finding_ref=ref, exists=False)
        )
    ev_rows = {
        e.id: (e, ref)
        for e, ref in db.execute(
            select(Evidence, Vulnerability.finding_ref)
            .outerjoin(Vulnerability, Vulnerability.id == Evidence.vulnerability_id)
            .where(Evidence.id.in_(list(e_refs.values()) or [uuid.UUID(int=0)]))
        ).all()
    }
    evidence = {}
    for ref, eid in e_refs.items():
        hit = ev_rows.get(eid)
        evidence[ref] = (
            EvidenceRefOut(id=eid, title=hit[0].title, finding_ref=hit[1])
            if hit
            else EvidenceRefOut(id=eid, exists=False)
        )
    analysis = AnalysisOutput.model_validate(out["analysis"]) if out.get("analysis") else None
    names = _names(db, {row.created_by_id})
    return AnalysisDetail(
        **_summary(row, names),
        prompt_version=row.prompt_version,
        failure_reason=_failure_text(row),
        problems=list(out.get("problems") or []),
        masked=bool(out.get("masked")),
        output=analysis,
        findings=findings,
        evidence=evidence,
        suggestions=_suggestion_states(db, row, analysis, f_refs, vulns),
        permissions=_permissions(acc),
        reused=reused,
    )


def _suggestion_states(
    db: Session,
    row: AIAnalysis,
    analysis: AnalysisOutput | None,
    f_refs: dict[str, uuid.UUID],
    vulns: dict[uuid.UUID, Vulnerability],
) -> list[SuggestionState]:
    if analysis is None or not analysis.relationships:
        return []
    nodes = dict(
        db.execute(
            select(AttackGraphNode.vulnerability_id, AttackGraphNode.id).where(
                AttackGraphNode.assessment_id == row.assessment_id,
                AttackGraphNode.vulnerability_id.in_(list(f_refs.values())),
            )
        ).all()
    )
    states = []
    for i, rel in enumerate(analysis.relationships):
        src, tgt = f_refs.get(rel.source_ref), f_refs.get(rel.target_ref)
        blocked = None
        for ref, fid in ((rel.source_ref, src), (rel.target_ref, tgt)):
            v = vulns.get(fid) if fid else None
            if v is None:
                blocked = f"{ref} no longer exists."
            elif v.duplicate_of_id is not None:
                blocked = f"{ref} has been merged into another finding."
        existing = None
        if src in nodes and tgt in nodes:
            existing = db.scalar(
                select(AttackGraphRelationship.id).where(
                    AttackGraphRelationship.source_node_id == nodes[src],
                    AttackGraphRelationship.target_node_id == nodes[tgt],
                    AttackGraphRelationship.relationship_type == rel.relationship_type,
                )
            )
        states.append(SuggestionState(index=i, relationship_id=existing, blocked=blocked))
    return states


def _access_for(db: Session, p: Principal, analysis_id: uuid.UUID) -> tuple[AIAnalysis, Any]:
    row = db.get(AIAnalysis, analysis_id)
    if row is None:
        raise NotFoundError("Analysis not found.")
    try:
        acc = resolve_assessment(db, p, row.assessment_id)
    except NotFoundError as exc:
        raise NotFoundError("Analysis not found.") from exc
    return row, acc


def detail(db: Session, p: Principal, analysis_id: uuid.UUID) -> AnalysisDetail:
    row, acc = _access_for(db, p, analysis_id)
    return _detail(db, row, acc)


def list_analyses(
    db: Session,
    p: Principal,
    assessment_id: uuid.UUID,
    *,
    analysis_type: AIAnalysisType | None = None,
    finding_id: uuid.UUID | None = None,
    page: int = 1,
    page_size: int = 25,
) -> AnalysisPage:
    acc = resolve_assessment(db, p, assessment_id)
    where = [AIAnalysis.assessment_id == assessment_id]
    if analysis_type is not None:
        where.append(AIAnalysis.analysis_type == analysis_type)
    if finding_id is not None:
        # The ids are stored as a JSON list of strings; a UUID's text can't
        # match anything else, so a text search is exact (and portable).
        where.append(cast(AIAnalysis.input_finding_ids, String).like(f"%{finding_id}%"))
    total = db.scalar(select(func.count()).select_from(AIAnalysis).where(*where)) or 0
    rows = db.scalars(
        select(AIAnalysis)
        .where(*where)
        .order_by(AIAnalysis.created_at.desc(), AIAnalysis.id)
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    names = _names(db, {r.created_by_id for r in rows})
    return AnalysisPage(
        items=[AnalysisSummary(**_summary(r, names)) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
        permissions=_permissions(acc),
    )


# --------------------------------------------------------- graph suggestions
def add_suggestion(
    db: Session, p: Principal, analysis_id: uuid.UUID, index: int
) -> RelationshipDetail:
    """Put one of the analysis' relationship suggestions into the attack graph
    as an AI-suggested relationship (origin AI, linked to this analysis). The
    Phase 6 rules then apply: it can be validated only with an analyst's reason."""
    from app.services.attackgraph import graph as graph_svc

    row, acc = _access_for(db, p, analysis_id)
    acc.require("edit_graph", _GRAPH_MSG)
    if row.status != AIAnalysisStatus.SUCCEEDED or not (row.output or {}).get("analysis"):
        raise ConflictError("Only a succeeded analysis has suggestions to add.")
    analysis = AnalysisOutput.model_validate(row.output["analysis"])
    if index >= len(analysis.relationships):
        raise ValidationFailed(
            "This analysis has no such suggestion.",
            details=[{"loc": ["body", "index"], "msg": "No such suggestion."}],
        )
    rel = analysis.relationships[index]
    refs = (row.output.get("refs") or {}).get("findings") or {}
    aid = row.assessment_id
    # Serialise with builds and imports, which also create nodes.
    # FOR NO KEY UPDATE: serialises the writers that take it, but doesn't block
    # the share lock an insert referencing this row takes (an audit entry),
    # which deadlocked with a change holding a finding row (Phase 8 review).
    db.execute(select(Assessment.id).where(Assessment.id == aid).with_for_update(key_share=True))
    ends = []
    for ref in (rel.source_ref, rel.target_ref):
        fid = refs.get(ref)
        v = db.get(Vulnerability, uuid.UUID(fid)) if fid else None
        if v is None or v.assessment_id != aid:
            raise ConflictError(f"{ref} no longer exists, so this suggestion can't be added.")
        if v.duplicate_of_id is not None:
            raise ConflictError(
                f"{ref} has been merged into another finding; add the relationship by hand."
            )
        ends.append(v)
    nodes = []
    for v in ends:
        node = db.scalar(select(AttackGraphNode).where(AttackGraphNode.vulnerability_id == v.id))
        if node is None:
            count = db.scalar(select(func.count()).where(AttackGraphNode.assessment_id == aid))
            if (count or 0) >= graph_svc.MAX_NODES:
                raise ConflictError(f"An attack graph holds at most {graph_svc.MAX_NODES} nodes.")
            node = AttackGraphNode(
                assessment_id=aid,
                node_type=GraphNodeType.VULNERABILITY,
                label=f"{v.finding_ref} {v.title}"[:200],
                asset_id=v.asset_id,
                vulnerability_id=v.id,
                properties={},
                created_by_id=p.user.id,
            )
            db.add(node)
            db.flush()
        nodes.append(node)
    src, tgt = nodes
    if graph_svc._existing_same(db, src.id, tgt.id, rel.relationship_type, None):
        raise ConflictError(
            f"The graph already has a “{human(rel.relationship_type)}” relationship between "
            f"{rel.source_ref} and {rel.target_ref}."
        )
    count = db.scalar(select(func.count()).where(AttackGraphRelationship.assessment_id == aid))
    if (count or 0) >= graph_svc.MAX_RELATIONSHIPS:
        raise ConflictError(
            f"An attack graph holds at most {graph_svc.MAX_RELATIONSHIPS} relationships."
        )
    r = AttackGraphRelationship(
        assessment_id=aid,
        source_node_id=src.id,
        target_node_id=tgt.id,
        relationship_type=rel.relationship_type,
        explanation=rel.explanation,
        confidence=rel.confidence,
        validation_status=ValidationStatus.AI_SUGGESTED,
        origin=RelationshipOrigin.AI,
        ai_analysis_id=row.id,
        created_by_id=p.user.id,
    )
    try:
        with db.begin_nested():
            db.add(r)
            db.flush()
    except IntegrityError:
        raise ConflictError("That relationship already exists.") from None
    graph_svc._record(
        db,
        p,
        acc,
        "attack_graph.relationship_created",
        "attack_graph_relationship",
        r.id,
        f"Added AI-suggested relationship {rel.source_ref} {human(rel.relationship_type)} "
        f"{rel.target_ref} (from an AI {SPECS[row.analysis_type].label.lower()})",
        {
            "relationship_type": r.relationship_type.value,
            "status": ValidationStatus.AI_SUGGESTED.value,
            "origin": RelationshipOrigin.AI.value,
            "ai_analysis_id": str(row.id),
            "confidence": r.confidence.value,
        },
    )
    db.flush()
    return graph_svc.relationship_detail(db, p, r.id)
