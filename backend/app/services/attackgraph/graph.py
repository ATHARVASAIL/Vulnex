"""Attack graph: reads, analyst edits, validation and evidence links.

Rules (docs/ARCHITECTURE.md A28):

* Edges point in the direction an attacker could move.
* Every relationship has a type, an explanation (≥ 10 characters), a
  confidence and a validation status. People may set "unverified",
  "analyst-validated" or "evidence-confirmed"; "AI-suggested" is reserved for
  AI output (Phase 7) and AI suggestions can't be created or reworded here.
* Evidence-confirmed needs at least one linked evidence item, and the last
  evidence of a confirmed relationship can't be unlinked.
* Validating an AI suggestion needs the analyst's own reason (≥ 10 characters).
* Changing a relationship's type resets its validation (it is a different
  claim); editing the explanation or confidence keeps it.
* Editing graph content needs the "edit graph" right (leads, testers,
  managers); validation and evidence links need the "validate graph" right
  (also reviewers). Archived assessments are read-only (409), other
  workspaces get 404, every write is audited in the same transaction.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import and_, delete, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, aliased

from app.core.errors import ConflictError, NotFoundError, ValidationFailed
from app.models import (
    Asset,
    AttackGraphNode,
    AttackGraphRelationship,
    AuditLog,
    Evidence,
    GraphSuppression,
    RelationshipEvidence,
    User,
    Vulnerability,
)
from app.models.enums import (
    GraphNodeType,
    RelationshipOrigin,
    ValidationStatus,
    human,
)
from app.schemas.attack_graph import (
    EvidenceOption,
    EvidenceOptionPage,
    GraphAsset,
    GraphFinding,
    GraphNodeOut,
    GraphOut,
    GraphPermissions,
    GraphRelationshipOut,
    LinkedEvidenceOut,
    NodeDetail,
    NodeIn,
    NodePatch,
    PathOut,
    PathPage,
    RelationshipDetail,
    RelationshipIn,
    RelationshipPatch,
)
from app.schemas.vulnerability import HistoryItem
from app.services import audit
from app.services.access import AssessmentAccess, Principal, resolve_assessment
from app.services.attackgraph.paths import (
    DEFAULT_MAX_DEPTH,
    NOT_LIVE,
    effective_status,
    find_paths,
    load_graphs,
)
from app.services.auth import as_utc
from app.services.evidence.display import evidence_out
from app.services.vulnerabilities import _like

MAX_NODES = 2_000
# The graph listing carries the start of long texts only; the inspector loads
# the full node or relationship. Keeps a full graph to a few MB.
LIST_TEXT = 200
MAX_RELATIONSHIPS = 6_000
JUSTIFY_MIN = 10
HISTORY_SHOWN = 50
FINDING_EVIDENCE_SHOWN = 10
PATHS_LISTED = 200

VALIDATED = (ValidationStatus.ANALYST_VALIDATED, ValidationStatus.EVIDENCE_CONFIRMED)
_EDIT_MSG = "Only assessment leads, testers and managers can change the attack graph."
_VALIDATE_MSG = "Only assessment leads, testers, reviewers and managers can validate relationships."


def _now() -> datetime:
    return datetime.now(UTC)


# ------------------------------------------------------------------ access
def _graph_access(db: Session, p: Principal, assessment_id: uuid.UUID) -> AssessmentAccess:
    return resolve_assessment(db, p, assessment_id)


def _node_access(
    db: Session, p: Principal, node_id: uuid.UUID, *, lock: bool = False
) -> tuple[AttackGraphNode, AssessmentAccess]:
    n = db.get(AttackGraphNode, node_id)
    if n is None:
        raise NotFoundError("Graph node not found.")
    try:
        acc = resolve_assessment(db, p, n.assessment_id)
    except NotFoundError:
        raise NotFoundError("Graph node not found.") from None
    if lock:
        found = db.scalars(
            select(AttackGraphNode)
            .where(AttackGraphNode.id == node_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).one_or_none()
        if found is None:  # deleted by a concurrent request
            raise NotFoundError("Graph node not found.")
        n = found
    return n, acc


def _rel_access(
    db: Session, p: Principal, rel_id: uuid.UUID, *, lock: bool = False
) -> tuple[AttackGraphRelationship, AssessmentAccess]:
    r = db.get(AttackGraphRelationship, rel_id)
    if r is None:
        raise NotFoundError("Relationship not found.")
    try:
        acc = resolve_assessment(db, p, r.assessment_id)
    except NotFoundError:
        raise NotFoundError("Relationship not found.") from None
    if lock:
        found = db.scalars(
            select(AttackGraphRelationship)
            .where(AttackGraphRelationship.id == rel_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).one_or_none()
        if found is None:
            raise NotFoundError("Relationship not found.")
        r = found
    return r, acc


def _record(
    db: Session,
    p: Principal,
    acc: AssessmentAccess,
    action: str,
    entity_type: str,
    entity_id: uuid.UUID,
    summary: str,
    details: dict[str, Any] | None = None,
) -> None:
    audit.record(
        db,
        organization_id=acc.org.id,
        assessment_id=acc.assessment.id,
        actor=p.user,
        action=action,
        entity_type=entity_type,
        entity_id=entity_id,
        summary=summary,
        details=details or {},
        ip_address=p.ip,
    )


def _field_error(field: str, msg: str) -> ValidationFailed:
    return ValidationFailed(msg, details=[{"loc": ["body", field], "msg": msg}])


def suppress(db: Session, p: Principal, assessment_id: uuid.UUID, key: str | None) -> None:
    """Remember that an analyst removed a builder-made item."""
    if not key:
        return
    exists = db.scalar(
        select(GraphSuppression.id).where(
            GraphSuppression.assessment_id == assessment_id, GraphSuppression.builder_key == key
        )
    )
    if exists:
        return
    try:
        with db.begin_nested():
            db.add(
                GraphSuppression(
                    assessment_id=assessment_id, builder_key=key, created_by_id=p.user.id
                )
            )
    except IntegrityError:
        pass  # recorded concurrently


# ------------------------------------------------------------------- reads
def _node_rows(db: Session, assessment_id: uuid.UUID, node_ids: list[uuid.UUID] | None = None):
    kept = aliased(Vulnerability)
    stmt = (
        select(
            AttackGraphNode,
            Asset.id,
            Asset.name,
            Asset.asset_type,
            Asset.business_criticality,
            Asset.exposure,
            Vulnerability.id,
            Vulnerability.finding_ref,
            Vulnerability.title,
            Vulnerability.severity,
            Vulnerability.status,
            kept.finding_ref,
            Vulnerability.asset_id,
        )
        .outerjoin(Asset, Asset.id == AttackGraphNode.asset_id)
        .outerjoin(Vulnerability, Vulnerability.id == AttackGraphNode.vulnerability_id)
        .outerjoin(kept, kept.id == Vulnerability.duplicate_of_id)
        .where(AttackGraphNode.assessment_id == assessment_id)
        .order_by(AttackGraphNode.created_at, AttackGraphNode.id)
    )
    if node_ids is not None:
        stmt = stmt.where(AttackGraphNode.id.in_(node_ids))
    return db.execute(stmt).all()


def _clip(text: str | None, full: bool) -> tuple[str | None, bool]:
    if text is None or full or len(text) <= LIST_TEXT:
        return text, False
    return text[:LIST_TEXT].rstrip() + "…", True


def _node_out(row, *, full: bool = False) -> GraphNodeOut:
    n, aid, aname, atype, acrit, aexp, vid, vref, vtitle, vsev, vstatus, kept_ref, vasset = row
    description, clipped = _clip((n.properties or {}).get("description"), full)
    return GraphNodeOut(
        id=n.id,
        node_type=n.node_type,
        label=n.label,
        description=description,
        description_truncated=clipped,
        asset=GraphAsset(
            id=aid, name=aname, asset_type=atype, business_criticality=acrit, exposure=aexp
        )
        if aid
        else None,
        finding=GraphFinding(
            id=vid,
            finding_ref=vref,
            title=vtitle,
            severity=vsev,
            status=vstatus,
            live=vstatus not in NOT_LIVE,
            duplicate_of_ref=kept_ref,
            asset_id=vasset,
        )
        if vid
        else None,
        is_entry_point=n.is_entry_point,
        is_sensitive_resource=n.is_sensitive_resource,
        made_by_builder=n.builder_key is not None,
        created_at=as_utc(n.created_at),
        updated_at=as_utc(n.updated_at),
    )


def _evidence_count():
    return (
        select(func.count())
        .where(RelationshipEvidence.relationship_id == AttackGraphRelationship.id)
        .correlate(AttackGraphRelationship)
        .scalar_subquery()
    )


_R = AttackGraphRelationship


def _rel_rows(
    db: Session,
    assessment_id: uuid.UUID,
    rel_ids: list[uuid.UUID] | None = None,
    *,
    full: bool = False,
):
    """Columns only. Without `full`, the explanation is cut in SQL so long
    texts never leave the database for a graph listing. Evidence counts come
    from one grouped subquery, not one subquery per relationship."""
    creator, validator = aliased(User), aliased(User)
    counts = (
        select(RelationshipEvidence.relationship_id, func.count().label("n"))
        .where(RelationshipEvidence.assessment_id == assessment_id)
        .group_by(RelationshipEvidence.relationship_id)
        .subquery()
    )
    text = _R.explanation if full else func.substr(_R.explanation, 1, LIST_TEXT + 1)
    stmt = (
        select(
            _R.id,
            _R.source_node_id,
            _R.target_node_id,
            _R.relationship_type,
            text,
            _R.confidence,
            _R.validation_status,
            _R.origin,
            func.coalesce(counts.c.n, 0),
            creator.full_name,
            validator.full_name,
            _R.validated_at,
            _R.ai_analysis_id,
            _R.builder_key.is_not(None),
            _R.created_at,
            _R.updated_at,
        )
        .outerjoin(counts, counts.c.relationship_id == _R.id)
        .outerjoin(creator, creator.id == _R.created_by_id)
        .outerjoin(validator, validator.id == _R.validated_by_id)
        .where(_R.assessment_id == assessment_id)
        .order_by(_R.created_at, _R.id)
    )
    if rel_ids is not None:
        stmt = stmt.where(_R.id.in_(rel_ids))
    return db.execute(stmt).all()


def _rel_fields(row, *, full: bool = False) -> dict:
    (rid, src, tgt, rtype, text, conf, status, origin, evidence, creator, validator,
     validated_at, ai_id, by_builder, created, updated) = row  # fmt: skip
    explanation, clipped = _clip(text, full)
    return {
        "id": rid,
        "source": src,
        "target": tgt,
        "relationship_type": rtype,
        "explanation": explanation,
        "explanation_truncated": clipped,
        "confidence": conf,
        "validation_status": status,
        "effective_status": effective_status(status, evidence or 0),
        "origin": origin,
        "evidence_count": evidence or 0,
        "created_by": creator,
        "validated_by": validator,
        "validated_at": as_utc(validated_at),
        "ai_analysis_id": ai_id,
        "made_by_builder": bool(by_builder),
        "created_at": as_utc(created),
        "updated_at": as_utc(updated),
    }


def _permissions(acc: AssessmentAccess) -> GraphPermissions:
    return GraphPermissions(edit=acc.caps.edit_graph, validate_=acc.caps.validate_graph)


def get_graph(db: Session, p: Principal, assessment_id: uuid.UUID) -> GraphOut:
    acc = _graph_access(db, p, assessment_id)
    nodes = [_node_out(r) for r in _node_rows(db, assessment_id)]
    rels = [GraphRelationshipOut(**_rel_fields(row)) for row in _rel_rows(db, assessment_id)]
    by_status = {s: 0 for s in ValidationStatus}
    for r in rels:
        by_status[r.effective_status] += 1
    suppressed = (
        db.scalar(select(func.count()).where(GraphSuppression.assessment_id == assessment_id)) or 0
    )
    return GraphOut(
        assessment_id=assessment_id,
        assessment_name=acc.assessment.name,
        nodes=nodes,
        relationships=rels,
        by_status=by_status,
        permissions=_permissions(acc),
        node_limit=MAX_NODES,
        relationship_limit=MAX_RELATIONSHIPS,
        suppressed=suppressed,
    )


def _history(db: Session, entity_type: str, entity_id: uuid.UUID) -> list[HistoryItem]:
    rows = db.execute(
        select(AuditLog, User.full_name)
        .outerjoin(User, User.id == AuditLog.actor_id)
        .where(AuditLog.entity_type == entity_type, AuditLog.entity_id == entity_id)
        .order_by(AuditLog.created_at.desc(), AuditLog.id)
        .limit(HISTORY_SHOWN)
    ).all()
    return [
        HistoryItem(
            created_at=as_utc(log.created_at),
            action=log.action,
            summary=log.summary,
            actor_name=name,
            details=log.details or {},
        )
        for log, name in rows
    ]


def _one_node(db: Session, assessment_id: uuid.UUID, node_id: uuid.UUID, *, full: bool = False):
    rows = _node_rows(db, assessment_id, [node_id])
    if not rows:  # deleted by a concurrent request
        raise NotFoundError("Graph node not found.")
    return _node_out(rows[0], full=full)


def node_detail(db: Session, p: Principal, node_id: uuid.UUID) -> NodeDetail:
    n, acc = _node_access(db, p, node_id)
    base = _one_node(db, n.assessment_id, n.id, full=True)
    rin = db.scalar(select(func.count()).where(AttackGraphRelationship.target_node_id == n.id))
    rout = db.scalar(select(func.count()).where(AttackGraphRelationship.source_node_id == n.id))
    evidence, total = [], 0
    if n.vulnerability_id:
        # The finding's own evidence and its merged duplicates' (as on the finding page).
        refs = dict(
            db.execute(
                select(Vulnerability.id, Vulnerability.finding_ref).where(
                    or_(
                        Vulnerability.id == n.vulnerability_id,
                        Vulnerability.duplicate_of_id == n.vulnerability_id,
                    )
                )
            ).all()
        )
        where = Evidence.vulnerability_id.in_(list(refs))
        total = db.scalar(select(func.count()).where(where)) or 0
        evidence = [
            evidence_out(
                e,
                refs.get(e.vulnerability_id) if e.vulnerability_id != n.vulnerability_id else None,
                can_reveal=acc.caps.reveal_evidence,
            )
            for e in db.scalars(
                select(Evidence)
                .where(where)
                .order_by(Evidence.created_at.desc(), Evidence.id)
                .limit(FINDING_EVIDENCE_SHOWN)
            )
        ]
    return NodeDetail(
        **base.model_dump(),
        relationships_in=rin or 0,
        relationships_out=rout or 0,
        finding_evidence=evidence,
        finding_evidence_total=total,
        history=_history(db, "attack_graph_node", n.id),
    )


def _linked_evidence(
    db: Session, rel_id: uuid.UUID, *, can_reveal: bool
) -> list[LinkedEvidenceOut]:
    linker = aliased(User)
    rows = db.execute(
        select(RelationshipEvidence, Evidence, Vulnerability.finding_ref, linker.full_name)
        .join(Evidence, Evidence.id == RelationshipEvidence.evidence_id)
        .outerjoin(Vulnerability, Vulnerability.id == Evidence.vulnerability_id)
        .outerjoin(linker, linker.id == RelationshipEvidence.linked_by_id)
        .where(RelationshipEvidence.relationship_id == rel_id)
        .order_by(RelationshipEvidence.linked_at, Evidence.created_at, Evidence.id)
    ).all()
    out = []
    for link, e, ref, name in rows:
        base = evidence_out(e, can_reveal=can_reveal)
        out.append(
            LinkedEvidenceOut(
                **base.model_dump(),
                finding_ref=ref,
                note=link.note,
                linked_by=name,
                linked_at=as_utc(link.linked_at),
            )
        )
    return out


def relationship_detail(db: Session, p: Principal, rel_id: uuid.UUID) -> RelationshipDetail:
    r, acc = _rel_access(db, p, rel_id)
    rows = _rel_rows(db, r.assessment_id, [r.id], full=True)
    if not rows:  # deleted by a concurrent request
        raise NotFoundError("Relationship not found.")
    row = rows[0]
    labels = dict(
        db.execute(
            select(AttackGraphNode.id, AttackGraphNode.label).where(
                AttackGraphNode.id.in_([r.source_node_id, r.target_node_id])
            )
        ).all()
    )
    return RelationshipDetail(
        **_rel_fields(row, full=True),
        source_label=labels.get(r.source_node_id, ""),
        target_label=labels.get(r.target_node_id, ""),
        evidence=_linked_evidence(db, r.id, can_reveal=acc.caps.reveal_evidence),
        history=_history(db, "attack_graph_relationship", r.id),
    )


def evidence_options(
    db: Session,
    p: Principal,
    assessment_id: uuid.UUID,
    *,
    relationship_id: uuid.UUID | None,
    q: str | None,
    page: int,
    page_size: int,
) -> EvidenceOptionPage:
    """Evidence of this assessment that could support a relationship; the
    evidence of findings at either end of the relationship comes first."""
    _graph_access(db, p, assessment_id)
    related: set[uuid.UUID] = set()
    linked: set[uuid.UUID] = set()
    if relationship_id is not None:
        r = db.get(AttackGraphRelationship, relationship_id)
        if r is None or r.assessment_id != assessment_id:
            raise NotFoundError("Relationship not found.")
        ends = db.scalars(
            select(AttackGraphNode.vulnerability_id).where(
                AttackGraphNode.id.in_([r.source_node_id, r.target_node_id]),
                AttackGraphNode.vulnerability_id.is_not(None),
            )
        ).all()
        if ends:
            # A kept finding's merged duplicates carry its evidence too.
            dup_ids = db.scalars(
                select(Vulnerability.id).where(Vulnerability.duplicate_of_id.in_(ends))
            ).all()
            related = {*ends, *dup_ids}
        linked = set(
            db.scalars(
                select(RelationshipEvidence.evidence_id).where(
                    RelationshipEvidence.relationship_id == r.id
                )
            )
        )
    where = [Evidence.assessment_id == assessment_id]
    if q:
        pat = _like(q.strip())
        where.append(
            or_(
                Evidence.title.ilike(pat, escape="\\"),
                Vulnerability.finding_ref.ilike(pat, escape="\\"),
            )
        )
    base = (
        select(Evidence.id)
        .outerjoin(Vulnerability, Vulnerability.id == Evidence.vulnerability_id)
        .where(*where)
    )
    total = db.scalar(select(func.count()).select_from(base.subquery())) or 0
    is_related = Evidence.vulnerability_id.in_(related) if related else Evidence.id.is_(None)
    rows = db.execute(
        select(
            Evidence.id,
            Evidence.title,
            Evidence.evidence_type,
            Vulnerability.finding_ref,
            Evidence.vulnerability_id,
            Evidence.created_at,
        )
        .outerjoin(Vulnerability, Vulnerability.id == Evidence.vulnerability_id)
        .where(*where)
        .order_by(is_related.desc(), Evidence.created_at.desc(), Evidence.id)
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    return EvidenceOptionPage(
        items=[
            EvidenceOption(
                id=eid,
                title=title,
                evidence_type=etype.value,
                finding_ref=ref,
                vulnerability_id=vid,
                created_at=as_utc(created),
                related=vid in related,
                linked=eid in linked,
            )
            for eid, title, etype, ref, vid, created in rows
        ],
        total=total,
        page=page,
        page_size=page_size,
    )


def list_paths(
    db: Session, p: Principal, assessment_id: uuid.UUID, *, max_depth: int = DEFAULT_MAX_DEPTH
) -> PathPage:
    _graph_access(db, p, assessment_id)
    graphs = load_graphs(db, [assessment_id])
    g = graphs[assessment_id]
    res = find_paths([g], max_depth=max_depth)
    listed = res.paths[:PATHS_LISTED]
    return PathPage(
        items=[
            PathOut(
                node_ids=x.node_ids,
                relationship_ids=x.relationship_ids,
                labels=[g.nodes[n].label for n in x.node_ids],
                status=x.status,
                hops=x.hops,
                max_severity=x.max_severity,
                findings=x.findings,
            )
            for x in listed
        ],
        total=res.total,
        listed=len(listed),
        capped=res.capped,
        by_status=res.by_status,
        entry_points=res.entry_points,
        sensitive_resources=res.sensitive_resources,
        left_out=res.left_out,
        max_depth=max_depth,
    )


# ------------------------------------------------------------------ nodes
def _check_asset(db: Session, assessment_id: uuid.UUID, asset_id: uuid.UUID) -> Asset:
    a = db.get(Asset, asset_id)
    if a is None or a.assessment_id != assessment_id:
        raise _field_error("asset_id", "Asset not found in this assessment.")
    return a


def _check_finding(
    db: Session, assessment_id: uuid.UUID, vuln_id: uuid.UUID, node_id: uuid.UUID | None
) -> Vulnerability:
    v = db.get(Vulnerability, vuln_id)
    if v is None or v.assessment_id != assessment_id:
        raise _field_error("vulnerability_id", "Finding not found in this assessment.")
    if v.duplicate_of_id is not None:
        kept = db.get(Vulnerability, v.duplicate_of_id)
        raise ConflictError(
            f"{v.finding_ref} is merged into {kept.finding_ref if kept else 'another finding'}; "
            "link the finding that was kept.",
            details={"duplicate_of_id": str(v.duplicate_of_id)},
        )
    other = db.scalar(
        select(AttackGraphNode).where(
            AttackGraphNode.vulnerability_id == vuln_id,
            AttackGraphNode.id != node_id if node_id else True,
        )
    )
    if other is not None:
        raise ConflictError(
            f"{v.finding_ref} already has a node in this graph (“{other.label}”).",
            details={"node_id": str(other.id)},
        )
    return v


def _flags(node_type: GraphNodeType, entry: bool, sensitive: bool) -> tuple[bool, bool]:
    return (
        entry or node_type == GraphNodeType.ENTRY_POINT,
        sensitive or node_type == GraphNodeType.SENSITIVE_RESOURCE,
    )


def create_node(db: Session, p: Principal, assessment_id: uuid.UUID, body: NodeIn) -> GraphNodeOut:
    acc = _graph_access(db, p, assessment_id)
    acc.require("edit_graph", _EDIT_MSG)
    count = db.scalar(select(func.count()).where(AttackGraphNode.assessment_id == assessment_id))
    if (count or 0) >= MAX_NODES:
        raise ConflictError(f"An attack graph holds at most {MAX_NODES} nodes.")
    if body.vulnerability_id and body.node_type != GraphNodeType.VULNERABILITY:
        raise _field_error("vulnerability_id", "Only a vulnerability node can link a finding.")
    if body.asset_id:
        _check_asset(db, assessment_id, body.asset_id)
    if body.vulnerability_id:
        _check_finding(db, assessment_id, body.vulnerability_id, None)
    entry, sensitive = _flags(body.node_type, body.is_entry_point, body.is_sensitive_resource)
    n = AttackGraphNode(
        assessment_id=assessment_id,
        node_type=body.node_type,
        label=body.label,
        asset_id=body.asset_id,
        vulnerability_id=body.vulnerability_id,
        is_entry_point=entry,
        is_sensitive_resource=sensitive,
        properties={"description": body.description} if body.description else {},
        created_by_id=p.user.id,
    )
    try:
        with db.begin_nested():
            db.add(n)
            db.flush()
    except IntegrityError:
        raise ConflictError("That finding already has a node in this graph.") from None
    _record(
        db,
        p,
        acc,
        "attack_graph.node_created",
        "attack_graph_node",
        n.id,
        f"Added {human(n.node_type)} node “{n.label}” to the attack graph",
        {"node_type": n.node_type.value, "label": n.label},
    )
    db.flush()
    return _one_node(db, assessment_id, n.id, full=True)


def update_node(db: Session, p: Principal, node_id: uuid.UUID, body: NodePatch) -> GraphNodeOut:
    n, acc = _node_access(db, p, node_id, lock=True)
    acc.require("edit_graph", _EDIT_MSG)
    fields = body.model_fields_set
    changes: dict[str, Any] = {}
    node_type = body.node_type if "node_type" in fields and body.node_type else n.node_type
    vuln_id = body.vulnerability_id if "vulnerability_id" in fields else n.vulnerability_id
    if vuln_id and node_type != GraphNodeType.VULNERABILITY:
        raise _field_error("vulnerability_id", "Only a vulnerability node can link a finding.")
    if "label" in fields and body.label is None:
        raise _field_error("label", "A node needs a label.")
    if "asset_id" in fields and body.asset_id and body.asset_id != n.asset_id:
        _check_asset(db, n.assessment_id, body.asset_id)
    if vuln_id and vuln_id != n.vulnerability_id:
        _check_finding(db, n.assessment_id, vuln_id, n.id)

    def change(name: str, new: Any) -> None:
        old = getattr(n, name)
        if old != new:
            changes[name] = {
                "from": getattr(old, "value", str(old) if old is not None else None),
                "to": getattr(new, "value", str(new) if new is not None else None),
            }
            setattr(n, name, new)

    change("node_type", node_type)
    if "label" in fields and body.label is not None:
        change("label", body.label)
    if "asset_id" in fields:
        change("asset_id", body.asset_id)
    change("vulnerability_id", vuln_id)
    entry = body.is_entry_point if body.is_entry_point is not None else n.is_entry_point
    sensitive = (
        body.is_sensitive_resource
        if body.is_sensitive_resource is not None
        else n.is_sensitive_resource
    )
    entry, sensitive = _flags(node_type, entry, sensitive)
    change("is_entry_point", entry)
    change("is_sensitive_resource", sensitive)
    if "description" in fields:
        props = dict(n.properties or {})
        old = props.get("description")
        new = body.description or None
        if old != new:
            if new:
                props["description"] = new
            else:
                props.pop("description", None)
            n.properties = props
            changes["description"] = "changed"
    if changes:
        n.edited_at = _now()
        _record(
            db,
            p,
            acc,
            "attack_graph.node_updated",
            "attack_graph_node",
            n.id,
            f"Updated attack-graph node “{n.label}” ({', '.join(sorted(changes))})",
            {"changes": changes},
        )
        try:
            with db.begin_nested():
                db.flush()
        except IntegrityError:
            raise ConflictError("That finding already has a node in this graph.") from None
    return _one_node(db, n.assessment_id, n.id, full=True)


def delete_node(db: Session, p: Principal, node_id: uuid.UUID, *, cascade: bool) -> None:
    n, acc = _node_access(db, p, node_id, lock=True)
    acc.require("edit_graph", _EDIT_MSG)
    attached = db.scalars(
        select(AttackGraphRelationship).where(
            or_(
                AttackGraphRelationship.source_node_id == n.id,
                AttackGraphRelationship.target_node_id == n.id,
            )
        )
    ).all()
    validated = [r for r in attached if r.validation_status in VALIDATED]
    if validated and not cascade:
        raise ConflictError(
            f"“{n.label}” has {len(validated)} validated relationship(s). Deleting the node "
            "deletes them too; confirm to continue.",
            details={"validated_relationships": len(validated), "relationships": len(attached)},
        )
    # The builder must not draw it again: remember its key (or the key it
    # would use for this finding, when an analyst made the node).
    key = n.builder_key or (f"finding:{n.vulnerability_id}" if n.vulnerability_id else None)
    suppress(db, p, n.assessment_id, key)
    ids = [r.id for r in attached]
    if ids:
        db.execute(
            delete(RelationshipEvidence).where(RelationshipEvidence.relationship_id.in_(ids))
        )
        db.execute(delete(AttackGraphRelationship).where(AttackGraphRelationship.id.in_(ids)))
    _record(
        db,
        p,
        acc,
        "attack_graph.node_deleted",
        "attack_graph_node",
        n.id,
        f"Deleted attack-graph node “{n.label}” and {len(ids)} relationship(s)",
        {
            "label": n.label,
            "node_type": n.node_type.value,
            "relationships_deleted": len(ids),
            "validated_relationships_deleted": len(validated),
        },
    )
    db.delete(n)
    db.flush()


# ----------------------------------------------------------- relationships
def _nodes_in(db: Session, assessment_id: uuid.UUID, *ids: uuid.UUID) -> dict:
    found = {
        x.id: x
        for x in db.scalars(
            select(AttackGraphNode).where(
                AttackGraphNode.id.in_(ids), AttackGraphNode.assessment_id == assessment_id
            )
        )
    }
    return found


def _check_evidence(db: Session, assessment_id: uuid.UUID, ids: list[uuid.UUID]) -> list[uuid.UUID]:
    ids = list(dict.fromkeys(ids))
    if not ids:
        return []
    found = set(
        db.scalars(
            select(Evidence.id).where(Evidence.id.in_(ids), Evidence.assessment_id == assessment_id)
        )
    )
    missing = [i for i in ids if i not in found]
    if missing:
        raise _field_error("evidence_ids", "Evidence not found in this assessment.")
    return ids


def _existing_same(db: Session, src: uuid.UUID, tgt: uuid.UUID, rtype, skip: uuid.UUID | None):
    return db.scalar(
        select(AttackGraphRelationship.id).where(
            AttackGraphRelationship.source_node_id == src,
            AttackGraphRelationship.target_node_id == tgt,
            AttackGraphRelationship.relationship_type == rtype,
            AttackGraphRelationship.id != skip if skip else True,
        )
    )


def create_relationship(
    db: Session, p: Principal, assessment_id: uuid.UUID, body: RelationshipIn
) -> RelationshipDetail:
    acc = _graph_access(db, p, assessment_id)
    acc.require("edit_graph", _EDIT_MSG)
    status = ValidationStatus(body.validation_status)
    if status in VALIDATED:
        acc.require("validate_graph", _VALIDATE_MSG)
    if body.source_node_id == body.target_node_id:
        raise _field_error("target_node_id", "A relationship needs two different nodes.")
    nodes = _nodes_in(db, assessment_id, body.source_node_id, body.target_node_id)
    if body.source_node_id not in nodes:
        raise _field_error("source_node_id", "Node not found in this assessment's graph.")
    if body.target_node_id not in nodes:
        raise _field_error("target_node_id", "Node not found in this assessment's graph.")
    evidence = _check_evidence(db, assessment_id, body.evidence_ids)
    if status == ValidationStatus.EVIDENCE_CONFIRMED and not evidence:
        raise _field_error(
            "evidence_ids",
            "Link at least one evidence item to mark a relationship evidence-confirmed.",
        )
    count = db.scalar(
        select(func.count()).where(AttackGraphRelationship.assessment_id == assessment_id)
    )
    if (count or 0) >= MAX_RELATIONSHIPS:
        raise ConflictError(f"An attack graph holds at most {MAX_RELATIONSHIPS} relationships.")
    if _existing_same(db, body.source_node_id, body.target_node_id, body.relationship_type, None):
        raise ConflictError(
            f"A “{human(body.relationship_type)}” relationship between these nodes already "
            "exists. Edit it instead."
        )
    now = _now()
    r = AttackGraphRelationship(
        assessment_id=assessment_id,
        source_node_id=body.source_node_id,
        target_node_id=body.target_node_id,
        relationship_type=body.relationship_type,
        explanation=body.explanation,
        confidence=body.confidence,
        validation_status=status,
        origin=RelationshipOrigin.ANALYST,
        created_by_id=p.user.id,
        validated_by_id=p.user.id if status in VALIDATED else None,
        validated_at=now if status in VALIDATED else None,
    )
    try:
        with db.begin_nested():
            db.add(r)
            db.flush()
            for eid in evidence:
                db.add(
                    RelationshipEvidence(
                        assessment_id=assessment_id,
                        relationship_id=r.id,
                        evidence_id=eid,
                        linked_by_id=p.user.id,
                        linked_at=now,
                    )
                )
            db.flush()
    except IntegrityError:
        raise ConflictError("That relationship already exists.") from None
    src, tgt = nodes[body.source_node_id], nodes[body.target_node_id]
    _record(
        db,
        p,
        acc,
        "attack_graph.relationship_created",
        "attack_graph_relationship",
        r.id,
        f"Added relationship “{src.label}” {human(r.relationship_type)} “{tgt.label}” "
        f"({human(status)})",
        {
            "relationship_type": r.relationship_type.value,
            "status": status.value,
            "confidence": r.confidence.value,
            "evidence_linked": len(evidence),
            "note": body.note,
        },
    )
    db.flush()
    return relationship_detail(db, p, r.id)


def update_relationship(
    db: Session, p: Principal, rel_id: uuid.UUID, body: RelationshipPatch
) -> RelationshipDetail:
    r, acc = _rel_access(db, p, rel_id, lock=True)
    acc.require("edit_graph", _EDIT_MSG)
    fields = body.model_fields_set
    if r.origin == RelationshipOrigin.AI and fields:
        raise ConflictError(
            "This is an AI suggestion; its wording, type and confidence stay as the AI gave "
            "them. Validate it with your own reason, or delete it and add your own relationship."
        )
    for name in ("relationship_type", "explanation", "confidence"):
        if name in fields and getattr(body, name) is None:
            raise _field_error(name, "This field can't be empty.")
    changes: dict[str, Any] = {}
    reset = False
    if body.relationship_type is not None and body.relationship_type != r.relationship_type:
        if _existing_same(db, r.source_node_id, r.target_node_id, body.relationship_type, r.id):
            raise ConflictError(
                f"A “{human(body.relationship_type)}” relationship between these nodes already "
                "exists."
            )
        changes["relationship_type"] = {
            "from": r.relationship_type.value,
            "to": body.relationship_type.value,
        }
        r.relationship_type = body.relationship_type
        if r.validation_status in VALIDATED:
            # A different type is a different claim; it needs validating again.
            changes["validation_status"] = {
                "from": r.validation_status.value,
                "to": ValidationStatus.UNVERIFIED.value,
            }
            r.validation_status = ValidationStatus.UNVERIFIED
            r.validated_at = None
            r.validated_by_id = None
            reset = True
    if body.explanation is not None and body.explanation != r.explanation:
        r.explanation = body.explanation
        changes["explanation"] = "changed"
    if body.confidence is not None and body.confidence != r.confidence:
        changes["confidence"] = {"from": r.confidence.value, "to": body.confidence.value}
        r.confidence = body.confidence
    if changes:
        if r.origin == RelationshipOrigin.RULE:
            # An analyst reworded a rule-made relationship: it is theirs now, and
            # the builder will neither re-create nor remove it.
            r.origin = RelationshipOrigin.ANALYST
            r.created_by_id = p.user.id
            changes["origin"] = {"from": "rule", "to": "analyst"}
        _record(
            db,
            p,
            acc,
            "attack_graph.relationship_updated",
            "attack_graph_relationship",
            r.id,
            "Updated attack-graph relationship ("
            + ", ".join(sorted(changes))
            + ("; validation reset because the type changed" if reset else "")
            + ")",
            {"changes": changes},
        )
        try:
            with db.begin_nested():
                db.flush()
        except IntegrityError:
            raise ConflictError("That relationship already exists.") from None
    return relationship_detail(db, p, r.id)


def delete_relationship(db: Session, p: Principal, rel_id: uuid.UUID) -> None:
    r, acc = _rel_access(db, p, rel_id, lock=True)
    acc.require("edit_graph", _EDIT_MSG)
    labels = dict(
        db.execute(
            select(AttackGraphNode.id, AttackGraphNode.label).where(
                AttackGraphNode.id.in_([r.source_node_id, r.target_node_id])
            )
        ).all()
    )
    suppress(db, p, r.assessment_id, r.builder_key)
    _record(
        db,
        p,
        acc,
        "attack_graph.relationship_deleted",
        "attack_graph_relationship",
        r.id,
        f"Deleted relationship “{labels.get(r.source_node_id, '?')}” "
        f"{human(r.relationship_type)} “{labels.get(r.target_node_id, '?')}” "
        f"({human(r.validation_status)}, {human(r.origin)})",
        {
            "relationship_type": r.relationship_type.value,
            "status": r.validation_status.value,
            "origin": r.origin.value,
            "explanation": r.explanation[:500],
        },
    )
    db.execute(delete(RelationshipEvidence).where(RelationshipEvidence.relationship_id == r.id))
    db.delete(r)
    db.flush()


def _evidence_total(db: Session, rel_id: uuid.UUID) -> int:
    return (
        db.scalar(select(func.count()).where(RelationshipEvidence.relationship_id == rel_id)) or 0
    )


def set_validation(
    db: Session, p: Principal, rel_id: uuid.UUID, status_value: str, note: str | None
) -> RelationshipDetail:
    r, acc = _rel_access(db, p, rel_id, lock=True)
    acc.require("validate_graph", _VALIDATE_MSG)
    target = ValidationStatus(status_value)
    is_ai = r.origin == RelationshipOrigin.AI
    if target == ValidationStatus.AI_SUGGESTED and not is_ai:
        raise _field_error("status", "Only AI output can be labelled AI-suggested.")
    if target == ValidationStatus.UNVERIFIED and is_ai:
        target = ValidationStatus.AI_SUGGESTED  # an AI suggestion goes back to being one
    if target == r.validation_status:
        return relationship_detail(db, p, r.id)  # nothing changes; nothing is recorded
    if target == ValidationStatus.EVIDENCE_CONFIRMED and _evidence_total(db, r.id) == 0:
        raise _field_error(
            "status",
            "Link at least one evidence item before marking this relationship evidence-confirmed.",
        )
    note = (note or "").strip() or None
    if (
        is_ai
        and r.validation_status == ValidationStatus.AI_SUGGESTED
        and target in VALIDATED
        and len(note or "") < JUSTIFY_MIN
    ):
        raise _field_error(
            "note",
            f"An AI suggestion is validated on a person's judgement: give your reason "
            f"(at least {JUSTIFY_MIN} characters).",
        )
    before = r.validation_status
    r.validation_status = target
    if target in VALIDATED:
        r.validated_at = _now()
        r.validated_by_id = p.user.id
    else:
        r.validated_at = None
        r.validated_by_id = None
    _record(
        db,
        p,
        acc,
        "attack_graph.relationship_validated",
        "attack_graph_relationship",
        r.id,
        f"Relationship changed from {human(before)} to {human(target)}",
        {"from": before.value, "to": target.value, "note": note},
    )
    db.flush()
    return relationship_detail(db, p, r.id)


def link_evidence(
    db: Session, p: Principal, rel_id: uuid.UUID, evidence_ids: list[uuid.UUID], note: str | None
) -> RelationshipDetail:
    r, acc = _rel_access(db, p, rel_id, lock=True)
    acc.require("validate_graph", _VALIDATE_MSG)
    ids = _check_evidence(db, r.assessment_id, evidence_ids)
    already = set(
        db.scalars(
            select(RelationshipEvidence.evidence_id).where(
                RelationshipEvidence.relationship_id == r.id,
                RelationshipEvidence.evidence_id.in_(ids),
            )
        )
    )
    new = [i for i in ids if i not in already]
    if new:
        now = _now()
        try:
            with db.begin_nested():
                for eid in new:
                    db.add(
                        RelationshipEvidence(
                            assessment_id=r.assessment_id,
                            relationship_id=r.id,
                            evidence_id=eid,
                            note=note or None,
                            linked_by_id=p.user.id,
                            linked_at=now,
                        )
                    )
                db.flush()
        except IntegrityError:
            raise ConflictError("That evidence was linked at the same time; reload.") from None
        titles = db.scalars(select(Evidence.title).where(Evidence.id.in_(new))).all()
        _record(
            db,
            p,
            acc,
            "attack_graph.evidence_linked",
            "attack_graph_relationship",
            r.id,
            f"Linked {len(new)} evidence item(s) to the relationship",
            {"evidence_ids": [str(i) for i in new], "titles": list(titles)[:20], "note": note},
        )
        r.updated_at = _now()
        db.flush()
    return relationship_detail(db, p, r.id)


def unlink_evidence(
    db: Session, p: Principal, rel_id: uuid.UUID, evidence_id: uuid.UUID
) -> RelationshipDetail:
    r, acc = _rel_access(db, p, rel_id, lock=True)
    acc.require("validate_graph", _VALIDATE_MSG)
    link = db.scalar(
        select(RelationshipEvidence).where(
            and_(
                RelationshipEvidence.relationship_id == r.id,
                RelationshipEvidence.evidence_id == evidence_id,
            )
        )
    )
    if link is None:
        raise NotFoundError("That evidence is not linked to this relationship.")
    if (
        r.validation_status == ValidationStatus.EVIDENCE_CONFIRMED
        and _evidence_total(db, r.id) <= 1
    ):
        raise ConflictError(
            "This is the only evidence of an evidence-confirmed relationship. Link other "
            "evidence first, or change the relationship's status."
        )
    title = db.scalar(select(Evidence.title).where(Evidence.id == evidence_id))
    db.delete(link)
    _record(
        db,
        p,
        acc,
        "attack_graph.evidence_unlinked",
        "attack_graph_relationship",
        r.id,
        f"Unlinked evidence “{title}” from the relationship",
        {"evidence_id": str(evidence_id), "title": title},
    )
    r.updated_at = _now()
    db.flush()
    return relationship_detail(db, p, r.id)


# -------------------------------------------------- derived-node cleanup
def prune_derived_nodes(
    db: Session,
    *,
    vulnerability_ids: list[uuid.UUID] | None = None,
    asset_ids: list[uuid.UUID] | None = None,
    nowait: bool = False,
) -> int:
    """Delete builder-made nodes for these findings/assets when nobody has
    worked on them (not edited, and every attached relationship is a
    rule-made, unverified relationship without evidence). Returns how many.

    Lets a finding or asset be deleted although the builder drew it, while a
    node an analyst worked on still blocks the delete."""
    conds = []
    if vulnerability_ids:
        conds.append(AttackGraphNode.vulnerability_id.in_(vulnerability_ids))
    if asset_ids:
        conds.append(AttackGraphNode.asset_id.in_(asset_ids))
    if not conds:
        return 0
    # Locked, so an analyst's concurrent edit either lands first (and the node
    # is kept) or waits and finds the node gone (404).
    nodes = db.scalars(
        select(AttackGraphNode)
        .where(
            or_(*conds),
            AttackGraphNode.builder_key.is_not(None),
            AttackGraphNode.edited_at.is_(None),
        )
        .with_for_update(nowait=nowait)  # nowait: the caller holds the assessment lock
    ).all()
    removed = 0
    for n in nodes:
        rels = db.execute(
            select(
                AttackGraphRelationship.id,
                AttackGraphRelationship.origin,
                AttackGraphRelationship.validation_status,
                _evidence_count(),
            ).where(
                or_(
                    AttackGraphRelationship.source_node_id == n.id,
                    AttackGraphRelationship.target_node_id == n.id,
                )
            )
        ).all()
        if any(
            origin != RelationshipOrigin.RULE or status != ValidationStatus.UNVERIFIED or ev
            for _, origin, status, ev in rels
        ):
            continue
        ids = [rid for rid, *_ in rels]
        if ids:
            db.execute(delete(AttackGraphRelationship).where(AttackGraphRelationship.id.in_(ids)))
        db.execute(delete(AttackGraphNode).where(AttackGraphNode.id == n.id))
        removed += 1
    if removed:
        db.flush()
    return removed


__all__ = [
    "MAX_NODES",
    "MAX_RELATIONSHIPS",
    "create_node",
    "create_relationship",
    "delete_node",
    "delete_relationship",
    "evidence_options",
    "get_graph",
    "link_evidence",
    "list_paths",
    "node_detail",
    "prune_derived_nodes",
    "relationship_detail",
    "set_validation",
    "suppress",
    "unlink_evidence",
    "update_node",
    "update_relationship",
]
