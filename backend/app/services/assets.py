"""Asset Intelligence: asset CRUD, relationships and the relationship graph.

VULNEX never discovers or scans assets. Assets are entered by analysts or
(Phase 4) imported from authorized scanner output.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from typing import Any

from sqlalchemy import case, delete, func, or_, select, update
from sqlalchemy.orm import Session

from app.core.errors import ConflictError, NotFoundError, ValidationFailed
from app.models import (
    Assessment,
    AssessmentMember,
    Asset,
    AssetRelationship,
    AttackGraphNode,
    Organization,
    Vulnerability,
)
from app.models.enums import (
    ACTIVE_FINDING_STATUSES,
    AssetType,
    Criticality,
    FindingSource,
    human,
)
from app.schemas.asset import (
    AssetCreate,
    AssetDetail,
    AssetGraph,
    AssetOut,
    AssetPermissions,
    AssetRef,
    AssetUpdate,
    GraphEdge,
    GraphNode,
    RelationshipCreate,
    RelationshipOut,
)
from app.schemas.common import Page
from app.schemas.dashboard import SeverityCounts
from app.services import audit
from app.services.access import (
    AssessmentAccess,
    Capabilities,
    Principal,
    can_write_org,
    capabilities,
    get_readable_org,
    resolve_assessment,
    visible_assessment_ids,
)
from app.services.auth import as_utc
from app.services.normalize import (
    NormalizationError,
    asset_natural_key,
    is_ip,
    normalize_hostname,
    normalize_ip,
    normalize_technology,
    normalize_url,
)
from app.services.vulnerabilities import fingerprint_for

MAX_PAGE_SIZE = 100
GRAPH_NODE_LIMIT = 500
CRITICALITY_RANK = {
    Criticality.CRITICAL: 0,
    Criticality.HIGH: 1,
    Criticality.MEDIUM: 2,
    Criticality.LOW: 3,
}


def _like(q: str) -> str:
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


# --------------------------------------------------------------- normalization
def _normalized(
    asset_type: AssetType, name: str, url: str | None, ip: str | None
) -> tuple[str, str | None, str | None, str]:
    """Return (name, url, ip, natural_key) or raise ValidationFailed."""
    try:
        url = normalize_url(url) if url else None
        ip = normalize_ip(ip) if ip else None
        if asset_type in (AssetType.DOMAIN, AssetType.SUBDOMAIN):
            name = normalize_hostname(name)
        elif asset_type == AssetType.HOST:
            name = normalize_ip(name, "name") if is_ip(name) else normalize_hostname(name)
        elif asset_type == AssetType.IP_ADDRESS:
            if is_ip(name):
                name = normalize_ip(name, "name")
                if ip and ip != name:
                    raise NormalizationError("ip_address", "Does not match the asset name.")
                ip = name
            elif not ip:
                raise NormalizationError("ip_address", "An IP address asset needs an IP address.")
    except NormalizationError as exc:
        raise ValidationFailed(
            exc.message, details=[{"loc": ["body", exc.field], "msg": exc.message}]
        ) from exc
    return name, url, ip, asset_natural_key(asset_type, name, url, ip)


def _check_unique(
    db: Session,
    assessment_id: uuid.UUID,
    asset_type: AssetType,
    key: str,
    exclude: uuid.UUID | None,
) -> None:
    stmt = select(Asset.id, Asset.name).where(
        Asset.assessment_id == assessment_id,
        Asset.asset_type == asset_type,
        Asset.natural_key == key,
    )
    if exclude:
        stmt = stmt.where(Asset.id != exclude)
    existing = db.execute(stmt).first()
    if existing:
        raise ConflictError(
            f"This assessment already has this {human(asset_type)}: “{existing.name}”.",
            details={"existing_asset_id": str(existing.id)},
        )


# ------------------------------------------------------------------ read model
def _finding_counts(db: Session, asset_ids: list[uuid.UUID]) -> dict[uuid.UUID, SeverityCounts]:
    out: dict[uuid.UUID, dict[str, int]] = defaultdict(dict)
    if asset_ids:
        rows = db.execute(
            select(Vulnerability.asset_id, Vulnerability.severity, func.count())
            .where(
                Vulnerability.asset_id.in_(asset_ids),
                Vulnerability.duplicate_of_id.is_(None),
                Vulnerability.status.in_(ACTIVE_FINDING_STATUSES),
            )
            .group_by(Vulnerability.asset_id, Vulnerability.severity)
        )
        for aid, sev, n in rows:
            out[aid][sev.value] = n
    return {aid: SeverityCounts(**out.get(aid, {})) for aid in asset_ids}


def _relationship_counts(db: Session, asset_ids: list[uuid.UUID]) -> dict[uuid.UUID, int]:
    counts: dict[uuid.UUID, int] = defaultdict(int)
    if asset_ids:
        for col in (AssetRelationship.source_asset_id, AssetRelationship.target_asset_id):
            for aid, n in db.execute(
                select(col, func.count()).where(col.in_(asset_ids)).group_by(col)
            ):
                counts[aid] += n
    return counts


def _caps_by_assessment(
    db: Session, p: Principal, org: Organization, assessments: list[Assessment]
) -> dict[uuid.UUID, Capabilities]:
    ids = [a.id for a in assessments]
    roles = (
        dict(
            db.execute(
                select(AssessmentMember.assessment_id, AssessmentMember.role).where(
                    AssessmentMember.user_id == p.user.id, AssessmentMember.assessment_id.in_(ids)
                )
            ).all()
        )
        if ids
        else {}
    )
    writable = can_write_org(p, org)
    return {
        a.id: capabilities(
            writable=writable, org_wide=p.org_wide, role=roles.get(a.id), status=a.status
        )
        for a in assessments
    }


def _out(
    a: Asset, assessment_name: str, counts: SeverityCounts, rels: int, caps: Capabilities
) -> dict[str, Any]:
    return dict(
        id=a.id,
        assessment_id=a.assessment_id,
        assessment_name=assessment_name,
        name=a.name,
        asset_type=a.asset_type,
        environment=a.environment,
        ip_address=a.ip_address,
        url=a.url,
        technology=a.technology or [],
        business_criticality=a.business_criticality,
        exposure=a.exposure,
        description=a.description,
        source=a.source,
        created_at=as_utc(a.created_at),
        updated_at=as_utc(a.updated_at),
        findings=counts,
        findings_total=sum(counts.model_dump().values()),
        relationship_count=rels,
        permissions=AssetPermissions(edit=caps.manage_assets, delete=caps.delete_assets),
    )


def resolve_asset(db: Session, p: Principal, asset_id: uuid.UUID) -> tuple[Asset, AssessmentAccess]:
    asset = db.get(Asset, asset_id)
    if asset is None:
        raise NotFoundError("Asset not found.")
    try:
        acc = resolve_assessment(db, p, asset.assessment_id)
    except NotFoundError as exc:
        raise NotFoundError("Asset not found.") from exc
    return asset, acc


def get_detail(db: Session, p: Principal, asset_id: uuid.UUID) -> AssetDetail:
    asset, acc = resolve_asset(db, p, asset_id)
    return _detail(db, asset, acc)


def _detail(db: Session, asset: Asset, acc: AssessmentAccess) -> AssetDetail:
    rels: list[RelationshipOut] = []
    rows = db.execute(
        select(AssetRelationship, Asset)
        .join(
            Asset,
            or_(
                (AssetRelationship.source_asset_id == asset.id)
                & (Asset.id == AssetRelationship.target_asset_id),
                (AssetRelationship.target_asset_id == asset.id)
                & (Asset.id == AssetRelationship.source_asset_id),
            ),
        )
        .where(
            or_(
                AssetRelationship.source_asset_id == asset.id,
                AssetRelationship.target_asset_id == asset.id,
            )
        )
        .order_by(AssetRelationship.relationship_type, Asset.name)
    ).all()
    for rel, other in rows:
        rels.append(
            RelationshipOut(
                id=rel.id,
                relationship_type=rel.relationship_type,
                direction="outgoing" if rel.source_asset_id == asset.id else "incoming",
                other=AssetRef(id=other.id, name=other.name, asset_type=other.asset_type),
            )
        )
    counts = _finding_counts(db, [asset.id])[asset.id]
    return AssetDetail(
        **_out(asset, acc.assessment.name, counts, len(rels), acc.caps), relationships=rels
    )


def list_assets(
    db: Session,
    p: Principal,
    workspace_id: uuid.UUID,
    *,
    assessment_id: uuid.UUID | None = None,
    q: str | None = None,
    asset_type: list[AssetType] | None = None,
    criticality: list[Criticality] | None = None,
    exposure: list | None = None,
    sort: str = "name",
    page: int = 1,
    page_size: int = 25,
) -> Page[AssetOut]:
    org = get_readable_org(db, p, workspace_id)
    page_size = min(max(page_size, 1), MAX_PAGE_SIZE)
    page = max(page, 1)

    a_stmt = select(Assessment).where(Assessment.organization_id == org.id)
    visible = visible_assessment_ids(db, p, org)
    if visible is not None:
        a_stmt = a_stmt.where(Assessment.id.in_(visible or {uuid.UUID(int=0)}))
    if assessment_id is not None:
        a_stmt = a_stmt.where(Assessment.id == assessment_id)
    assessments = db.scalars(a_stmt).all()
    if assessment_id is not None and not assessments:
        raise NotFoundError("Assessment not found.")
    names = {a.id: a.name for a in assessments}

    active = (
        select(Vulnerability.asset_id, func.count().label("n"))
        .where(
            Vulnerability.assessment_id.in_(list(names) or [uuid.UUID(int=0)]),
            Vulnerability.duplicate_of_id.is_(None),
            Vulnerability.status.in_(ACTIVE_FINDING_STATUSES),
            Vulnerability.asset_id.is_not(None),
        )
        .group_by(Vulnerability.asset_id)
        .subquery()
    )
    stmt = (
        select(Asset)
        .outerjoin(active, active.c.asset_id == Asset.id)
        .where(Asset.assessment_id.in_(list(names) or [uuid.UUID(int=0)]))
    )
    if q and q.strip():
        pat = _like(q.strip())
        stmt = stmt.where(
            or_(
                Asset.name.ilike(pat, escape="\\"),
                Asset.url.ilike(pat, escape="\\"),
                Asset.ip_address.ilike(pat, escape="\\"),
                Asset.description.ilike(pat, escape="\\"),
            )
        )
    if asset_type:
        stmt = stmt.where(Asset.asset_type.in_(asset_type))
    if criticality:
        stmt = stmt.where(Asset.business_criticality.in_(criticality))
    if exposure:
        stmt = stmt.where(Asset.exposure.in_(exposure))
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0

    crit_rank = case({c: r for c, r in CRITICALITY_RANK.items()}, value=Asset.business_criticality)
    order = {
        "name": (func.lower(Asset.name), Asset.id),
        "type": (Asset.asset_type, func.lower(Asset.name)),
        "criticality": (crit_rank, func.lower(Asset.name)),
        "findings": (func.coalesce(active.c.n, 0).desc(), func.lower(Asset.name)),
        "updated": (Asset.updated_at.desc(), Asset.id),
    }.get(sort)
    if order is None:
        raise ValidationFailed("sort must be one of name, type, criticality, findings, updated.")
    rows = db.scalars(stmt.order_by(*order).offset((page - 1) * page_size).limit(page_size)).all()

    ids = [r.id for r in rows]
    counts = _finding_counts(db, ids)
    rels = _relationship_counts(db, ids)
    caps = _caps_by_assessment(
        db, p, org, [a for a in assessments if a.id in {r.assessment_id for r in rows}]
    )
    items = [
        AssetOut(
            **_out(
                r, names[r.assessment_id], counts[r.id], rels.get(r.id, 0), caps[r.assessment_id]
            )
        )
        for r in rows
    ]
    return Page[AssetOut](items=items, total=total, page=page, page_size=page_size)


# ---------------------------------------------------------------------- writes
def create_asset(db: Session, p: Principal, data: AssetCreate) -> AssetDetail:
    acc = resolve_assessment(db, p, data.assessment_id)
    acc.require("manage_assets", "You do not have permission to add assets to this assessment.")
    name, url, ip, key = _normalized(data.asset_type, data.name, data.url, data.ip_address)
    _check_unique(db, acc.assessment.id, data.asset_type, key, None)
    asset = Asset(
        assessment_id=acc.assessment.id,
        name=name,
        asset_type=data.asset_type,
        environment=data.environment,
        ip_address=ip,
        url=url,
        technology=normalize_technology(data.technology),
        business_criticality=data.business_criticality,
        exposure=data.exposure,
        description=data.description,
        natural_key=key,
        source=FindingSource.MANUAL,
    )
    db.add(asset)
    db.flush()
    audit.record(
        db,
        organization_id=acc.org.id,
        assessment_id=acc.assessment.id,
        actor=p.user,
        action="asset.created",
        entity_type="asset",
        entity_id=asset.id,
        summary=f"Added {human(asset.asset_type)} “{asset.name}”",
        details={
            "asset_type": asset.asset_type.value,
            "criticality": asset.business_criticality.value,
        },
        ip_address=p.ip,
    )
    db.flush()
    return _detail(db, asset, acc)


def _fmt(v: Any) -> Any:
    if isinstance(v, list):
        return v
    return getattr(v, "value", v)


def update_asset(db: Session, p: Principal, asset_id: uuid.UUID, data: AssetUpdate) -> AssetDetail:
    asset, acc = resolve_asset(db, p, asset_id)
    acc.require("manage_assets", "You do not have permission to edit assets in this assessment.")
    fields = data.model_fields_set
    for f in ("name", "asset_type", "business_criticality", "exposure", "technology"):
        if f in fields and getattr(data, f) is None:
            raise ValidationFailed(
                f"{f} cannot be null.", details=[{"loc": ["body", f], "msg": "Required."}]
            )
    merged = {
        f: getattr(data, f) if f in fields else getattr(asset, f) for f in AssetUpdate.model_fields
    }
    name, url, ip, key = _normalized(
        merged["asset_type"], merged["name"], merged["url"], merged["ip_address"]
    )
    merged.update(
        name=name,
        url=url,
        ip_address=ip,
        technology=normalize_technology(merged["technology"] or []),
    )
    _check_unique(db, asset.assessment_id, merged["asset_type"], key, asset.id)

    changes: dict[str, Any] = {}
    for f, new in merged.items():
        old = getattr(asset, f)
        if new != old:
            changes[f] = (
                {"changed": True} if f == "description" else {"from": _fmt(old), "to": _fmt(new)}
            )
            setattr(asset, f, new)
    asset.natural_key = key
    if changes:
        audit.record(
            db,
            organization_id=acc.org.id,
            assessment_id=asset.assessment_id,
            actor=p.user,
            action="asset.updated",
            entity_type="asset",
            entity_id=asset.id,
            summary=f"Updated asset “{asset.name}” ({', '.join(sorted(changes))})",
            details={"changes": changes},
            ip_address=p.ip,
        )
    db.flush()
    db.refresh(asset)
    return _detail(db, asset, acc)


def delete_asset(db: Session, p: Principal, asset_id: uuid.UUID, *, detach: bool) -> None:
    asset, acc = resolve_asset(db, p, asset_id)
    acc.require("delete_assets", "Only leads and managers can delete assets.")
    from app.services.attackgraph.graph import prune_derived_nodes

    prune_derived_nodes(db, asset_ids=[asset.id])  # builder-drawn, untouched
    findings = db.scalar(select(func.count()).where(Vulnerability.asset_id == asset.id)) or 0
    nodes = db.scalar(select(func.count()).where(AttackGraphNode.asset_id == asset.id)) or 0
    if (findings or nodes) and not detach:
        raise ConflictError(
            f"“{asset.name}” is linked to {findings} finding(s) and {nodes} attack-graph node(s). "
            "Delete with detach to keep them without an asset.",
            details={"findings": findings, "graph_nodes": nodes},
        )
    if findings:
        # Per finding, not a bulk UPDATE: the fingerprint includes the asset and
        # each finding's history must show why its asset disappeared.
        for v in db.scalars(select(Vulnerability).where(Vulnerability.asset_id == asset.id)):
            v.asset_id = None
            v.fingerprint = fingerprint_for(v)
            audit.record(
                db,
                organization_id=acc.org.id,
                assessment_id=asset.assessment_id,
                actor=p.user,
                action="vulnerability.updated",
                entity_type="vulnerability",
                entity_id=v.id,
                summary=f"{v.finding_ref}: asset “{asset.name}” deleted; finding kept without it",
                details={"changes": {"asset_id": {"from": str(asset.id), "to": None}}},
                ip_address=p.ip,
            )
        db.flush()
    if nodes:
        db.execute(
            update(AttackGraphNode)
            .where(AttackGraphNode.asset_id == asset.id)
            .values(asset_id=None)
        )
    audit.record(
        db,
        organization_id=acc.org.id,
        assessment_id=asset.assessment_id,
        actor=p.user,
        action="asset.deleted",
        entity_type="asset",
        entity_id=asset.id,
        summary=f"Deleted asset “{asset.name}”",
        details={
            "name": asset.name,
            "asset_type": asset.asset_type.value,
            "findings_detached": findings,
            "graph_nodes_detached": nodes,
        },
        ip_address=p.ip,
    )
    db.execute(
        delete(AssetRelationship).where(
            or_(
                AssetRelationship.source_asset_id == asset.id,
                AssetRelationship.target_asset_id == asset.id,
            )
        )
    )
    db.delete(asset)
    db.flush()


# --------------------------------------------------------------- relationships
def add_relationship(db: Session, p: Principal, data: RelationshipCreate) -> AssetDetail:
    source, acc = resolve_asset(db, p, data.source_asset_id)
    target = db.get(Asset, data.target_asset_id)
    if target is None or target.assessment_id != source.assessment_id:
        # Same answer for "missing" and "other assessment": no cross-tenant probing.
        raise ValidationFailed(
            "Both assets must belong to the same assessment.",
            details=[
                {"loc": ["body", "target_asset_id"], "msg": "Not an asset of this assessment."}
            ],
        )
    acc.require("manage_assets", "You do not have permission to change asset relationships.")
    if source.id == target.id:
        raise ValidationFailed("An asset cannot be related to itself.")
    exists = db.scalar(
        select(AssetRelationship.id).where(
            AssetRelationship.source_asset_id == source.id,
            AssetRelationship.target_asset_id == target.id,
            AssetRelationship.relationship_type == data.relationship_type,
        )
    )
    if exists:
        raise ConflictError("This relationship already exists.")
    rel = AssetRelationship(
        assessment_id=source.assessment_id,
        source_asset_id=source.id,
        target_asset_id=target.id,
        relationship_type=data.relationship_type,
    )
    db.add(rel)
    db.flush()
    audit.record(
        db,
        organization_id=acc.org.id,
        assessment_id=source.assessment_id,
        actor=p.user,
        action="asset.relationship_added",
        entity_type="asset_relationship",
        entity_id=rel.id,
        summary=f"Linked “{source.name}” {human(data.relationship_type)} “{target.name}”",
        ip_address=p.ip,
    )
    db.flush()
    return _detail(db, source, acc)


def remove_relationship(db: Session, p: Principal, relationship_id: uuid.UUID) -> None:
    rel = db.get(AssetRelationship, relationship_id)
    if rel is None:
        raise NotFoundError("Relationship not found.")
    source, acc = resolve_asset(db, p, rel.source_asset_id)
    acc.require("manage_assets", "You do not have permission to change asset relationships.")
    target = db.get(Asset, rel.target_asset_id)
    audit.record(
        db,
        organization_id=acc.org.id,
        assessment_id=rel.assessment_id,
        actor=p.user,
        action="asset.relationship_removed",
        entity_type="asset_relationship",
        entity_id=rel.id,
        summary=(
            f"Unlinked “{source.name}” {human(rel.relationship_type)} "
            f"“{target.name if target else '?'}”"
        ),
        ip_address=p.ip,
    )
    db.delete(rel)
    db.flush()


def asset_graph(db: Session, p: Principal, assessment_id: uuid.UUID) -> AssetGraph:
    acc = resolve_assessment(db, p, assessment_id)
    assets = db.scalars(
        select(Asset)
        .where(Asset.assessment_id == assessment_id)
        .order_by(Asset.asset_type, Asset.name)
        .limit(GRAPH_NODE_LIMIT + 1)
    ).all()
    truncated = len(assets) > GRAPH_NODE_LIMIT
    assets = assets[:GRAPH_NODE_LIMIT]
    ids = {a.id for a in assets}
    counts = _finding_counts(db, list(ids))
    edges = [
        GraphEdge(
            id=r.id,
            source=r.source_asset_id,
            target=r.target_asset_id,
            relationship_type=r.relationship_type,
        )
        for r in db.scalars(
            select(AssetRelationship).where(AssetRelationship.assessment_id == assessment_id)
        )
        if r.source_asset_id in ids and r.target_asset_id in ids
    ]
    nodes = [
        GraphNode(
            id=a.id,
            name=a.name,
            asset_type=a.asset_type,
            business_criticality=a.business_criticality,
            exposure=a.exposure,
            findings=counts[a.id],
            findings_total=sum(counts[a.id].model_dump().values()),
        )
        for a in assets
    ]
    return AssetGraph(
        assessment_id=assessment_id,
        nodes=nodes,
        edges=edges,
        truncated=truncated,
        can_edit=acc.caps.manage_assets,
    )
