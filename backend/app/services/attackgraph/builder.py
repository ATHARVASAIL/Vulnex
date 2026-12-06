"""Graph builder: draws the attack graph from the assessment's own records.

What it draws (all relationships are origin "rule", **unverified**; a rule is
not a test, and every explanation says which rule made it):

Nodes
* an asset node for each asset that has a drawn finding, is rated critical or
  internet-facing, or is directly related to one of those; internet-facing
  assets are entry points;
* an impact node "Potential compromise of <asset>" for each critical asset —
  these are the sensitive resources paths lead to;
* a "Signed-in user of <asset>" node where an asset has authorization or
  privilege weaknesses (they need a session);
* a vulnerability node for each live finding (not a false positive, fixed,
  closed or merged duplicate) rated medium or higher that has an asset, most
  severe first, up to 1,000 per build.

Relationships (edges point the way an attacker could move)
* recorded asset relationships: hosts / resolves to / depends on → "reaches";
  exposes → "exposes"; "A trusts B" → B "leads to" A;
* asset → each of its findings: "exposes" (authorization and privilege
  weaknesses are reached through the signed-in user instead);
* authentication weaknesses (e.g. CWE-287/306/798) and session-riding client
  weaknesses (XSS, CSRF) → "authenticates as" the asset's signed-in user;
* asset → its signed-in user: "authenticates as", assuming an ordinary account
  can be obtained (low confidence; delete it when that is not true);
* signed-in user → authorization / privilege weaknesses (e.g. CWE-639/862,
  OWASP A01, API1): "exploits";
* authorization, privilege, injection and SSRF weaknesses on a critical asset
  → "leads to" its impact node;
* injection and SSRF weaknesses → "grants access to" what the asset depends
  on, hosts or exposes (that asset's impact node when it is critical).

Weakness classes come from the CWE, else the OWASP category (not A03:2021,
which mixes XSS with server-side injection). Nothing is inferred from titles.

The builder never touches analyst work: items are identified by a stable key;
an analyst's deletion is remembered (suppressed) until they restore it;
builder-made items an analyst edited or validated are left alone; and only
builder-made items that are untouched and no longer backed by the data are
removed on a rebuild.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field

from sqlalchemy import delete, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models import (
    Assessment,
    Asset,
    AssetRelationship,
    AttackGraphNode,
    AttackGraphRelationship,
    GraphSuppression,
    RelationshipEvidence,
    Vulnerability,
)
from app.models.enums import (
    SEVERITY_ORDER,
    AssetRelationshipType,
    AssetType,
    Confidence,
    Criticality,
    Exposure,
    GraphNodeType,
    GraphRelationshipType,
    RelationshipOrigin,
    Severity,
    ValidationStatus,
)
from app.schemas.attack_graph import BuildOut
from app.services.access import Principal, resolve_assessment
from app.services.attackgraph.graph import MAX_NODES, MAX_RELATIONSHIPS, _record
from app.services.attackgraph.paths import NOT_LIVE

MAX_BUILD_FINDINGS = 1_000
DRAWN_SEVERITIES = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM)
_SEV_RANK = {s: i for i, s in enumerate(SEVERITY_ORDER)}
RULE_NOTE = "VULNEX rule; not tested."

# ---------------------------------------------------------- weakness classes
AUTH, CLIENT, AUTHZ, ESCALATE, INJECT, SSRF = (
    "authentication",
    "session-riding",
    "authorization",
    "privilege",
    "injection",
    "server-side request forgery",
)
_CWE_CLASS: dict[int, str] = {}
for _cls, _ids in (
    (
        AUTH,
        (
            259,
            287,
            288,
            290,
            294,
            302,
            304,
            306,
            307,
            308,
            321,
            384,
            521,
            522,
            523,
            613,
            620,
            640,
            798,
            1390,
            1391,
            1392,
            1393,
        ),
    ),
    (CLIENT, (79, 80, 83, 87, 346, 352, 1021)),
    (AUTHZ, (284, 285, 425, 566, 639, 862, 863, 915)),
    (ESCALATE, (250, 266, 269, 274, 648)),
    (
        INJECT,
        (
            22,
            23,
            35,
            36,
            73,
            77,
            78,
            88,
            89,
            90,
            94,
            95,
            96,
            97,
            98,
            434,
            470,
            502,
            564,
            611,
            643,
            652,
            917,
            943,
            1336,
        ),
    ),
    (SSRF, (918,)),
):
    for _i in _ids:
        _CWE_CLASS[_i] = _cls

_OWASP_CLASS = {
    # OWASP Top 10 2021 (default for "Axx"). A03:2021 is left out on purpose:
    # it groups XSS with server-side injection, so only a CWE can tell them apart.
    ("A", 1, 2021): AUTHZ,
    ("A", 7, 2021): AUTH,
    ("A", 10, 2021): SSRF,
    # OWASP Top 10 2017
    ("A", 1, 2017): INJECT,
    ("A", 2, 2017): AUTH,
    ("A", 5, 2017): AUTHZ,
    ("A", 7, 2017): CLIENT,
    ("A", 8, 2017): INJECT,
    # OWASP API Security Top 10 2023 (default for "APIx")
    ("API", 1, 2023): AUTHZ,
    ("API", 2, 2023): AUTH,
    ("API", 3, 2023): AUTHZ,
    ("API", 5, 2023): AUTHZ,
    ("API", 7, 2023): SSRF,
    # 2019
    ("API", 1, 2019): AUTHZ,
    ("API", 2, 2019): AUTH,
    ("API", 5, 2019): AUTHZ,
    ("API", 8, 2019): INJECT,
}
_OWASP_RE = re.compile(r"^\s*(API|A)\s*0*(\d{1,2})\s*(?::\s*(\d{4}))?", re.IGNORECASE)
_CWE_RE = re.compile(r"(\d{1,5})")


def weakness_class(cwe: str | None, owasp: str | None) -> str | None:
    if cwe:
        m = _CWE_RE.search(cwe)
        if m and int(m.group(1)) in _CWE_CLASS:
            return _CWE_CLASS[int(m.group(1))]
    if owasp:
        m = _OWASP_RE.match(owasp)
        if m:
            kind, num = m.group(1).upper(), int(m.group(2))
            year = int(m.group(3)) if m.group(3) else (2023 if kind == "API" else 2021)
            return _OWASP_CLASS.get((kind, num, year))
    return None


# ------------------------------------------------------------------- plans
_NODE_TYPE = {
    AssetType.DOMAIN: GraphNodeType.DOMAIN,
    AssetType.SUBDOMAIN: GraphNodeType.DOMAIN,
    AssetType.IP_ADDRESS: GraphNodeType.HOST,
    AssetType.HOST: GraphNodeType.HOST,
    AssetType.API: GraphNodeType.API,
    AssetType.ENDPOINT: GraphNodeType.ENDPOINT,
    AssetType.WEB_APPLICATION: GraphNodeType.ASSET,
    AssetType.MOBILE_APPLICATION: GraphNodeType.ASSET,
    AssetType.CLOUD_RESOURCE: GraphNodeType.ASSET,
}
_TOPO_VERB = {
    AssetRelationshipType.HOSTS: "hosts",
    AssetRelationshipType.RESOLVES_TO: "resolves to",
    AssetRelationshipType.DEPENDS_ON: "depends on",
    AssetRelationshipType.EXPOSES: "exposes",
}


@dataclass
class NodePlan:
    key: str
    node_type: GraphNodeType
    label: str
    asset_id: uuid.UUID | None = None
    vulnerability_id: uuid.UUID | None = None
    entry: bool = False
    sensitive: bool = False


@dataclass
class RelPlan:
    key: str
    source: str
    target: str
    rtype: GraphRelationshipType
    explanation: str
    confidence: Confidence


@dataclass
class Plan:
    nodes: dict[str, NodePlan] = field(default_factory=dict)
    rels: dict[str, RelPlan] = field(default_factory=dict)
    findings_drawn: int = 0
    findings_not_drawn: int = 0
    findings_without_asset: int = 0
    findings_below_medium: int = 0

    def rel(self, kind, src, tgt, rtype, explanation, confidence) -> None:
        key = f"{kind}:{src}>{tgt}"
        if src in self.nodes and tgt in self.nodes and key not in self.rels:
            self.rels[key] = RelPlan(key, src, tgt, rtype, explanation[:4000], confidence)


def plan_graph(db: Session, assessment_id: uuid.UUID) -> Plan:
    plan = Plan()
    assets = {
        a.id: a
        for a in db.execute(
            select(
                Asset.id, Asset.name, Asset.asset_type, Asset.business_criticality, Asset.exposure
            ).where(Asset.assessment_id == assessment_id)
        ).all()
    }
    arels = db.execute(
        select(
            AssetRelationship.source_asset_id,
            AssetRelationship.target_asset_id,
            AssetRelationship.relationship_type,
        ).where(AssetRelationship.assessment_id == assessment_id)
    ).all()
    live = db.execute(
        select(
            Vulnerability.id,
            Vulnerability.finding_ref,
            Vulnerability.title,
            Vulnerability.severity,
            Vulnerability.asset_id,
            Vulnerability.cwe,
            Vulnerability.owasp_category,
        ).where(
            Vulnerability.assessment_id == assessment_id,
            Vulnerability.duplicate_of_id.is_(None),
            Vulnerability.status.not_in(NOT_LIVE),
        )
    ).all()
    candidates = []
    for v in live:
        if v.severity not in DRAWN_SEVERITIES:
            plan.findings_below_medium += 1
        elif v.asset_id is None or v.asset_id not in assets:
            plan.findings_without_asset += 1
        else:
            candidates.append(v)
    candidates.sort(key=lambda v: (_SEV_RANK[v.severity], len(v.finding_ref), v.finding_ref))
    drawn = candidates[:MAX_BUILD_FINDINGS]
    plan.findings_drawn = len(drawn)
    plan.findings_not_drawn = len(candidates) - len(drawn)

    with_findings = {v.asset_id for v in drawn}
    core = {
        aid
        for aid, a in assets.items()
        if aid in with_findings
        or a.business_criticality == Criticality.CRITICAL
        or a.exposure == Exposure.INTERNET
    }
    shown = set(core)
    for s, t, _ in arels:
        if s in core or t in core:
            shown.update((s, t))

    def akey(aid):
        return f"asset:{aid}"

    def ikey(aid):
        return f"impact:{aid}"

    def rkey(aid):
        return f"role:{aid}"

    def fkey(vid):
        return f"finding:{vid}"

    # Assets in a stable order (critical first, then by name) so a capped
    # build keeps the most important ones.
    crit_rank = {
        Criticality.CRITICAL: 0,
        Criticality.HIGH: 1,
        Criticality.MEDIUM: 2,
        Criticality.LOW: 3,
    }
    for aid in sorted(
        shown, key=lambda i: (crit_rank[assets[i].business_criticality], assets[i].name, str(i))
    ):
        a = assets[aid]
        plan.nodes[akey(aid)] = NodePlan(
            akey(aid),
            _NODE_TYPE[a.asset_type],
            a.name[:300],
            asset_id=aid,
            entry=a.exposure == Exposure.INTERNET,
        )
        if a.business_criticality == Criticality.CRITICAL:
            plan.nodes[ikey(aid)] = NodePlan(
                ikey(aid),
                GraphNodeType.IMPACT,
                f"Potential compromise of {a.name}"[:300],
                asset_id=aid,
                sensitive=True,
            )
    classes = {v.id: weakness_class(v.cwe, v.owasp_category) for v in drawn}
    for v in drawn:
        if classes[v.id] in (AUTHZ, ESCALATE):
            a = assets[v.asset_id]
            plan.nodes.setdefault(
                rkey(v.asset_id),
                NodePlan(
                    rkey(v.asset_id),
                    GraphNodeType.USER_ROLE,
                    f"Signed-in user of {a.name}"[:300],
                    asset_id=v.asset_id,
                ),
            )
    for v in drawn:
        plan.nodes[fkey(v.id)] = NodePlan(
            fkey(v.id),
            GraphNodeType.VULNERABILITY,
            f"{v.finding_ref} · {v.title}"[:300],
            vulnerability_id=v.id,
        )

    # -- relationships
    downstream: dict[uuid.UUID, list[tuple[uuid.UUID, str]]] = {}
    for s, t, rt in arels:
        if s not in shown or t not in shown:
            continue
        S, T = assets[s].name, assets[t].name
        if rt == AssetRelationshipType.TRUSTS:
            plan.rel(
                f"topo:{rt.value}",
                akey(t),
                akey(s),
                GraphRelationshipType.LEADS_TO,
                f"{S} trusts {T} (recorded asset relationship), so whoever controls {T} may be "
                f"able to act on {S}. {RULE_NOTE}",
                Confidence.LOW,
            )
            continue
        verb = _TOPO_VERB[rt]
        downstream.setdefault(s, []).append((t, verb))
        plan.rel(
            f"topo:{rt.value}",
            akey(s),
            akey(t),
            GraphRelationshipType.EXPOSES
            if rt == AssetRelationshipType.EXPOSES
            else GraphRelationshipType.REACHES,
            f"Recorded asset relationship: {S} {verb} {T}, so someone who reaches {S} may be "
            f"able to reach {T}. {RULE_NOTE}",
            Confidence.MEDIUM,
        )
    for v in drawn:
        a = assets[v.asset_id]
        cls = classes[v.id]
        f = fkey(v.id)
        sev = v.severity.value
        if cls not in (AUTHZ, ESCALATE):
            # Authorization and privilege weaknesses are reached through the
            # signed-in user (below), not straight from the asset.
            plan.rel(
                "on",
                akey(v.asset_id),
                f,
                GraphRelationshipType.EXPOSES,
                f"{v.finding_ref} ({sev}) was reported on {a.name}. Whether it can be exploited "
                "from there has not been checked.",
                Confidence.HIGH,
            )
        role = rkey(v.asset_id)
        if cls in (AUTH, CLIENT) and role in plan.nodes:
            what = (
                "an authentication weakness; exploiting it may give a session without valid "
                "credentials"
                if cls == AUTH
                else "a client-side weakness that may let an attacker act in a signed-in "
                "user's session"
            )
            plan.rel(
                "auth",
                f,
                role,
                GraphRelationshipType.AUTHENTICATES_AS,
                f"{v.finding_ref} ({v.title}) is {what} on {a.name}. {RULE_NOTE}",
                Confidence.LOW,
            )
        if cls in (AUTHZ, ESCALATE):
            plan.rel(
                "account",
                akey(v.asset_id),
                role,
                GraphRelationshipType.AUTHENTICATES_AS,
                f"Assumes an ordinary account on {a.name} can be obtained (for example by "
                "self-registration). Delete this relationship if accounts can't be obtained. "
                f"{RULE_NOTE}",
                Confidence.LOW,
            )
            plan.rel(
                "authz",
                role,
                f,
                GraphRelationshipType.EXPLOITS
                if cls == AUTHZ
                else GraphRelationshipType.ESCALATES_TO,
                f"{v.finding_ref} ({v.title}) is {'an' if cls == AUTHZ else 'a'} {cls} weakness "
                f"that needs a signed-in session on {a.name}. {RULE_NOTE}",
                Confidence.MEDIUM,
            )
        if (
            cls in (AUTHZ, ESCALATE, INJECT, SSRF)
            and a.business_criticality == Criticality.CRITICAL
        ):
            plan.rel(
                "impact",
                f,
                ikey(v.asset_id),
                GraphRelationshipType.LEADS_TO,
                f"{v.finding_ref} is {'an' if cls in (AUTHZ, INJECT) else 'a'} {cls} weakness on "
                f"{a.name}, which is rated critical; exploiting it may compromise {a.name}'s data "
                f"or functions. {RULE_NOTE}",
                Confidence.MEDIUM,
            )
        if cls in (INJECT, SSRF):
            for t, verb in downstream.get(v.asset_id, []):
                b = assets[t]
                target = ikey(t) if b.business_criticality == Criticality.CRITICAL else akey(t)
                plan.rel(
                    "reach",
                    f,
                    target,
                    GraphRelationshipType.GRANTS_ACCESS_TO,
                    f"{v.finding_ref} is {'an' if cls == INJECT else 'a'} {cls} weakness on "
                    f"{a.name}, and {a.name} {verb} {b.name} (recorded asset relationship), so "
                    f"it may reach {b.name}. {RULE_NOTE}",
                    Confidence.LOW,
                )
    return plan


def _insert_all(db: Session, rows: list) -> int:
    """Insert in one go; if a concurrent writer got there first (unique key),
    retry one by one and skip the rows that now exist."""
    if not rows:
        return 0
    try:
        with db.begin_nested():
            db.add_all(rows)
            db.flush()
        return len(rows)
    except IntegrityError:
        pass
    done = 0
    for row in rows:
        try:
            with db.begin_nested():
                db.add(_clone(row))
                db.flush()
            done += 1
        except IntegrityError:
            continue
    return done


def _clone(row):
    cls = type(row)
    cols = {c.key: getattr(row, c.key) for c in cls.__table__.columns if c.key != "id"}
    return cls(**cols)


def _insert_nodes(
    db: Session,
    assessment_id: uuid.UUID,
    pending: list[tuple[str, NodePlan, AttackGraphNode]],
    ids: dict[str, uuid.UUID],
) -> int:
    if not pending:
        return 0
    try:
        with db.begin_nested():
            db.add_all([n for _, _, n in pending])
            db.flush()
        for key, _, n in pending:
            ids[key] = n.id
        return len(pending)
    except IntegrityError:
        pass
    # An analyst added a node for one of these findings at the same moment:
    # insert one by one and use theirs where it exists.
    done = 0
    for key, np, n in pending:
        fresh = _clone(n)
        try:
            with db.begin_nested():
                db.add(fresh)
                db.flush()
            ids[key] = fresh.id
            done += 1
        except IntegrityError:
            cond = (AttackGraphNode.assessment_id == assessment_id) & (
                AttackGraphNode.builder_key == key
            )
            if np.vulnerability_id:
                cond = cond | (AttackGraphNode.vulnerability_id == np.vulnerability_id)
            other = db.scalar(select(AttackGraphNode).where(cond))
            if other is not None:
                ids[key] = other.id
    return done


# ------------------------------------------------------------------- build
def _ev_count():
    return (
        select(func.count())
        .where(RelationshipEvidence.relationship_id == AttackGraphRelationship.id)
        .correlate(AttackGraphRelationship)
        .scalar_subquery()
    )


def _untouched_rule_rel(origin, status, evidence) -> bool:
    return (
        origin == RelationshipOrigin.RULE and status == ValidationStatus.UNVERIFIED and not evidence
    )


def build(
    db: Session, p: Principal, assessment_id: uuid.UUID, *, restore_removed: bool
) -> BuildOut:
    acc = resolve_assessment(db, p, assessment_id)
    acc.require("edit_graph", "Only assessment leads, testers and managers can build the graph.")
    # One build at a time per assessment; analysts' edits are not blocked.
    # FOR NO KEY UPDATE: serialises the writers that take it, but doesn't block
    # the share lock an insert referencing this row takes (an audit entry),
    # which deadlocked with a change holding a finding row (Phase 8 review).
    db.execute(
        select(Assessment.id).where(Assessment.id == assessment_id).with_for_update(key_share=True)
    )

    restored = 0
    if restore_removed:
        restored = db.execute(
            delete(GraphSuppression).where(GraphSuppression.assessment_id == assessment_id)
        ).rowcount
    suppressed = set(
        db.scalars(
            select(GraphSuppression.builder_key).where(
                GraphSuppression.assessment_id == assessment_id
            )
        )
    )
    plan = plan_graph(db, assessment_id)
    out = BuildOut(
        nodes_created=0,
        nodes_updated=0,
        relationships_created=0,
        nodes_removed=0,
        relationships_removed=0,
        skipped_removed_by_analyst=0,
        findings_drawn=plan.findings_drawn,
        findings_not_drawn=plan.findings_not_drawn,
        findings_without_asset=plan.findings_without_asset,
        findings_below_medium=plan.findings_below_medium,
        restored=restored,
        limit_reached=False,
    )

    # ---- remove builder-made relationships that the data no longer backs
    stale_rels = [
        rid
        for rid, key, origin, status, ev in db.execute(
            select(
                AttackGraphRelationship.id,
                AttackGraphRelationship.builder_key,
                AttackGraphRelationship.origin,
                AttackGraphRelationship.validation_status,
                _ev_count(),
            ).where(
                AttackGraphRelationship.assessment_id == assessment_id,
                AttackGraphRelationship.builder_key.is_not(None),
            )
        ).all()
        if key not in plan.rels and _untouched_rule_rel(origin, status, ev)
    ]
    if stale_rels:
        db.execute(
            delete(AttackGraphRelationship).where(AttackGraphRelationship.id.in_(stale_rels))
        )
        out.relationships_removed = len(stale_rels)

    # ---- nodes
    # Locked for the build (well under a second): an analyst's concurrent edit
    # of a drawn node waits, so the builder can't overwrite it with stale data.
    nodes = db.scalars(
        select(AttackGraphNode)
        .where(AttackGraphNode.assessment_id == assessment_id)
        .with_for_update()
    ).all()
    by_key = {n.builder_key: n for n in nodes if n.builder_key}
    by_finding = {n.vulnerability_id: n for n in nodes if n.vulnerability_id}
    # Builder-made nodes that are untouched and no longer planned go, unless an
    # analyst connected them to something.
    for key, n in list(by_key.items()):
        if key in plan.nodes or n.edited_at is not None:
            continue
        rels = db.execute(
            select(
                AttackGraphRelationship.origin,
                AttackGraphRelationship.validation_status,
                _ev_count(),
            ).where(
                or_(
                    AttackGraphRelationship.source_node_id == n.id,
                    AttackGraphRelationship.target_node_id == n.id,
                )
            )
        ).all()
        if all(_untouched_rule_rel(*r) for r in rels):
            db.execute(
                delete(AttackGraphRelationship).where(
                    or_(
                        AttackGraphRelationship.source_node_id == n.id,
                        AttackGraphRelationship.target_node_id == n.id,
                    )
                )
            )
            db.execute(delete(AttackGraphNode).where(AttackGraphNode.id == n.id))
            out.nodes_removed += 1
            del by_key[key]
            if n.vulnerability_id:
                by_finding.pop(n.vulnerability_id, None)
    db.flush()

    node_count = (
        db.scalar(select(func.count()).where(AttackGraphNode.assessment_id == assessment_id)) or 0
    )
    ids: dict[str, uuid.UUID] = {}
    pending_nodes: list[tuple[str, NodePlan, AttackGraphNode]] = []
    for key, np in plan.nodes.items():
        existing = by_key.get(key) or (
            by_finding.get(np.vulnerability_id) if np.vulnerability_id else None
        )
        if existing is not None:
            ids[key] = existing.id
            if existing.builder_key == key and existing.edited_at is None:
                # Untouched builder nodes follow their asset or finding.
                changed = False
                for attr, val in (
                    ("label", np.label),
                    ("node_type", np.node_type),
                    ("is_entry_point", np.entry),
                    ("is_sensitive_resource", np.sensitive),
                    ("asset_id", np.asset_id),
                ):
                    if getattr(existing, attr) != val:
                        setattr(existing, attr, val)
                        changed = True
                out.nodes_updated += int(changed)
            continue
        if key in suppressed:
            out.skipped_removed_by_analyst += 1
            continue
        if node_count >= MAX_NODES:
            out.limit_reached = True
            continue
        n = AttackGraphNode(
            assessment_id=assessment_id,
            node_type=np.node_type,
            label=np.label,
            asset_id=np.asset_id,
            vulnerability_id=np.vulnerability_id,
            is_entry_point=np.entry,
            is_sensitive_resource=np.sensitive,
            properties={},
            builder_key=key,
        )
        pending_nodes.append((key, np, n))
        node_count += 1
    out.nodes_created += _insert_nodes(db, assessment_id, pending_nodes, ids)
    db.flush()

    # ---- relationships
    existing_rels = db.execute(
        select(
            AttackGraphRelationship.builder_key,
            AttackGraphRelationship.source_node_id,
            AttackGraphRelationship.target_node_id,
            AttackGraphRelationship.relationship_type,
        ).where(AttackGraphRelationship.assessment_id == assessment_id)
    ).all()
    have_keys = {k for k, *_ in existing_rels if k}
    have_pairs = {(s, t, rt) for _, s, t, rt in existing_rels}
    rel_count = len(existing_rels)
    pending_rels: list[AttackGraphRelationship] = []
    for key, rp in plan.rels.items():
        if key in have_keys:
            continue
        src, tgt = ids.get(rp.source), ids.get(rp.target)
        if src is None or tgt is None:
            continue  # an end was removed by an analyst or hit the limit
        if (src, tgt, rp.rtype) in have_pairs:
            continue  # an analyst already drew this relationship
        if key in suppressed:
            out.skipped_removed_by_analyst += 1
            continue
        if rel_count >= MAX_RELATIONSHIPS:
            out.limit_reached = True
            continue
        pending_rels.append(
            AttackGraphRelationship(
                assessment_id=assessment_id,
                source_node_id=src,
                target_node_id=tgt,
                relationship_type=rp.rtype,
                explanation=rp.explanation,
                confidence=rp.confidence,
                validation_status=ValidationStatus.UNVERIFIED,
                origin=RelationshipOrigin.RULE,
                builder_key=key,
            )
        )
        have_pairs.add((src, tgt, rp.rtype))
        rel_count += 1
    out.relationships_created += _insert_all(db, pending_rels)

    parts = [
        f"{out.nodes_created} node(s) and {out.relationships_created} relationship(s) added",
    ]
    if out.nodes_removed or out.relationships_removed:
        parts.append(
            f"{out.nodes_removed} node(s) and {out.relationships_removed} relationship(s) "
            "no longer backed by the data removed"
        )
    if out.limit_reached:
        parts.append("graph limit reached")
    _record(
        db,
        p,
        acc,
        "attack_graph.built",
        "assessment",
        assessment_id,
        "Built the attack graph from assessment data: " + "; ".join(parts),
        out.model_dump(),
    )
    db.flush()
    return out
