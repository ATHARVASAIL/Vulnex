"""Potential attack-path enumeration over stored graph relationships.

Used by the dashboard's "Potential attack paths" widget (Phase 1) and the
Attack Graph page (Phase 6). The honesty rules:

* A path's validation status is its **weakest hop**. One AI-suggested hop makes
  the whole path AI-suggested; it can never be reported as confirmed.
* A hop stored as evidence-confirmed whose evidence links are gone counts as
  analyst-validated (the service refuses to create that state; this covers
  anything that bypasses it).
* A path must pass through at least one **weakness**: a vulnerability node, or
  an "exploits" / "escalates to" relationship. Reachability alone (an internet
  host that depends on a database) is not an attack path.
* Nodes tied to a finding that is a false positive, fixed or closed are left
  out: a path through a finding that is not live is not a current path.
* Edges are only followed inside one assessment.
* Enumeration is depth-bounded, count-capped and work-capped (a budget of edge
  expansions), and only walks nodes that can still reach a sensitive resource
  within the remaining depth. Any cap sets `capped`, shown in the UI as "≥ N".
* Sensitive resources are terminal: a path stops at the first one it reaches
  (a start node may itself be sensitive; its path continues).
* Paths are never described as exploited: they are potential paths.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

import networkx as nx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import (
    Assessment,
    AttackGraphNode,
    AttackGraphRelationship,
    RelationshipEvidence,
    Vulnerability,
)
from app.models.enums import (
    SEVERITY_ORDER,
    VALIDATION_STRENGTH,
    FindingStatus,
    GraphNodeType,
    GraphRelationshipType,
    Severity,
    ValidationStatus,
)

# Findings in these states are not live, so paths through them are not current.
NOT_LIVE: tuple[FindingStatus, ...] = (
    FindingStatus.FALSE_POSITIVE,
    FindingStatus.FIXED,
    FindingStatus.CLOSED,
)
WEAKNESS_EDGES: tuple[GraphRelationshipType, ...] = (
    GraphRelationshipType.EXPLOITS,
    GraphRelationshipType.ESCALATES_TO,
)
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITY_ORDER)}  # 0 = critical

DEFAULT_MAX_DEPTH = 8
DEFAULT_CAP = 1000
DEFAULT_WORK_BUDGET = 200_000


def effective_status(status: ValidationStatus, evidence_count: int) -> ValidationStatus:
    if status == ValidationStatus.EVIDENCE_CONFIRMED and evidence_count == 0:
        return ValidationStatus.ANALYST_VALIDATED
    return status


def weakest(statuses: Iterable[ValidationStatus]) -> ValidationStatus:
    return min(statuses, key=lambda s: VALIDATION_STRENGTH[s])


@dataclass
class NodeInfo:
    id: uuid.UUID
    label: str
    node_type: GraphNodeType
    entry: bool
    target: bool
    severity: Severity | None


@dataclass
class EdgeInfo:
    id: uuid.UUID
    status: ValidationStatus  # effective
    rtype: GraphRelationshipType


@dataclass
class GraphData:
    assessment_id: uuid.UUID
    nodes: dict[uuid.UUID, NodeInfo] = field(default_factory=dict)
    edges: dict[tuple[uuid.UUID, uuid.UUID], EdgeInfo] = field(default_factory=dict)
    left_out: int = 0  # nodes of findings that are not live


@dataclass
class Path:
    assessment_id: uuid.UUID
    node_ids: list[uuid.UUID]
    relationship_ids: list[uuid.UUID]
    status: ValidationStatus
    max_severity: Severity | None
    findings: int

    @property
    def hops(self) -> int:
        return len(self.relationship_ids)


@dataclass
class PathResult:
    paths: list[Path] = field(default_factory=list)
    total: int = 0
    capped: bool = False
    by_status: dict[ValidationStatus, int] = field(
        default_factory=lambda: {s: 0 for s in ValidationStatus}
    )
    entry_points: int = 0
    sensitive_resources: int = 0
    left_out: int = 0


def load_graphs(db: Session, assessment_ids: list[uuid.UUID]) -> dict[uuid.UUID, GraphData]:
    """Columns only; one query for nodes, one for relationships."""
    graphs = {aid: GraphData(aid) for aid in assessment_ids}
    if not assessment_ids:
        return graphs
    rows = db.execute(
        select(
            AttackGraphNode.id,
            AttackGraphNode.assessment_id,
            AttackGraphNode.label,
            AttackGraphNode.node_type,
            AttackGraphNode.is_entry_point,
            AttackGraphNode.is_sensitive_resource,
            Vulnerability.status,
            Vulnerability.severity,
        )
        .outerjoin(Vulnerability, Vulnerability.id == AttackGraphNode.vulnerability_id)
        .where(AttackGraphNode.assessment_id.in_(assessment_ids))
    ).all()
    for nid, aid, label, ntype, entry, sens, vstatus, sev in rows:
        g = graphs[aid]
        if vstatus in NOT_LIVE:
            g.left_out += 1
            continue
        g.nodes[nid] = NodeInfo(
            nid,
            label,
            ntype,
            bool(entry) or ntype == GraphNodeType.ENTRY_POINT,
            bool(sens) or ntype == GraphNodeType.SENSITIVE_RESOURCE,
            sev,
        )
    # Which relationships have any evidence: one query, not one per relationship.
    with_evidence = set(
        db.scalars(
            select(RelationshipEvidence.relationship_id)
            .where(RelationshipEvidence.assessment_id.in_(assessment_ids))
            .distinct()
        )
    )
    rels = db.execute(
        select(
            AttackGraphRelationship.id,
            AttackGraphRelationship.assessment_id,
            AttackGraphRelationship.source_node_id,
            AttackGraphRelationship.target_node_id,
            AttackGraphRelationship.relationship_type,
            AttackGraphRelationship.validation_status,
        ).where(AttackGraphRelationship.assessment_id.in_(assessment_ids))
    ).all()
    for rid, aid, src, tgt, rtype, status in rels:
        g = graphs[aid]
        if src not in g.nodes or tgt not in g.nodes:
            continue  # an end is not live, or belongs elsewhere (isolation)
        eff = effective_status(status, 1 if rid in with_evidence else 0)
        cur = g.edges.get((src, tgt))
        # Keep the strongest claim when several relationships join a pair;
        # on a tie prefer a weakness edge (it is what makes a path a path).
        if (
            cur is None
            or VALIDATION_STRENGTH[eff] > VALIDATION_STRENGTH[cur.status]
            or (
                VALIDATION_STRENGTH[eff] == VALIDATION_STRENGTH[cur.status]
                and rtype in WEAKNESS_EDGES
                and cur.rtype not in WEAKNESS_EDGES
            )
        ):
            g.edges[(src, tgt)] = EdgeInfo(rid, eff, rtype)
    return graphs


def _walk(
    g: GraphData,
    out: PathResult,
    *,
    max_depth: int,
    cap: int,
    budget: dict[str, int],
    keep: int,
) -> None:
    dg = nx.DiGraph()
    dg.add_nodes_from(g.nodes)
    dg.add_edges_from(g.edges)
    entries = [n.id for n in g.nodes.values() if n.entry]
    targets = {n.id for n in g.nodes.values() if n.target}
    out.entry_points += len(entries)
    out.sensitive_resources += len(targets)
    out.left_out += g.left_out
    if not entries or not targets:
        return
    # Hop distance from every node to the nearest target (reverse BFS). Nodes
    # that cannot reach a target within the depth limit are never expanded,
    # which keeps dense subgraphs with no exit from exploding.
    dist = nx.multi_source_dijkstra_path_length(dg.reverse(copy=False), targets, cutoff=max_depth)
    for s in sorted(entries, key=lambda n: g.nodes[n].label):
        if out.capped:
            return
        if s in targets:
            # A sensitive start node: its own distance is 0; use its successors'.
            if not any(c in dist for c in dg.successors(s)):
                continue
        elif s not in dist:
            continue
        stack: list[tuple[uuid.UUID, Iterator[uuid.UUID]]] = [(s, iter(dg.successors(s)))]
        on_path = {s}
        path = [s]
        while stack and not out.capped:
            _, children = stack[-1]
            nxt = next(children, None)
            if nxt is None:
                stack.pop()
                on_path.discard(path.pop())
                continue
            budget["expansions"] += 1
            if budget["expansions"] > budget["limit"]:
                out.capped = True
                return
            depth = len(path)  # hops after taking this edge
            if nxt in on_path or nxt not in dist or depth + dist[nxt] > max_depth:
                continue
            if nxt in targets:
                full = [*path, nxt]
                edges = [g.edges[(u, v)] for u, v in zip(full, full[1:], strict=False)]
                infos = [g.nodes[n] for n in full]
                if not (
                    any(n.node_type == GraphNodeType.VULNERABILITY for n in infos)
                    or any(e.rtype in WEAKNESS_EDGES for e in edges)
                ):
                    continue  # reachability only: not an attack path
                status = weakest(e.status for e in edges)
                sevs = [n.severity for n in infos if n.severity is not None]
                out.total += 1
                out.by_status[status] += 1
                if len(out.paths) < keep:
                    out.paths.append(
                        Path(
                            assessment_id=g.assessment_id,
                            node_ids=full,
                            relationship_ids=[e.id for e in edges],
                            status=status,
                            max_severity=min(sevs, key=lambda x: SEVERITY_RANK[x])
                            if sevs
                            else None,
                            findings=len(sevs),
                        )
                    )
                if out.total >= cap:
                    out.capped = True
                continue  # sensitive resources are terminal goals
            path.append(nxt)
            on_path.add(nxt)
            stack.append((nxt, iter(dg.successors(nxt))))


def rank_key(p: Path) -> tuple:
    return (
        -VALIDATION_STRENGTH[p.status],
        SEVERITY_RANK[p.max_severity] if p.max_severity else len(SEVERITY_RANK),
        p.hops,
    )


def find_paths(
    graphs: Iterable[GraphData],
    *,
    max_depth: int = DEFAULT_MAX_DEPTH,
    cap: int = DEFAULT_CAP,
    work_budget: int = DEFAULT_WORK_BUDGET,
    keep: int | None = None,
) -> PathResult:
    """Every potential path (up to `cap`), ranked strongest first."""
    out = PathResult()
    budget = {"expansions": 0, "limit": work_budget}
    for g in graphs:
        if out.capped:
            break
        _walk(g, out, max_depth=max_depth, cap=cap, budget=budget, keep=keep or cap)
    out.paths.sort(key=rank_key)
    return out


# ---------------------------------------------------------------- dashboard
@dataclass
class PathExample:
    assessment_id: uuid.UUID
    assessment_name: str
    node_labels: list[str]
    validation_status: ValidationStatus
    hops: int


@dataclass
class AttackPathSummary:
    total: int = 0
    capped: bool = False
    by_status: dict[ValidationStatus, int] = field(
        default_factory=lambda: {s: 0 for s in ValidationStatus}
    )
    entry_points: int = 0
    sensitive_resources: int = 0
    examples: list[PathExample] = field(default_factory=list)


def summarize_attack_paths(
    db: Session,
    assessment_ids: list[uuid.UUID],
    *,
    max_depth: int = DEFAULT_MAX_DEPTH,
    cap: int = DEFAULT_CAP,
    example_limit: int = 5,
    work_budget: int = DEFAULT_WORK_BUDGET,
) -> AttackPathSummary:
    summary = AttackPathSummary()
    if not assessment_ids:
        return summary
    graphs = load_graphs(db, assessment_ids)
    res = find_paths(
        (graphs[a] for a in assessment_ids),
        max_depth=max_depth,
        cap=cap,
        work_budget=work_budget,
    )
    names = dict(
        db.execute(
            select(Assessment.id, Assessment.name).where(Assessment.id.in_(assessment_ids))
        ).all()
    )
    summary.total = res.total
    summary.capped = res.capped
    summary.by_status = res.by_status
    summary.entry_points = res.entry_points
    summary.sensitive_resources = res.sensitive_resources
    examples = sorted(res.paths, key=lambda p: (-VALIDATION_STRENGTH[p.status], p.hops))
    summary.examples = [
        PathExample(
            assessment_id=p.assessment_id,
            assessment_name=names.get(p.assessment_id, ""),
            node_labels=[graphs[p.assessment_id].nodes[n].label for n in p.node_ids],
            validation_status=p.status,
            hops=p.hops,
        )
        for p in examples[:example_limit]
    ]
    return summary
