"""Attack-path honesty rules (path engine shared by the dashboard and the graph)."""

from __future__ import annotations

import time

from app.models.enums import (
    FindingStatus,
    GraphNodeType,
    GraphRelationshipType,
    RelationshipOrigin,
    Severity,
    ValidationStatus,
)
from app.services.attack_paths import summarize_attack_paths
from app.services.attackgraph.paths import find_paths, load_graphs

V = ValidationStatus
T = GraphRelationshipType


def chain(f, a, statuses, *, origins=None, weakness=True):
    """entry → mid… → crown; the first hop "exploits" unless weakness=False."""
    nodes = [f.node(a, "entry", GraphNodeType.ENTRY_POINT, is_entry_point=True)]
    for i in range(len(statuses) - 1):
        nodes.append(f.node(a, f"mid{i}"))
    nodes.append(f.node(a, "crown", GraphNodeType.SENSITIVE_RESOURCE, is_sensitive_resource=True))
    rels = []
    for i, s in enumerate(statuses):
        origin = (origins or {}).get(i, RelationshipOrigin.ANALYST)
        rtype = T.EXPLOITS if (i == 0 and weakness) else T.LEADS_TO
        r = f.rel(a, nodes[i], nodes[i + 1], s, origin=origin, relationship_type=rtype)
        if s == V.EVIDENCE_CONFIRMED:
            f.link(r, f.evidence(a))
        rels.append(r)
    return nodes, rels


def test_path_status_is_weakest_hop(db, f):
    a = f.assessment(f.org())
    chain(f, a, [V.EVIDENCE_CONFIRMED, V.ANALYST_VALIDATED, V.EVIDENCE_CONFIRMED])
    s = summarize_attack_paths(db, [a.id])
    assert s.total == 1
    assert s.by_status[V.ANALYST_VALIDATED] == 1
    assert s.examples[0].node_labels == ["entry", "mid0", "mid1", "crown"]


def test_fully_confirmed_path_is_confirmed(db, f):
    a = f.assessment(f.org())
    chain(f, a, [V.EVIDENCE_CONFIRMED, V.EVIDENCE_CONFIRMED])
    assert summarize_attack_paths(db, [a.id]).by_status[V.EVIDENCE_CONFIRMED] == 1


def test_confirmed_hop_without_evidence_counts_as_analyst_validated(db, f):
    a = f.assessment(f.org())
    entry = f.node(a, "entry", GraphNodeType.ENTRY_POINT, is_entry_point=True)
    crown = f.node(a, "crown", GraphNodeType.SENSITIVE_RESOURCE, is_sensitive_resource=True)
    f.rel(a, entry, crown, V.EVIDENCE_CONFIRMED, relationship_type=T.EXPLOITS)  # no evidence
    s = summarize_attack_paths(db, [a.id])
    assert s.by_status[V.EVIDENCE_CONFIRMED] == 0
    assert s.by_status[V.ANALYST_VALIDATED] == 1


def test_one_ai_hop_makes_path_ai_suggested(db, f):
    a = f.assessment(f.org())
    chain(
        f,
        a,
        [V.EVIDENCE_CONFIRMED, V.AI_SUGGESTED, V.EVIDENCE_CONFIRMED],
        origins={1: RelationshipOrigin.AI},
    )
    s = summarize_attack_paths(db, [a.id])
    assert s.by_status[V.AI_SUGGESTED] == 1
    assert s.by_status[V.EVIDENCE_CONFIRMED] == 0


def test_reachability_without_a_weakness_is_not_an_attack_path(db, f):
    a = f.assessment(f.org())
    chain(f, a, [V.ANALYST_VALIDATED, V.ANALYST_VALIDATED], weakness=False)
    assert summarize_attack_paths(db, [a.id]).total == 0


def test_a_vulnerability_node_makes_it_an_attack_path(db, f):
    a = f.assessment(f.org())
    v = f.vuln(a, severity=Severity.HIGH)
    entry = f.node(a, "entry", GraphNodeType.ENTRY_POINT, is_entry_point=True)
    bug = f.node(a, "bug", GraphNodeType.VULNERABILITY, vulnerability_id=v.id)
    crown = f.node(a, "crown", GraphNodeType.SENSITIVE_RESOURCE, is_sensitive_resource=True)
    f.rel(a, entry, bug, V.UNVERIFIED, relationship_type=T.EXPOSES)
    f.rel(a, bug, crown, V.UNVERIFIED, relationship_type=T.LEADS_TO)
    res = find_paths(load_graphs(db, [a.id]).values())
    assert res.total == 1
    p = res.paths[0]
    assert p.status == V.UNVERIFIED and p.max_severity == Severity.HIGH and p.findings == 1
    assert p.node_ids == [entry.id, bug.id, crown.id] and p.hops == 2


def test_findings_that_are_not_live_break_paths(db, f):
    for status in (FindingStatus.FALSE_POSITIVE, FindingStatus.FIXED, FindingStatus.CLOSED):
        a = f.assessment(f.org())
        dead = f.vuln(a, status=status)
        entry = f.node(a, "entry", GraphNodeType.ENTRY_POINT, is_entry_point=True)
        bad = f.node(a, "vuln", GraphNodeType.VULNERABILITY, vulnerability_id=dead.id)
        crown = f.node(a, "crown", GraphNodeType.SENSITIVE_RESOURCE, is_sensitive_resource=True)
        f.rel(a, entry, bad, V.ANALYST_VALIDATED)
        f.rel(a, bad, crown, V.ANALYST_VALIDATED)
        res = find_paths(load_graphs(db, [a.id]).values())
        assert res.total == 0 and res.left_out == 1, status


def test_accepted_risk_is_still_live(db, f):
    a = f.assessment(f.org())
    v = f.vuln(a, status=FindingStatus.ACCEPTED_RISK)
    entry = f.node(a, "entry", GraphNodeType.ENTRY_POINT, is_entry_point=True)
    bug = f.node(a, "vuln", GraphNodeType.VULNERABILITY, vulnerability_id=v.id)
    crown = f.node(a, "crown", GraphNodeType.SENSITIVE_RESOURCE, is_sensitive_resource=True)
    f.rel(a, entry, bug)
    f.rel(a, bug, crown)
    assert summarize_attack_paths(db, [a.id]).total == 1


def test_paths_stay_inside_their_assessment(db, f):
    org = f.org()
    a1, a2 = f.assessment(org), f.assessment(org)
    chain(f, a1, [V.ANALYST_VALIDATED])
    chain(f, a2, [V.UNVERIFIED, V.UNVERIFIED])
    s = summarize_attack_paths(db, [a1.id, a2.id])
    assert s.total == 2
    assert {e.assessment_id for e in s.examples} == {a1.id, a2.id}
    assert summarize_attack_paths(db, [a1.id]).total == 1


def test_strongest_parallel_relationship_wins(db, f):
    a = f.assessment(f.org())
    entry = f.node(a, "entry", GraphNodeType.ENTRY_POINT, is_entry_point=True)
    crown = f.node(a, "crown", GraphNodeType.SENSITIVE_RESOURCE, is_sensitive_resource=True)
    f.rel(a, entry, crown, V.UNVERIFIED, relationship_type=T.LEADS_TO)
    strong = f.rel(a, entry, crown, V.EVIDENCE_CONFIRMED, relationship_type=T.EXPLOITS)
    f.link(strong, f.evidence(a))
    s = summarize_attack_paths(db, [a.id])
    assert s.total == 1 and s.by_status[V.EVIDENCE_CONFIRMED] == 1


def test_paths_are_ranked_strongest_then_most_severe_then_shortest(db, f):
    a = f.assessment(f.org())
    entry = f.node(a, "entry", GraphNodeType.ENTRY_POINT, is_entry_point=True)
    crown = f.node(a, "crown", GraphNodeType.SENSITIVE_RESOURCE, is_sensitive_resource=True)
    for sev, status in (
        (Severity.LOW, V.ANALYST_VALIDATED),
        (Severity.CRITICAL, V.UNVERIFIED),
        (Severity.MEDIUM, V.ANALYST_VALIDATED),
    ):
        v = f.vuln(a, severity=sev)
        n = f.node(a, sev.value, GraphNodeType.VULNERABILITY, vulnerability_id=v.id)
        f.rel(a, entry, n, status)
        f.rel(a, n, crown, status)
    res = find_paths(load_graphs(db, [a.id]).values())
    assert [p.max_severity for p in res.paths] == [Severity.MEDIUM, Severity.LOW, Severity.CRITICAL]


def test_count_is_capped_and_flagged(db, f):
    a = f.assessment(f.org())
    entry = f.node(a, "entry", GraphNodeType.ENTRY_POINT, is_entry_point=True)
    crown = f.node(a, "crown", GraphNodeType.SENSITIVE_RESOURCE, is_sensitive_resource=True)
    for i in range(15):
        mid = f.node(a, f"m{i}")
        f.rel(a, entry, mid, relationship_type=T.EXPLOITS)
        f.rel(a, mid, crown)
    s = summarize_attack_paths(db, [a.id], cap=10)
    assert s.capped is True
    assert s.total == 10


def test_depth_limit(db, f):
    a = f.assessment(f.org())
    chain(f, a, [V.ANALYST_VALIDATED] * 5)
    assert summarize_attack_paths(db, [a.id], max_depth=4).total == 0
    assert summarize_attack_paths(db, [a.id], max_depth=5).total == 1


def test_no_assessments(db):
    assert summarize_attack_paths(db, []).total == 0


def _dense(f, a, n, *, connect_crown: bool):
    entry = f.node(a, "entry", GraphNodeType.ENTRY_POINT, is_entry_point=True)
    crown = f.node(a, "crown", GraphNodeType.SENSITIVE_RESOURCE, is_sensitive_resource=True)
    mids = [f.node(a, f"m{i}") for i in range(n)]
    for x in mids:
        f.rel(a, entry, x, relationship_type=T.EXPLOITS)
        for y in mids:
            if x is not y:
                f.rel(a, x, y)
        if connect_crown:
            f.rel(a, x, crown)


def test_dense_graph_without_route_is_fast(db, f):
    """Regression: this hung indefinitely with nx.all_simple_paths."""
    a = f.assessment(f.org())
    _dense(f, a, 14, connect_crown=False)
    t = time.perf_counter()
    s = summarize_attack_paths(db, [a.id], max_depth=8)
    assert s.total == 0 and not s.capped
    assert time.perf_counter() - t < 2


def test_dense_graph_with_route_hits_budget_and_flags_it(db, f):
    a = f.assessment(f.org())
    _dense(f, a, 14, connect_crown=True)
    t = time.perf_counter()
    s = summarize_attack_paths(db, [a.id], max_depth=8, cap=10**9, work_budget=50_000)
    assert s.capped is True and s.total > 0
    assert time.perf_counter() - t < 5


def test_sensitive_resources_are_terminal(db, f):
    a = f.assessment(f.org())
    entry = f.node(a, "entry", GraphNodeType.ENTRY_POINT, is_entry_point=True)
    t1 = f.node(a, "t1", GraphNodeType.SENSITIVE_RESOURCE, is_sensitive_resource=True)
    t2 = f.node(a, "t2", GraphNodeType.SENSITIVE_RESOURCE, is_sensitive_resource=True)
    f.rel(a, entry, t1, relationship_type=T.EXPLOITS)
    f.rel(a, t1, t2, relationship_type=T.EXPLOITS)
    s = summarize_attack_paths(db, [a.id])
    assert s.total == 1 and s.examples[0].node_labels == ["entry", "t1"]


def test_a_sensitive_entry_point_still_starts_paths(db, f):
    """An internet-facing critical portal is both an entry point and a target."""
    a = f.assessment(f.org())
    portal = f.node(a, "portal", is_entry_point=True, is_sensitive_resource=True)
    v = f.vuln(a)
    sqli = f.node(a, "sqli", GraphNodeType.VULNERABILITY, vulnerability_id=v.id)
    db_ = f.node(a, "db", GraphNodeType.SENSITIVE_RESOURCE, is_sensitive_resource=True)
    f.rel(a, portal, sqli, relationship_type=T.EXPOSES)
    f.rel(a, sqli, db_, relationship_type=T.GRANTS_ACCESS_TO)
    s = summarize_attack_paths(db, [a.id])
    assert s.total == 1 and s.examples[0].node_labels == ["portal", "sqli", "db"]
