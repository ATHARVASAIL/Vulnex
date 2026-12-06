"""Database-level guarantees: constraints, cascades and isolation keys."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.exc import IntegrityError, StatementError

from app.core.db import Base
from app.models import (
    Asset,
    AttackGraphRelationship,
    Evidence,
    RelationshipEvidence,
    Report,
    ReportFinding,
    User,
    Vulnerability,
)
from app.models.enums import (
    EvidenceType,
    GraphNodeType,
    RelationshipOrigin,
    ReportType,
    Severity,
    ValidationStatus,
)
from tests.conftest import d

ASSESSMENT_OWNED = {
    "assets",
    "asset_relationships",
    "vulnerabilities",
    "import_jobs",
    "evidence",
    "attack_graph_nodes",
    "attack_graph_relationships",
    "ai_analyses",
    "reports",
    "risk_acceptances",
    "comments",
    "vulnerability_sources",
    "relationship_evidence",
    "report_findings",
}


def test_every_assessment_owned_table_has_non_null_indexed_assessment_id():
    for name in ASSESSMENT_OWNED:
        col = Base.metadata.tables[name].c.assessment_id
        assert col.nullable is False, name
        assert col.index is True, name
        fk = next(fk for fk in col.foreign_keys if fk.column.table.name == "assessments")
        assert fk.ondelete == "CASCADE", name


def test_finding_ref_unique_per_assessment_only(db, f):
    org = f.org()
    a1, a2 = f.assessment(org), f.assessment(org)
    f.vuln(a1, finding_ref="VX-0001")
    f.vuln(a2, finding_ref="VX-0001")  # fine in another assessment
    with pytest.raises(IntegrityError):
        f.vuln(a1, finding_ref="VX-0001")


def test_cvss_range_enforced(db, f):
    a = f.assessment(f.org())
    with pytest.raises(IntegrityError):
        f.vuln(a, cvss_score=10.5)


def test_assessment_date_order_enforced(db, f):
    with pytest.raises(IntegrityError):
        f.assessment(f.org(), start_date=d("2026-02-01"), end_date=d("2026-01-01"))


def test_assessment_name_unique_within_org(db, f):
    org = f.org()
    f.assessment(org, "Same")
    f.assessment(f.org(), "Same")
    with pytest.raises(IntegrityError):
        f.assessment(org, "Same")


def test_invalid_enum_rejected(db, f):
    a = f.assessment(f.org())
    with pytest.raises((StatementError, LookupError)):
        f.vuln(a, severity="catastrophic")
    db.rollback()
    a = f.assessment(f.org())
    with pytest.raises(IntegrityError):
        db.execute(
            text(
                "INSERT INTO vulnerabilities (id, assessment_id, finding_ref, title, severity, "
                'source, status, "references", first_seen_at, last_seen_at, created_at, '
                "updated_at) VALUES ('00000000000000000000000000000001', :a, 'X', 't', "
                "'catastrophic', 'manual', 'open', '[]', :n, :n, :n, :n)"
            ),
            {"a": a.id.hex, "n": datetime.now(UTC).isoformat()},
        )


def test_deleting_assessment_cascades(db, f):
    org = f.org()
    a = f.assessment(org)
    f.vuln(a)
    f.asset(a)
    keep = f.assessment(org)
    f.vuln(keep)
    db.delete(a)
    db.flush()
    db.expire_all()
    assert db.scalar(select(func.count()).select_from(Vulnerability)) == 1


def test_ai_relationship_cannot_be_stored_as_confirmed_without_validator(db, f):
    a = f.assessment(f.org())
    s, t = f.node(a, "s"), f.node(a, "t", GraphNodeType.SENSITIVE_RESOURCE)
    with pytest.raises(IntegrityError):
        f.rel(
            a,
            s,
            t,
            ValidationStatus.EVIDENCE_CONFIRMED,
            origin=RelationshipOrigin.AI,
            validated_at=None,
        )
    db.rollback()


def test_only_ai_output_can_be_labelled_ai_suggested(db, f):
    a = f.assessment(f.org())
    s, t = f.node(a, "s"), f.node(a, "t")
    with pytest.raises(IntegrityError):
        f.rel(a, s, t, ValidationStatus.AI_SUGGESTED, origin=RelationshipOrigin.RULE)
    db.rollback()


def test_a_validated_relationship_records_when_it_was_validated(db, f):
    a = f.assessment(f.org())
    s, t = f.node(a, "s"), f.node(a, "t")
    with pytest.raises(IntegrityError):
        f.rel(a, s, t, ValidationStatus.ANALYST_VALIDATED, validated_at=None)
    db.rollback()


def test_one_relationship_per_type_between_two_nodes_and_one_node_per_finding(db, f):
    a = f.assessment(f.org())
    s, t = f.node(a, "s"), f.node(a, "t")
    f.rel(a, s, t, ValidationStatus.UNVERIFIED)
    with pytest.raises(IntegrityError):
        f.rel(a, s, t, ValidationStatus.UNVERIFIED)
    db.rollback()
    a = f.assessment(f.org())
    v = f.vuln(a)
    f.node(a, "one", GraphNodeType.VULNERABILITY, vulnerability_id=v.id)
    with pytest.raises(IntegrityError):
        f.node(a, "two", GraphNodeType.VULNERABILITY, vulnerability_id=v.id)
    db.rollback()


def test_ai_relationship_allowed_when_suggested_or_human_validated(db, f):
    org = f.org()
    reviewer = f.user(org)
    a = f.assessment(org)
    s, t = f.node(a, "s"), f.node(a, "t")
    f.rel(a, s, t, ValidationStatus.AI_SUGGESTED, origin=RelationshipOrigin.AI)
    f.rel(
        a,
        t,
        s,
        ValidationStatus.ANALYST_VALIDATED,
        origin=RelationshipOrigin.AI,
        validated_by_id=reviewer.id,
        validated_at=datetime.now(UTC),
    )
    assert db.scalar(select(func.count()).select_from(AttackGraphRelationship)) == 2


def test_self_loop_rejected(db, f):
    a = f.assessment(f.org())
    n = f.node(a, "n")
    with pytest.raises(IntegrityError):
        f.rel(a, n, n)


def test_severity_enum_values_match_spec():
    assert [s.value for s in Severity] == ["critical", "high", "medium", "low", "info"]


# ------------------------------------------------- cross-assessment integrity
@pytest.fixture()
def two(f):
    org = f.org()
    return f.assessment(org), f.assessment(org)


def test_vulnerability_cannot_reference_asset_of_other_assessment(db, f, two):
    a1, a2 = two
    foreign_asset = f.asset(a2)
    with pytest.raises(IntegrityError):
        f.vuln(a1, asset_id=foreign_asset.id)


def test_duplicate_of_must_be_same_assessment(db, f, two):
    a1, a2 = two
    original = f.vuln(a2)
    with pytest.raises(IntegrityError):
        f.vuln(a1, duplicate_of_id=original.id)


def test_graph_relationship_cannot_span_assessments(db, f, two):
    a1, a2 = two
    with pytest.raises(IntegrityError):
        f.rel(a1, f.node(a1, "here"), f.node(a2, "there"))


def test_graph_node_cannot_point_at_other_assessments_finding(db, f, two):
    a1, a2 = two
    v = f.vuln(a2)
    with pytest.raises(IntegrityError):
        f.node(a1, "n", GraphNodeType.VULNERABILITY, vulnerability_id=v.id)


def test_evidence_cannot_attach_to_other_assessments_finding(db, f, two):
    a1, a2 = two
    db.add(
        Evidence(
            assessment_id=a1.id,
            vulnerability_id=f.vuln(a2).id,
            evidence_type=EvidenceType.NOTE,
            title="x",
        )
    )
    with pytest.raises(IntegrityError):
        db.flush()


def test_relationship_evidence_must_share_assessment(db, f, two):
    a1, a2 = two
    foreign_evidence = Evidence(assessment_id=a2.id, evidence_type=EvidenceType.NOTE, title="e")
    db.add(foreign_evidence)
    db.flush()
    rel = f.rel(a1, f.node(a1, "s"), f.node(a1, "t"))
    db.add(
        RelationshipEvidence(
            assessment_id=a1.id, relationship_id=rel.id, evidence_id=foreign_evidence.id
        )
    )
    with pytest.raises(IntegrityError):
        db.flush()


def test_report_cannot_include_other_assessments_finding(db, f, two):
    a1, a2 = two
    report = Report(assessment_id=a1.id, report_type=ReportType.TECHNICAL_VAPT, title="r")
    db.add(report)
    db.flush()
    db.add(ReportFinding(assessment_id=a1.id, report_id=report.id, vulnerability_id=f.vuln(a2).id))
    with pytest.raises(IntegrityError):
        db.flush()


def test_referenced_asset_must_be_unlinked_before_delete(db, f):
    a = f.assessment(f.org())
    asset = f.asset(a)
    v = f.vuln(a, asset_id=asset.id)
    with pytest.raises(IntegrityError):
        with db.begin_nested():
            db.execute(delete(Asset).where(Asset.id == asset.id))
    db.execute(update(Vulnerability).where(Vulnerability.id == v.id).values(asset_id=None))
    db.execute(delete(Asset).where(Asset.id == asset.id))
    db.expire_all()
    assert db.get(Vulnerability, v.id).asset_id is None


def test_deleting_validator_keeps_ai_relationship_valid(db, f):
    org = f.org()
    reviewer = f.user(org)
    a = f.assessment(org)
    r = f.rel(
        a,
        f.node(a, "s"),
        f.node(a, "t"),
        ValidationStatus.ANALYST_VALIDATED,
        origin=RelationshipOrigin.AI,
        validated_by_id=reviewer.id,
        validated_at=datetime.now(UTC),
    )
    db.delete(db.get(User, reviewer.id))
    db.flush()
    db.expire_all()
    kept = db.get(AttackGraphRelationship, r.id)
    assert kept.validated_by_id is None and kept.validated_at is not None
