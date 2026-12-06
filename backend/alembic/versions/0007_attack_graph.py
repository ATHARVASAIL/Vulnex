"""Phase 6: AttackGraph AI.

* relationship origin "rule": relationships derived by VULNEX's own rules from
  recorded assets and findings (always stored unverified).
* attack_graph_nodes.builder_key / created_by_id / edited_at and
  attack_graph_relationships.builder_key: the graph builder recognises what it
  made, so a rebuild never duplicates anything and never overrides an analyst.
* uq_graph_node_finding: one node per finding.
* uq_graphrel_pair_type: one relationship of a type between two nodes.
* ai_suggested_only_from_ai, validated_has_timestamp: the "AI-suggested" label
  is reserved for AI output, and every validated claim records when a human
  validated it.
* relationship_evidence.linked_by_id / linked_at: who linked the evidence.
* attack_graph_suppressions: builder-made items an analyst deleted.

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-02
"""

import warnings
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

ORIGINS_OLD = "origin IN ('importer', 'analyst', 'ai')"
ORIGINS_NEW = "origin IN ('importer', 'analyst', 'ai', 'rule')"


def _quiet():
    w = warnings.catch_warnings()
    w.__enter__()
    # SQLite batch mode can't reflect the expression index on assessments.
    warnings.filterwarnings("ignore", message="Skipped unsupported reflection")
    return w


def upgrade() -> None:
    conn = op.get_bind()
    # Neither condition can be produced by the application (there was no graph
    # API before this phase); fix any that a manual edit left behind.
    op.execute(
        "UPDATE attack_graph_relationships SET validation_status = 'unverified' "
        "WHERE validation_status = 'ai_suggested' AND origin <> 'ai'"
    )
    op.execute(
        "UPDATE attack_graph_relationships SET validated_at = updated_at "
        "WHERE validation_status IN ('analyst_validated', 'evidence_confirmed') "
        "AND validated_at IS NULL"
    )
    dupes = conn.execute(
        sa.text(
            "SELECT count(*) FROM (SELECT source_node_id, target_node_id, relationship_type "
            "FROM attack_graph_relationships GROUP BY source_node_id, target_node_id, "
            "relationship_type HAVING count(*) > 1) d"
        )
    ).scalar()
    if dupes:
        raise RuntimeError(
            f"{dupes} pair(s) of attack-graph nodes have two relationships of the same type. "
            "Remove the extra relationships (keep the one with evidence), then run the "
            "migration again."
        )
    # Keep the oldest node per finding linked; later ones keep their label but
    # lose the link (nothing is deleted).
    op.execute(
        "UPDATE attack_graph_nodes SET vulnerability_id = NULL WHERE vulnerability_id IS NOT NULL "
        "AND EXISTS (SELECT 1 FROM attack_graph_nodes o WHERE o.vulnerability_id = "
        "attack_graph_nodes.vulnerability_id AND (o.created_at < attack_graph_nodes.created_at "
        "OR (o.created_at = attack_graph_nodes.created_at AND o.id < attack_graph_nodes.id)))"
    )

    w = _quiet()
    try:
        with op.batch_alter_table("attack_graph_nodes") as batch:
            batch.add_column(sa.Column("builder_key", sa.String(160), nullable=True))
            batch.add_column(sa.Column("created_by_id", sa.Uuid(), nullable=True))
            batch.add_column(sa.Column("edited_at", sa.DateTime(timezone=True), nullable=True))
            batch.create_foreign_key(
                op.f("fk_attack_graph_nodes_created_by_id_users"),
                "users",
                ["created_by_id"],
                ["id"],
                ondelete="SET NULL",
            )
            batch.create_unique_constraint(
                op.f("uq_graph_node_builder_key"), ["assessment_id", "builder_key"]
            )
        with op.batch_alter_table("attack_graph_relationships") as batch:
            batch.add_column(sa.Column("builder_key", sa.String(200), nullable=True))
            batch.drop_constraint(
                op.f("ck_attack_graph_relationships_relationship_origin"), type_="check"
            )
            batch.create_check_constraint(
                op.f("ck_attack_graph_relationships_relationship_origin"), ORIGINS_NEW
            )
            batch.create_check_constraint(
                op.f("ck_attack_graph_relationships_ai_suggested_only_from_ai"),
                "validation_status <> 'ai_suggested' OR origin = 'ai'",
            )
            batch.create_check_constraint(
                op.f("ck_attack_graph_relationships_validated_has_timestamp"),
                "validation_status NOT IN ('analyst_validated', 'evidence_confirmed') "
                "OR validated_at IS NOT NULL",
            )
            batch.create_unique_constraint(
                op.f("uq_graphrel_pair_type"),
                ["source_node_id", "target_node_id", "relationship_type"],
            )
            batch.create_unique_constraint(
                op.f("uq_graphrel_builder_key"), ["assessment_id", "builder_key"]
            )
        with op.batch_alter_table("relationship_evidence") as batch:
            batch.add_column(sa.Column("linked_by_id", sa.Uuid(), nullable=True))
            batch.add_column(sa.Column("linked_at", sa.DateTime(timezone=True), nullable=True))
            batch.create_foreign_key(
                op.f("fk_relationship_evidence_linked_by_id_users"),
                "users",
                ["linked_by_id"],
                ["id"],
                ondelete="SET NULL",
            )
    finally:
        w.__exit__(None, None, None)

    op.create_index(
        "uq_graph_node_finding",
        "attack_graph_nodes",
        ["vulnerability_id"],
        unique=True,
        postgresql_where=sa.text("vulnerability_id IS NOT NULL"),
        sqlite_where=sa.text("vulnerability_id IS NOT NULL"),
    )

    op.create_table(
        "attack_graph_suppressions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("assessment_id", sa.Uuid(), nullable=False),
        sa.Column("builder_key", sa.String(200), nullable=False),
        sa.Column("created_by_id", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["assessment_id"],
            ["assessments.id"],
            name=op.f("fk_attack_graph_suppressions_assessment_id_assessments"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_id"],
            ["users.id"],
            name=op.f("fk_attack_graph_suppressions_created_by_id_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_attack_graph_suppressions")),
        sa.UniqueConstraint(
            "assessment_id", "builder_key", name=op.f("uq_graph_suppression_key")
        ),
    )
    op.create_index(
        op.f("ix_attack_graph_suppressions_assessment_id"),
        "attack_graph_suppressions",
        ["assessment_id"],
    )


def downgrade() -> None:
    op.drop_table("attack_graph_suppressions")
    op.drop_index("uq_graph_node_finding", table_name="attack_graph_nodes")
    # Rule-made relationships have no meaning before this revision.
    op.execute("DELETE FROM attack_graph_relationships WHERE origin = 'rule'")
    w = _quiet()
    try:
        with op.batch_alter_table("relationship_evidence") as batch:
            batch.drop_constraint(
                op.f("fk_relationship_evidence_linked_by_id_users"), type_="foreignkey"
            )
            batch.drop_column("linked_at")
            batch.drop_column("linked_by_id")
        with op.batch_alter_table("attack_graph_relationships") as batch:
            batch.drop_constraint(op.f("uq_graphrel_builder_key"), type_="unique")
            batch.drop_constraint(op.f("uq_graphrel_pair_type"), type_="unique")
            batch.drop_constraint(
                op.f("ck_attack_graph_relationships_validated_has_timestamp"), type_="check"
            )
            batch.drop_constraint(
                op.f("ck_attack_graph_relationships_ai_suggested_only_from_ai"), type_="check"
            )
            batch.drop_constraint(
                op.f("ck_attack_graph_relationships_relationship_origin"), type_="check"
            )
            batch.create_check_constraint(
                op.f("ck_attack_graph_relationships_relationship_origin"), ORIGINS_OLD
            )
            batch.drop_column("builder_key")
        with op.batch_alter_table("attack_graph_nodes") as batch:
            batch.drop_constraint(op.f("uq_graph_node_builder_key"), type_="unique")
            batch.drop_constraint(
                op.f("fk_attack_graph_nodes_created_by_id_users"), type_="foreignkey"
            )
            batch.drop_column("edited_at")
            batch.drop_column("created_by_id")
            batch.drop_column("builder_key")
    finally:
        w.__exit__(None, None, None)
