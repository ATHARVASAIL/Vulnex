"""Phase 5: correlation and deduplication.

* vulnerabilities.duplicate_marked_at / duplicate_marked_by_id — who merged a
  finding into another, and when.
* not_own_duplicate — a finding can't be a duplicate of itself.
* duplicate_dismissals — pairs an analyst marked "not a duplicate".

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-01
"""

import warnings
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # A self-reference was never written by the app; clear any that a manual
    # edit may have left so the new constraint can be created.
    op.execute("UPDATE vulnerabilities SET duplicate_of_id = NULL WHERE duplicate_of_id = id")
    # Chains (A → B → C) were never written either; flatten any to the root.
    for _ in range(5):
        op.execute(
            "UPDATE vulnerabilities SET duplicate_of_id = ("
            "  SELECT p.duplicate_of_id FROM vulnerabilities p"
            "  WHERE p.id = vulnerabilities.duplicate_of_id) "
            "WHERE duplicate_of_id IN ("
            "  SELECT id FROM vulnerabilities WHERE duplicate_of_id IS NOT NULL)"
        )
    op.execute("UPDATE vulnerabilities SET duplicate_of_id = NULL WHERE duplicate_of_id = id")
    with warnings.catch_warnings():
        # SQLite batch mode can't reflect the expression index on assessments.
        warnings.filterwarnings("ignore", message="Skipped unsupported reflection")
        with op.batch_alter_table("vulnerabilities") as batch:
            batch.add_column(
                sa.Column("duplicate_marked_at", sa.DateTime(timezone=True), nullable=True)
            )
            batch.add_column(sa.Column("duplicate_marked_by_id", sa.Uuid(), nullable=True))
            batch.create_foreign_key(
                op.f("fk_vulnerabilities_duplicate_marked_by_id_users"),
                "users",
                ["duplicate_marked_by_id"],
                ["id"],
                ondelete="SET NULL",
            )
            batch.create_check_constraint(
                op.f("ck_vulnerabilities_not_own_duplicate"),
                "duplicate_of_id IS NULL OR duplicate_of_id <> id",
            )

    op.create_table(
        "duplicate_dismissals",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("assessment_id", sa.Uuid(), nullable=False),
        sa.Column("finding_a_id", sa.Uuid(), nullable=False),
        sa.Column("finding_b_id", sa.Uuid(), nullable=False),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("dismissed_by_id", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "finding_a_id < finding_b_id", name=op.f("ck_duplicate_dismissals_ordered_pair")
        ),
        sa.ForeignKeyConstraint(
            ["assessment_id"],
            ["assessments.id"],
            name=op.f("fk_duplicate_dismissals_assessment_id_assessments"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["dismissed_by_id"],
            ["users.id"],
            name=op.f("fk_duplicate_dismissals_dismissed_by_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["finding_a_id", "assessment_id"],
            ["vulnerabilities.id", "vulnerabilities.assessment_id"],
            name="fk_dupdismiss_a_scoped",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["finding_b_id", "assessment_id"],
            ["vulnerabilities.id", "vulnerabilities.assessment_id"],
            name="fk_dupdismiss_b_scoped",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_duplicate_dismissals")),
        sa.UniqueConstraint(
            "assessment_id",
            "finding_a_id",
            "finding_b_id",
            name=op.f("uq_duplicate_dismissals_assessment_id_finding_a_id_finding_b_id"),
        ),
    )
    for col in ("assessment_id", "finding_a_id", "finding_b_id"):
        op.create_index(op.f(f"ix_duplicate_dismissals_{col}"), "duplicate_dismissals", [col])


def downgrade() -> None:
    op.drop_table("duplicate_dismissals")
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", message="Skipped unsupported reflection")
        with op.batch_alter_table("vulnerabilities") as batch:
            batch.drop_constraint(op.f("ck_vulnerabilities_not_own_duplicate"), type_="check")
            batch.drop_constraint(
                op.f("fk_vulnerabilities_duplicate_marked_by_id_users"), type_="foreignkey"
            )
            batch.drop_column("duplicate_marked_by_id")
            batch.drop_column("duplicate_marked_at")
