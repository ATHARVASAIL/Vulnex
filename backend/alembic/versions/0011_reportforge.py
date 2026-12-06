"""Phase 10: ReportForge.

* reports: version (optimistic concurrency, recorded on issued files),
  updated_by_id, finalized_at / finalized_by_id; index (assessment_id, updated_at).
* report_findings: overrides (report-only wording per finding).
* report_evidence (new): evidence chosen for a report, same-assessment FKs.
* report_artifacts: assessment_id with a same-assessment composite FK to the
  report (it had a plain FK), file name, size, the report version and status
  it was issued from, finding count and whether it holds restricted evidence.

Revision ID: 0011
Revises: 0010
"""

import warnings
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0011"
down_revision: str | None = "0010"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

STATUSES = ("draft", "in_review", "final")


def upgrade() -> None:
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", message="Skipped unsupported reflection")
        with op.batch_alter_table("reports") as batch:
            batch.add_column(
                sa.Column("version", sa.Integer(), nullable=False, server_default=sa.text("1"))
            )
            batch.add_column(sa.Column("updated_by_id", sa.Uuid(), nullable=True))
            batch.add_column(sa.Column("finalized_at", sa.DateTime(timezone=True), nullable=True))
            batch.add_column(sa.Column("finalized_by_id", sa.Uuid(), nullable=True))
            for col in ("updated_by_id", "finalized_by_id"):
                batch.create_foreign_key(
                    op.f(f"fk_reports_{col}_users"), "users", [col], ["id"], ondelete="SET NULL"
                )
            batch.create_index(
                "ix_reports_assessment_updated", ["assessment_id", "updated_at"], unique=False
            )

        with op.batch_alter_table("report_findings") as batch:
            batch.add_column(
                sa.Column(
                    "overrides",
                    sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
                    nullable=False,
                    server_default=sa.text("'{}'"),
                )
            )

        op.create_table(
            "report_evidence",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("assessment_id", sa.Uuid(), nullable=False),
            sa.Column("report_id", sa.Uuid(), nullable=False),
            sa.Column("evidence_id", sa.Uuid(), nullable=False),
            sa.Column("position", sa.Integer(), nullable=False),
            sa.ForeignKeyConstraint(
                ["assessment_id"],
                ["assessments.id"],
                name=op.f("fk_report_evidence_assessment_id_assessments"),
                ondelete="CASCADE",
            ),
            sa.ForeignKeyConstraint(
                ["report_id", "assessment_id"],
                ["reports.id", "reports.assessment_id"],
                name="fk_rptev_report",
                ondelete="CASCADE",
            ),
            sa.ForeignKeyConstraint(
                ["evidence_id", "assessment_id"],
                ["evidence.id", "evidence.assessment_id"],
                name="fk_rptev_evidence",
                ondelete="CASCADE",
            ),
            sa.PrimaryKeyConstraint("id", name=op.f("pk_report_evidence")),
            sa.UniqueConstraint("report_id", "evidence_id", name="uq_report_evidence"),
        )
        with op.batch_alter_table("report_evidence") as batch:
            batch.create_index(
                op.f("ix_report_evidence_assessment_id"), ["assessment_id"], unique=False
            )
            batch.create_index(op.f("ix_report_evidence_report_id"), ["report_id"], unique=False)
            batch.create_index(
                op.f("ix_report_evidence_evidence_id"), ["evidence_id"], unique=False
            )

        op.add_column("report_artifacts", sa.Column("assessment_id", sa.Uuid(), nullable=True))
        op.execute(
            "UPDATE report_artifacts SET assessment_id = "
            "(SELECT r.assessment_id FROM reports r WHERE r.id = report_artifacts.report_id)"
        )
        with op.batch_alter_table("report_artifacts") as batch:
            batch.alter_column("assessment_id", existing_type=sa.Uuid(), nullable=False)
            batch.drop_index(op.f("ix_report_artifacts_report_id"))
            batch.drop_constraint(op.f("fk_report_artifacts_report_id_reports"), type_="foreignkey")
            batch.create_foreign_key(
                op.f("fk_report_artifacts_assessment_id_assessments"),
                "assessments",
                ["assessment_id"],
                ["id"],
                ondelete="CASCADE",
            )
            batch.create_foreign_key(
                "fk_rptart_report",
                "reports",
                ["report_id", "assessment_id"],
                ["id", "assessment_id"],
                ondelete="CASCADE",
            )
            batch.create_index(
                op.f("ix_report_artifacts_assessment_id"), ["assessment_id"], unique=False
            )
            batch.create_index(
                "ix_report_artifacts_report_generated", ["report_id", "generated_at"], unique=False
            )
            batch.add_column(
                sa.Column("filename", sa.String(255), nullable=False, server_default="report")
            )
            batch.add_column(
                sa.Column("size_bytes", sa.BigInteger(), nullable=False, server_default="0")
            )
            batch.add_column(
                sa.Column(
                    "report_version", sa.Integer(), nullable=False, server_default=sa.text("1")
                )
            )
            batch.add_column(
                sa.Column(
                    "report_status",
                    sa.Enum(
                        *STATUSES,
                        name="report_artifact_status",
                        native_enum=False,
                        create_constraint=True,
                        length=32,
                    ),
                    nullable=False,
                    server_default="draft",
                )
            )
            batch.add_column(
                sa.Column(
                    "findings_count", sa.Integer(), nullable=False, server_default=sa.text("0")
                )
            )
            batch.add_column(
                sa.Column(
                    "contains_restricted",
                    sa.Boolean(),
                    nullable=False,
                    server_default=sa.false(),
                )
            )


def downgrade() -> None:
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", message="Skipped unsupported reflection")
        with op.batch_alter_table("report_artifacts") as batch:
            batch.drop_constraint(op.f("ck_report_artifacts_report_artifact_status"), type_="check")
            for col in (
                "contains_restricted", "findings_count", "report_status", "report_version",
                "size_bytes", "filename",
            ):  # fmt: skip
                batch.drop_column(col)
            batch.drop_index("ix_report_artifacts_report_generated")
            batch.drop_index(op.f("ix_report_artifacts_assessment_id"))
            batch.drop_constraint("fk_rptart_report", type_="foreignkey")
            batch.drop_constraint(
                op.f("fk_report_artifacts_assessment_id_assessments"), type_="foreignkey"
            )
            batch.drop_column("assessment_id")
            batch.create_foreign_key(
                op.f("fk_report_artifacts_report_id_reports"),
                "reports",
                ["report_id"],
                ["id"],
                ondelete="CASCADE",
            )
            batch.create_index(op.f("ix_report_artifacts_report_id"), ["report_id"], unique=False)

        op.drop_table("report_evidence")

        with op.batch_alter_table("report_findings") as batch:
            batch.drop_column("overrides")

        with op.batch_alter_table("reports") as batch:
            batch.drop_index("ix_reports_assessment_updated")
            for col in ("finalized_by_id", "updated_by_id"):
                batch.drop_constraint(op.f(f"fk_reports_{col}_users"), type_="foreignkey")
            batch.drop_column("finalized_by_id")
            batch.drop_column("finalized_at")
            batch.drop_column("updated_by_id")
            batch.drop_column("version")
