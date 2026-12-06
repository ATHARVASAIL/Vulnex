"""Phase 8: risk intelligence engine.

* `finding_risk_context`: what an analyst records about a finding (data
  sensitivity, exploit maturity, business impact, authentication) — optional
  inputs of the contextual score; never derived or guessed.
* `vulnerabilities.risk_model_version` / `risk_calculated_at`: which version
  of the model wrote `contextual_risk_score`, and when.
* `risk_acceptances.revoked_reason`: why an acceptance ended.

Revision ID: 0009
Revises: 0008
"""

import warnings
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0009"
down_revision: str | None = "0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _enum(name: str, *values: str) -> sa.Enum:
    return sa.Enum(*values, name=name, native_enum=False, create_constraint=True, length=32)


def upgrade() -> None:
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", message="Skipped unsupported reflection")
        with op.batch_alter_table("vulnerabilities") as batch:
            batch.add_column(sa.Column("risk_model_version", sa.String(24), nullable=True))
            batch.add_column(
                sa.Column("risk_calculated_at", sa.DateTime(timezone=True), nullable=True)
            )
        with op.batch_alter_table("risk_acceptances") as batch:
            batch.add_column(sa.Column("revoked_reason", sa.String(40), nullable=True))
    op.create_table(
        "finding_risk_context",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("assessment_id", sa.Uuid(), nullable=False),
        sa.Column("vulnerability_id", sa.Uuid(), nullable=False),
        sa.Column(
            "data_sensitivity",
            _enum("risk_data_sensitivity", "none", "internal", "confidential", "regulated"),
            nullable=True,
        ),
        sa.Column(
            "exploit_maturity",
            _enum(
                "risk_exploit_maturity", "none", "proof_of_concept", "functional", "weaponised"
            ),
            nullable=True,
        ),
        sa.Column(
            "business_impact",
            _enum("risk_business_impact", "low", "medium", "high", "critical"),
            nullable=True,
        ),
        sa.Column(
            "authentication", _enum("risk_authentication", "none", "user", "admin"), nullable=True
        ),
        sa.Column("note", sa.String(500), nullable=True),
        sa.Column("updated_by_id", sa.Uuid(), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["assessment_id"],
            ["assessments.id"],
            name=op.f("fk_finding_risk_context_assessment_id_assessments"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["updated_by_id"],
            ["users.id"],
            name=op.f("fk_finding_risk_context_updated_by_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["vulnerability_id", "assessment_id"],
            ["vulnerabilities.id", "vulnerabilities.assessment_id"],
            name="fk_riskctx_vuln_scoped",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_finding_risk_context")),
        sa.UniqueConstraint("vulnerability_id", name="uq_risk_context_finding"),
    )
    op.create_index(
        op.f("ix_finding_risk_context_assessment_id"),
        "finding_risk_context",
        ["assessment_id"],
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_finding_risk_context_assessment_id"), "finding_risk_context")
    op.drop_table("finding_risk_context")
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", message="Skipped unsupported reflection")
        with op.batch_alter_table("risk_acceptances") as batch:
            batch.drop_column("revoked_reason")
        with op.batch_alter_table("vulnerabilities") as batch:
            batch.drop_column("risk_calculated_at")
            batch.drop_column("risk_model_version")
