"""Phase 11: collaboration, integrations and audit.

* users.must_change_password: set with a temporary password from an
  administrator; until the user picks their own, the API answers only sign-out
  and password change.
* vulnerabilities.remediation_due_date (+ indexes on due date and owner).
* comments.edited_at.
* notifications (new): in-app notices per user.
* audit_logs: indexes for the audit-log viewer's filters.

Revision ID: 0012
Revises: 0011
"""

import warnings
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0012"
down_revision: str | None = "0011"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

KINDS = (
    "finding_assigned",
    "comment",
    "mention",
    "assessment_assigned",
    "report_review",
    "report_approved",
)


def upgrade() -> None:
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", message="Skipped unsupported reflection")
        with op.batch_alter_table("users") as batch:
            batch.add_column(
                sa.Column(
                    "must_change_password", sa.Boolean(), nullable=False, server_default=sa.false()
                )
            )

        with op.batch_alter_table("vulnerabilities") as batch:
            batch.add_column(sa.Column("remediation_due_date", sa.Date(), nullable=True))
            batch.create_index(
                "ix_vuln_assessment_due", ["assessment_id", "remediation_due_date"], unique=False
            )
            batch.create_index("ix_vuln_assessment_owner", ["assessment_id", "owner_id"], unique=False)

        with op.batch_alter_table("comments") as batch:
            batch.add_column(sa.Column("edited_at", sa.DateTime(timezone=True), nullable=True))

        with op.batch_alter_table("audit_logs") as batch:
            batch.create_index(
                "ix_audit_org_action_created",
                ["organization_id", "action", "created_at"],
                unique=False,
            )
            batch.create_index(
                "ix_audit_org_actor_created",
                ["organization_id", "actor_id", "created_at"],
                unique=False,
            )
            batch.create_index("ix_audit_entity", ["entity_type", "entity_id"], unique=False)

        op.create_table(
            "notifications",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("organization_id", sa.Uuid(), nullable=False),
            sa.Column("user_id", sa.Uuid(), nullable=False),
            sa.Column("assessment_id", sa.Uuid(), nullable=True),
            sa.Column("actor_id", sa.Uuid(), nullable=True),
            sa.Column(
                "kind",
                sa.Enum(
                    *KINDS,
                    name="notification_kind",
                    native_enum=False,
                    create_constraint=True,
                    length=32,
                ),
                nullable=False,
            ),
            sa.Column("entity_type", sa.String(length=40), nullable=False),
            sa.Column("entity_id", sa.Uuid(), nullable=True),
            sa.Column("title", sa.String(length=300), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("read_at", sa.DateTime(timezone=True), nullable=True),
            sa.ForeignKeyConstraint(
                ["organization_id"],
                ["organizations.id"],
                name=op.f("fk_notifications_organization_id_organizations"),
                ondelete="CASCADE",
            ),
            sa.ForeignKeyConstraint(
                ["user_id"],
                ["users.id"],
                name=op.f("fk_notifications_user_id_users"),
                ondelete="CASCADE",
            ),
            sa.ForeignKeyConstraint(
                ["assessment_id"],
                ["assessments.id"],
                name=op.f("fk_notifications_assessment_id_assessments"),
                ondelete="CASCADE",
            ),
            sa.ForeignKeyConstraint(
                ["actor_id"],
                ["users.id"],
                name=op.f("fk_notifications_actor_id_users"),
                ondelete="SET NULL",
            ),
            sa.PrimaryKeyConstraint("id", name=op.f("pk_notifications")),
        )
        with op.batch_alter_table("notifications") as batch:
            batch.create_index(
                op.f("ix_notifications_assessment_id"), ["assessment_id"], unique=False
            )
            batch.create_index(
                "ix_notification_user_created", ["user_id", "created_at"], unique=False
            )
            batch.create_index("ix_notification_user_read", ["user_id", "read_at"], unique=False)


def downgrade() -> None:
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", message="Skipped unsupported reflection")
        op.drop_table("notifications")
        with op.batch_alter_table("audit_logs") as batch:
            batch.drop_index("ix_audit_entity")
            batch.drop_index("ix_audit_org_actor_created")
            batch.drop_index("ix_audit_org_action_created")
        with op.batch_alter_table("comments") as batch:
            batch.drop_column("edited_at")
        with op.batch_alter_table("vulnerabilities") as batch:
            batch.drop_index("ix_vuln_assessment_owner")
            batch.drop_index("ix_vuln_assessment_due")
            batch.drop_column("remediation_due_date")
        with op.batch_alter_table("users") as batch:
            batch.drop_column("must_change_password")
