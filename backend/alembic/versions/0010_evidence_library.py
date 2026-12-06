"""Phase 9: Evidence Library.

* evidence: description, restricted (analyst-restricted content), captured_at,
  version, updated_by_id; index (assessment_id, created_at) for the library.
* evidence_revisions: assessment_id with a same-assessment composite foreign
  key (it had only evidence_id), and the full previous state of the item
  (title, type, description, finding, file metadata, flags, captured_at).

Revision ID: 0010
Revises: 0009
"""

import warnings
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0010"
down_revision: str | None = "0009"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

EVIDENCE_TYPES = (
    "http_request",
    "http_response",
    "screenshot",
    "note",
    "log",
    "scanner_output",
    "reproduction_steps",
    "document",
)


def upgrade() -> None:
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", message="Skipped unsupported reflection")
        with op.batch_alter_table("evidence") as batch:
            batch.add_column(sa.Column("description", sa.Text(), nullable=True))
            batch.add_column(
                sa.Column("restricted", sa.Boolean(), nullable=False, server_default=sa.false())
            )
            batch.add_column(sa.Column("captured_at", sa.DateTime(timezone=True), nullable=True))
            batch.add_column(
                sa.Column("version", sa.Integer(), nullable=False, server_default=sa.text("1"))
            )
            batch.add_column(sa.Column("updated_by_id", sa.Uuid(), nullable=True))
            batch.create_foreign_key(
                op.f("fk_evidence_updated_by_id_users"),
                "users",
                ["updated_by_id"],
                ["id"],
                ondelete="SET NULL",
            )
            batch.create_index(
                "ix_evidence_assessment_created", ["assessment_id", "created_at"], unique=False
            )

        op.add_column("evidence_revisions", sa.Column("assessment_id", sa.Uuid(), nullable=True))
        op.execute(
            "UPDATE evidence_revisions SET assessment_id = "
            "(SELECT e.assessment_id FROM evidence e WHERE e.id = evidence_revisions.evidence_id)"
        )
        with op.batch_alter_table("evidence_revisions") as batch:
            batch.alter_column("assessment_id", existing_type=sa.Uuid(), nullable=False)
            batch.drop_constraint(
                op.f("fk_evidence_revisions_evidence_id_evidence"), type_="foreignkey"
            )
            batch.create_foreign_key(
                op.f("fk_evidence_revisions_assessment_id_assessments"),
                "assessments",
                ["assessment_id"],
                ["id"],
                ondelete="CASCADE",
            )
            batch.create_foreign_key(
                "fk_evrev_evidence_scoped",
                "evidence",
                ["evidence_id", "assessment_id"],
                ["id", "assessment_id"],
                ondelete="CASCADE",
            )
            batch.create_index(
                op.f("ix_evidence_revisions_assessment_id"), ["assessment_id"], unique=False
            )
            batch.add_column(sa.Column("title", sa.String(300), nullable=True))
            batch.add_column(
                sa.Column(
                    "evidence_type",
                    sa.Enum(
                        *EVIDENCE_TYPES,
                        name="evidence_revision_type",
                        native_enum=False,
                        create_constraint=True,
                        length=32,
                    ),
                    nullable=True,
                )
            )
            batch.add_column(sa.Column("description", sa.Text(), nullable=True))
            batch.add_column(sa.Column("vulnerability_id", sa.Uuid(), nullable=True))
            batch.add_column(sa.Column("original_filename", sa.String(255), nullable=True))
            batch.add_column(sa.Column("mime_type", sa.String(127), nullable=True))
            batch.add_column(sa.Column("size_bytes", sa.BigInteger(), nullable=True))
            batch.add_column(sa.Column("sha256", sa.String(64), nullable=True))
            batch.add_column(sa.Column("is_sensitive", sa.Boolean(), nullable=True))
            batch.add_column(sa.Column("restricted", sa.Boolean(), nullable=True))
            batch.add_column(sa.Column("captured_at", sa.DateTime(timezone=True), nullable=True))

    # Storage use per assessment (quota check on every upload) reads only rows
    # that hold a file: partial indexes keep that cheap however much imported
    # text evidence an assessment has.
    for table, name in (
        ("evidence", "ix_evidence_files"),
        ("evidence_revisions", "ix_evrev_files"),
    ):
        op.create_index(
            name,
            table,
            ["assessment_id", "size_bytes"],
            postgresql_where=sa.text("storage_key IS NOT NULL"),
            sqlite_where=sa.text("storage_key IS NOT NULL"),
        )


def downgrade() -> None:
    op.drop_index("ix_evrev_files", table_name="evidence_revisions")
    op.drop_index("ix_evidence_files", table_name="evidence")
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", message="Skipped unsupported reflection")
        with op.batch_alter_table("evidence_revisions") as batch:
            batch.drop_constraint(
                op.f("ck_evidence_revisions_evidence_revision_type"), type_="check"
            )
            for col in (
                "captured_at", "restricted", "is_sensitive", "sha256", "size_bytes",
                "mime_type", "original_filename", "vulnerability_id", "description",
                "evidence_type", "title",
            ):  # fmt: skip
                batch.drop_column(col)
            batch.drop_index(op.f("ix_evidence_revisions_assessment_id"))
            batch.drop_constraint("fk_evrev_evidence_scoped", type_="foreignkey")
            batch.drop_constraint(
                op.f("fk_evidence_revisions_assessment_id_assessments"), type_="foreignkey"
            )
            batch.create_foreign_key(
                op.f("fk_evidence_revisions_evidence_id_evidence"),
                "evidence",
                ["evidence_id"],
                ["id"],
                ondelete="CASCADE",
            )
            batch.drop_column("assessment_id")
        with op.batch_alter_table("evidence") as batch:
            batch.drop_index("ix_evidence_assessment_created")
            batch.drop_constraint(op.f("fk_evidence_updated_by_id_users"), type_="foreignkey")
            for col in ("updated_by_id", "version", "captured_at", "restricted", "description"):
                batch.drop_column(col)
