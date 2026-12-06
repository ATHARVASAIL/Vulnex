"""Phase 4: scanner imports.

* evidence.import_job_id — evidence created by an import is linked to it, so
  the import can be undone precisely (same-assessment composite FK).
* uq_import_once — the same file (sha256) is imported into an assessment at
  most once; failed attempts do not count.

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-01
"""
import warnings
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

DONE = "status IN ('succeeded', 'partial')"


def upgrade() -> None:
    # SQLite batch mode reflects related tables; their expression index
    # (uq_assessments_org_lower_name) cannot be reflected and is not touched.
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", message="Skipped unsupported reflection")
        _add_evidence_link()
    op.create_index(
        "uq_import_once",
        "import_jobs",
        ["assessment_id", "sha256"],
        unique=True,
        postgresql_where=sa.text(DONE),
        sqlite_where=sa.text(DONE),
    )


def _add_evidence_link() -> None:
    with op.batch_alter_table("evidence") as batch:
        batch.add_column(sa.Column("import_job_id", sa.Uuid(), nullable=True))
        batch.create_index("ix_evidence_import_job_id", ["import_job_id"])
        batch.create_foreign_key(
            "fk_evidence_import_scoped",
            "import_jobs",
            ["import_job_id", "assessment_id"],
            ["id", "assessment_id"],
        )


def downgrade() -> None:
    op.drop_index("uq_import_once", table_name="import_jobs")
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", message="Skipped unsupported reflection")
        _drop_evidence_link()


def _drop_evidence_link() -> None:
    with op.batch_alter_table("evidence") as batch:
        batch.drop_constraint("fk_evidence_import_scoped", type_="foreignkey")
        batch.drop_index("ix_evidence_import_job_id")
        batch.drop_column("import_job_id")
