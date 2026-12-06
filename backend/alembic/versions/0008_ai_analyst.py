"""Phase 7: AI Security Analyst.

* `ai_analyses.context_sha256`: hash of the exact inputs, so an identical
  analysis can be reused instead of paying for it again.
* `ai_analyses.status` may be `running`: the row inserted before the provider
  call reserves its tokens, so concurrent calls can't overrun the daily budget
  and the per-user rate limit holds across workers.
* Indexes for reuse lookups, the history list, the daily token budget and the
  per-user rate limit.

Revision ID: 0008
Revises: 0007
"""

import warnings
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0008"
down_revision: str | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

STATUS_OLD = "status IN ('succeeded', 'failed', 'rejected')"
STATUS_NEW = "status IN ('running', 'succeeded', 'failed', 'rejected')"


def _quiet():
    # SQLite batch mode reflects the referenced assessments table, whose
    # expression index it can't reflect (harmless; the table isn't rebuilt).
    w = warnings.catch_warnings()
    w.__enter__()
    warnings.filterwarnings("ignore", message="Skipped unsupported reflection")
    return w


def upgrade() -> None:
    w = _quiet()
    try:
        _upgrade()
    finally:
        w.__exit__(None, None, None)


def downgrade() -> None:
    w = _quiet()
    try:
        _downgrade()
    finally:
        w.__exit__(None, None, None)


def _upgrade() -> None:
    with op.batch_alter_table("ai_analyses") as batch:
        batch.add_column(sa.Column("context_sha256", sa.String(length=64), nullable=True))
        batch.create_index(
            "ix_ai_analyses_reuse", ["assessment_id", "analysis_type", "context_sha256"]
        )
        batch.create_index("ix_ai_analyses_assessment_created", ["assessment_id", "created_at"])
        batch.create_index("ix_ai_analyses_created_at", ["created_at"])
        batch.create_index("ix_ai_analyses_creator_created", ["created_by_id", "created_at"])
        batch.drop_constraint(op.f("ck_ai_analyses_ai_analysis_status"), type_="check")
        batch.create_check_constraint(op.f("ck_ai_analyses_ai_analysis_status"), STATUS_NEW)


def _downgrade() -> None:
    op.execute(
        "UPDATE ai_analyses SET status = 'failed', failure_reason = 'interrupted' "
        "WHERE status = 'running'"
    )
    with op.batch_alter_table("ai_analyses") as batch:
        batch.drop_constraint(op.f("ck_ai_analyses_ai_analysis_status"), type_="check")
        batch.create_check_constraint(op.f("ck_ai_analyses_ai_analysis_status"), STATUS_OLD)
        batch.drop_index("ix_ai_analyses_creator_created")
        batch.drop_index("ix_ai_analyses_created_at")
        batch.drop_index("ix_ai_analyses_assessment_created")
        batch.drop_index("ix_ai_analyses_reuse")
        batch.drop_column("context_sha256")
