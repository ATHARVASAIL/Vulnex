"""Index findings by owner (release 1.0.0 review).

The team list, a user's page and "My work" count each person's open findings
across all assessments. With only (assessment_id, owner_id) indexed, that
count read every finding in the database (about 180 ms warm on 500,000
findings, several seconds under I/O load). A partial index on owned findings
makes it an index lookup.

Revision ID: 0014
Revises: 0013
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision: str = "0014"
down_revision: str | None = "0013"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index(
        "ix_vuln_owner_status",
        "vulnerabilities",
        ["owner_id", "status"],
        postgresql_where=sa.text("owner_id IS NOT NULL"),
        sqlite_where=sa.text("owner_id IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_index("ix_vuln_owner_status", table_name="vulnerabilities")
