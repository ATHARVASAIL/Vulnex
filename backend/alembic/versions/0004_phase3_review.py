"""Phase 3 review: one active risk acceptance per finding; host-like asset keys.

* Revokes all but the newest active risk acceptance per finding (left behind by
  concurrent requests before row locking), then adds a partial unique index so
  a finding can never hold two active acceptances again.
* Domains, subdomains and hosts are identified by their host name even when a
  URL is recorded. Existing keys are recomputed unless that would collide with
  another asset (left unchanged; the collision is a pre-existing duplicate).

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-01
"""
from collections.abc import Sequence
from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

HOST_LIKE = ("domain", "subdomain", "host")


def upgrade() -> None:
    conn = op.get_bind()
    now = datetime.now(UTC)

    active = conn.execute(
        sa.text(
            "SELECT id, vulnerability_id FROM risk_acceptances WHERE revoked_at IS NULL "
            "ORDER BY vulnerability_id, accepted_at DESC, id DESC"
        )
    ).all()
    keep: set = set()
    for rid, vid in active:
        if vid in keep:
            conn.execute(
                sa.text("UPDATE risk_acceptances SET revoked_at = :now WHERE id = :id").bindparams(
                    sa.bindparam("now", type_=sa.DateTime(timezone=True))
                ),
                {"now": now, "id": rid},
            )
        else:
            keep.add(vid)

    op.create_index(
        "uq_riskacc_one_active",
        "risk_acceptances",
        ["vulnerability_id"],
        unique=True,
        postgresql_where=sa.text("revoked_at IS NULL"),
        sqlite_where=sa.text("revoked_at IS NULL"),
    )

    rows = conn.execute(
        sa.text(
            "SELECT id, assessment_id, asset_type, name, natural_key FROM assets "
            "WHERE asset_type IN ('domain', 'subdomain', 'host')"
        )
    ).all()
    for aid, assessment_id, asset_type, name, key in rows:
        new_key = name.strip().lower().rstrip(".")
        if new_key == key:
            continue
        clash = conn.execute(
            sa.text(
                "SELECT 1 FROM assets WHERE assessment_id = :a AND asset_type = :t "
                "AND natural_key = :k AND id <> :id"
            ),
            {"a": assessment_id, "t": asset_type, "k": new_key, "id": aid},
        ).first()
        if clash is None:
            conn.execute(
                sa.text("UPDATE assets SET natural_key = :k WHERE id = :id"),
                {"k": new_key, "id": aid},
            )


def downgrade() -> None:
    # Recomputed asset keys stay valid identities; only the index is removed.
    op.drop_index("uq_riskacc_one_active", table_name="risk_acceptances")
