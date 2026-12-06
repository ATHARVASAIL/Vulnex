"""AttackGraph AI storage: nodes, relationships, and relationship evidence links.

Every relationship carries type, explanation, confidence and validation status.
The honesty rules are enforced in three places:

* the database: an AI-origin relationship can't be stored as validated unless a
  human validation is recorded (`ai_needs_human_validation`), and a rule-made
  relationship can't be stored as validated without one either;
* the service layer (`services/attackgraph/graph.py`): evidence-confirmed needs
  at least one linked evidence item, AI suggestions need a stated reason to be
  validated, and AI suggestions can't be created through the API;
* the read side (`services/attackgraph/paths.py`): a path is only as strong as
  its weakest hop, and an "evidence-confirmed" hop that has lost its evidence
  counts as analyst-validated.

Edges point in the direction an attacker could move.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Index,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base
from app.models._base import (
    JsonType,
    Timestamps,
    UUIDPk,
    assessment_fk,
    enum_col,
    same_assessment_fk,
    scoped_unique,
    user_fk,
    utcnow,
)
from app.models.enums import (
    Confidence,
    GraphNodeType,
    GraphRelationshipType,
    RelationshipOrigin,
    ValidationStatus,
)


class AttackGraphNode(UUIDPk, Timestamps, Base):
    __tablename__ = "attack_graph_nodes"
    __table_args__ = (
        scoped_unique("attack_graph_nodes"),
        same_assessment_fk("asset_id", "assets", "fk_graphnode_asset_scoped"),
        same_assessment_fk("vulnerability_id", "vulnerabilities", "fk_graphnode_vuln_scoped"),
        # One node per finding: two nodes for one finding would split its paths.
        Index(
            "uq_graph_node_finding",
            "vulnerability_id",
            unique=True,
            postgresql_where=text("vulnerability_id IS NOT NULL"),
            sqlite_where=text("vulnerability_id IS NOT NULL"),
        ),
        # Nodes made by the graph builder are identified by a stable key, so a
        # rebuild never creates them twice (also under concurrent builds).
        UniqueConstraint("assessment_id", "builder_key", name="uq_graph_node_builder_key"),
    )

    assessment_id: Mapped[uuid.UUID] = assessment_fk()
    node_type: Mapped[GraphNodeType] = mapped_column(
        enum_col(GraphNodeType, "graph_node_type"), nullable=False
    )
    label: Mapped[str] = mapped_column(String(300), nullable=False)
    asset_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, index=True)
    vulnerability_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, index=True)
    is_entry_point: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_sensitive_resource: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    properties: Mapped[dict] = mapped_column(JsonType, nullable=False, default=dict)
    # Phase 6 (0007)
    builder_key: Mapped[str | None] = mapped_column(String(160))
    created_by_id: Mapped[uuid.UUID | None] = user_fk()
    # Set when an analyst edits a builder-made node; the builder then leaves it alone.
    edited_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AttackGraphRelationship(UUIDPk, Timestamps, Base):
    __tablename__ = "attack_graph_relationships"
    __table_args__ = (
        CheckConstraint("source_node_id <> target_node_id", name="no_self_loop"),
        # Defence in depth for the core honesty rule: a relationship that
        # originated from AI can never be stored as evidence-confirmed or
        # analyst-validated unless a human validator is recorded.
        # Uses validated_at (not validated_by_id) so deleting the validating
        # user — which nulls validated_by_id — cannot violate the check.
        CheckConstraint(
            "origin <> 'ai' OR validation_status IN ('ai_suggested', 'unverified') "
            "OR validated_at IS NOT NULL",
            name="ai_needs_human_validation",
        ),
        # Only AI output may carry the "AI-suggested" label.
        CheckConstraint(
            "validation_status <> 'ai_suggested' OR origin = 'ai'",
            name="ai_suggested_only_from_ai",
        ),
        # Any validated claim records when a human validated it (0007).
        CheckConstraint(
            "validation_status NOT IN ('analyst_validated', 'evidence_confirmed') "
            "OR validated_at IS NOT NULL",
            name="validated_has_timestamp",
        ),
        # One relationship of a given type between two nodes.
        UniqueConstraint(
            "source_node_id", "target_node_id", "relationship_type", name="uq_graphrel_pair_type"
        ),
        UniqueConstraint("assessment_id", "builder_key", name="uq_graphrel_builder_key"),
        scoped_unique("attack_graph_relationships"),
        same_assessment_fk(
            "source_node_id", "attack_graph_nodes", "fk_graphrel_source_scoped", ondelete="CASCADE"
        ),
        same_assessment_fk(
            "target_node_id", "attack_graph_nodes", "fk_graphrel_target_scoped", ondelete="CASCADE"
        ),
        same_assessment_fk("ai_analysis_id", "ai_analyses", "fk_graphrel_ai_scoped"),
    )

    assessment_id: Mapped[uuid.UUID] = assessment_fk()
    source_node_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    target_node_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    relationship_type: Mapped[GraphRelationshipType] = mapped_column(
        enum_col(GraphRelationshipType, "graph_relationship_type"), nullable=False
    )
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[Confidence] = mapped_column(
        enum_col(Confidence, "graph_confidence"), nullable=False, default=Confidence.LOW
    )
    validation_status: Mapped[ValidationStatus] = mapped_column(
        enum_col(ValidationStatus, "validation_status"),
        nullable=False,
        default=ValidationStatus.UNVERIFIED,
    )
    origin: Mapped[RelationshipOrigin] = mapped_column(
        enum_col(RelationshipOrigin, "relationship_origin"), nullable=False
    )
    created_by_id: Mapped[uuid.UUID | None] = user_fk()
    validated_by_id: Mapped[uuid.UUID | None] = user_fk()
    validated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ai_analysis_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, index=True)
    # Phase 6 (0007): stable key of a rule-made relationship (see the builder).
    builder_key: Mapped[str | None] = mapped_column(String(200))


class RelationshipEvidence(UUIDPk, Base):
    __tablename__ = "relationship_evidence"
    __table_args__ = (
        UniqueConstraint("relationship_id", "evidence_id"),
        same_assessment_fk(
            "relationship_id",
            "attack_graph_relationships",
            "fk_relev_rel_scoped",
            ondelete="CASCADE",
        ),
        same_assessment_fk("evidence_id", "evidence", "fk_relev_evid", ondelete="CASCADE"),
    )

    assessment_id: Mapped[uuid.UUID] = assessment_fk()
    relationship_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    evidence_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    note: Mapped[str | None] = mapped_column(Text)
    # Phase 6 (0007)
    linked_by_id: Mapped[uuid.UUID | None] = user_fk()
    linked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=utcnow)


class GraphSuppression(UUIDPk, Base):
    """A builder-made node or relationship an analyst deleted. The builder
    doesn't re-create it until the analyst asks to restore removed items."""

    __tablename__ = "attack_graph_suppressions"
    __table_args__ = (
        UniqueConstraint("assessment_id", "builder_key", name="uq_graph_suppression_key"),
    )

    assessment_id: Mapped[uuid.UUID] = assessment_fk()
    builder_key: Mapped[str] = mapped_column(String(200), nullable=False)
    created_by_id: Mapped[uuid.UUID | None] = user_fk()
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
