"""Assets and the relationships between them."""

from __future__ import annotations

import uuid

from sqlalchemy import String, Text, UniqueConstraint, Uuid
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
)
from app.models.enums import (
    AssetRelationshipType,
    AssetType,
    Criticality,
    Environment,
    Exposure,
    FindingSource,
)


class Asset(UUIDPk, Timestamps, Base):
    __tablename__ = "assets"
    __table_args__ = (
        UniqueConstraint("assessment_id", "asset_type", "natural_key"),
        scoped_unique("assets"),
    )

    assessment_id: Mapped[uuid.UUID] = assessment_fk()
    name: Mapped[str] = mapped_column(String(512), nullable=False)
    asset_type: Mapped[AssetType] = mapped_column(enum_col(AssetType, "asset_type"), nullable=False)
    environment: Mapped[Environment | None] = mapped_column(
        enum_col(Environment, "asset_environment")
    )
    ip_address: Mapped[str | None] = mapped_column(String(64))
    url: Mapped[str | None] = mapped_column(String(2048))
    technology: Mapped[list[str]] = mapped_column(JsonType, nullable=False, default=list)
    business_criticality: Mapped[Criticality] = mapped_column(
        enum_col(Criticality, "asset_criticality"), nullable=False, default=Criticality.MEDIUM
    )
    exposure: Mapped[Exposure] = mapped_column(
        enum_col(Exposure, "asset_exposure"), nullable=False, default=Exposure.UNKNOWN
    )
    description: Mapped[str | None] = mapped_column(Text)
    # Normalized identity used by importers for get-or-create (lowercased host,
    # canonical URL, IP). Unique per assessment and type.
    natural_key: Mapped[str] = mapped_column(String(1024), nullable=False)
    source: Mapped[FindingSource] = mapped_column(
        enum_col(FindingSource, "asset_source"), nullable=False, default=FindingSource.MANUAL
    )


class AssetRelationship(UUIDPk, Timestamps, Base):
    __tablename__ = "asset_relationships"
    __table_args__ = (
        UniqueConstraint(
            "assessment_id", "source_asset_id", "target_asset_id", "relationship_type"
        ),
        same_assessment_fk("source_asset_id", "assets", "fk_assetrel_src", ondelete="CASCADE"),
        same_assessment_fk("target_asset_id", "assets", "fk_assetrel_tgt", ondelete="CASCADE"),
    )

    assessment_id: Mapped[uuid.UUID] = assessment_fk()
    source_asset_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    target_asset_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    relationship_type: Mapped[AssetRelationshipType] = mapped_column(
        enum_col(AssetRelationshipType, "asset_relationship_type"), nullable=False
    )
