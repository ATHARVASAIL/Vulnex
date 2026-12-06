from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.models.enums import (
    AssetRelationshipType,
    AssetType,
    Criticality,
    Environment,
    Exposure,
    FindingSource,
)
from app.schemas.common import SINGLE_LINE, LongText
from app.schemas.dashboard import SeverityCounts

AssetName = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=512, pattern=SINGLE_LINE)
]
ShortText = Annotated[
    str, StringConstraints(strip_whitespace=True, max_length=2048, pattern=SINGLE_LINE)
]
Tech = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=60, pattern=SINGLE_LINE)
]


class AssetCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    assessment_id: uuid.UUID
    name: AssetName
    asset_type: AssetType
    environment: Environment | None = None
    ip_address: ShortText | None = None
    url: ShortText | None = None
    technology: list[Tech] = Field(default_factory=list, max_length=25)
    business_criticality: Criticality = Criticality.MEDIUM
    exposure: Exposure = Exposure.UNKNOWN
    description: LongText | None = None


class AssetUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: AssetName | None = None
    asset_type: AssetType | None = None
    environment: Environment | None = None
    ip_address: ShortText | None = None
    url: ShortText | None = None
    technology: list[Tech] | None = Field(default=None, max_length=25)
    business_criticality: Criticality | None = None
    exposure: Exposure | None = None
    description: LongText | None = None


class AssetPermissions(BaseModel):
    edit: bool
    delete: bool


class AssetOut(BaseModel):
    id: uuid.UUID
    assessment_id: uuid.UUID
    assessment_name: str
    name: str
    asset_type: AssetType
    environment: Environment | None
    ip_address: str | None
    url: str | None
    technology: list[str]
    business_criticality: Criticality
    exposure: Exposure
    description: str | None
    source: FindingSource
    created_at: datetime
    updated_at: datetime
    findings: SeverityCounts  # active, non-duplicate findings
    findings_total: int
    relationship_count: int
    permissions: AssetPermissions


class AssetRef(BaseModel):
    id: uuid.UUID
    name: str
    asset_type: AssetType


class RelationshipOut(BaseModel):
    id: uuid.UUID
    relationship_type: AssetRelationshipType
    direction: Literal["outgoing", "incoming"]
    other: AssetRef


class AssetDetail(AssetOut):
    relationships: list[RelationshipOut]


class RelationshipCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source_asset_id: uuid.UUID
    target_asset_id: uuid.UUID
    relationship_type: AssetRelationshipType


class GraphNode(BaseModel):
    id: uuid.UUID
    name: str
    asset_type: AssetType
    business_criticality: Criticality
    exposure: Exposure
    findings: SeverityCounts
    findings_total: int


class GraphEdge(BaseModel):
    id: uuid.UUID
    source: uuid.UUID
    target: uuid.UUID
    relationship_type: AssetRelationshipType


class AssetGraph(BaseModel):
    assessment_id: uuid.UUID
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    truncated: bool
    can_edit: bool


AssetSort = Literal["name", "criticality", "findings", "updated", "type"]
