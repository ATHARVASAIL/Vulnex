"""API contracts for AttackGraph AI (Phase 6)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.models.enums import (
    AssetType,
    Confidence,
    Criticality,
    Exposure,
    FindingStatus,
    GraphNodeType,
    GraphRelationshipType,
    RelationshipOrigin,
    Severity,
    ValidationStatus,
)
from app.schemas.common import MULTI_LINE, SINGLE_LINE
from app.schemas.vulnerability import EvidenceOut, HistoryItem

Label = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300, pattern=SINGLE_LINE)
]
Description = Annotated[
    str, StringConstraints(strip_whitespace=True, max_length=4000, pattern=MULTI_LINE)
]
Explanation = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=10, max_length=4000, pattern=MULTI_LINE),
]
Note = Annotated[str, StringConstraints(strip_whitespace=True, max_length=2000, pattern=MULTI_LINE)]
EvidenceIds = Annotated[list[uuid.UUID], Field(max_length=20)]

# Statuses a person may set directly. "AI-suggested" only comes from the AI
# service (Phase 7) and an AI suggestion can be returned to it.
SettableStatus = Literal["unverified", "analyst_validated", "evidence_confirmed"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ---------------------------------------------------------------- read models
class GraphAsset(BaseModel):
    id: uuid.UUID
    name: str
    asset_type: AssetType
    business_criticality: Criticality
    exposure: Exposure


class GraphFinding(BaseModel):
    id: uuid.UUID
    finding_ref: str
    title: str
    severity: Severity
    status: FindingStatus
    live: bool  # false positive, fixed and closed findings are left out of paths
    duplicate_of_ref: str | None
    asset_id: uuid.UUID | None


class GraphNodeOut(BaseModel):
    id: uuid.UUID
    node_type: GraphNodeType
    label: str
    description: str | None
    # In the graph listing, long descriptions are cut (the node detail has all).
    description_truncated: bool = False
    asset: GraphAsset | None
    finding: GraphFinding | None
    is_entry_point: bool
    is_sensitive_resource: bool
    made_by_builder: bool
    created_at: datetime
    updated_at: datetime


class GraphRelationshipOut(BaseModel):
    id: uuid.UUID
    source: uuid.UUID
    target: uuid.UUID
    relationship_type: GraphRelationshipType
    explanation: str
    # In the graph listing, long explanations are cut (the detail has all).
    explanation_truncated: bool = False
    confidence: Confidence
    validation_status: ValidationStatus
    # What paths use: evidence-confirmed without evidence counts as analyst-validated.
    effective_status: ValidationStatus
    origin: RelationshipOrigin
    evidence_count: int
    created_by: str | None
    validated_by: str | None
    validated_at: datetime | None
    ai_analysis_id: uuid.UUID | None
    made_by_builder: bool
    created_at: datetime
    updated_at: datetime


class GraphPermissions(BaseModel):
    edit: bool  # nodes, relationships, builder
    validate_: bool = Field(serialization_alias="validate")  # validation status, evidence links


class GraphOut(BaseModel):
    assessment_id: uuid.UUID
    assessment_name: str
    nodes: list[GraphNodeOut]
    relationships: list[GraphRelationshipOut]
    by_status: dict[ValidationStatus, int]  # relationships, by effective status
    permissions: GraphPermissions
    node_limit: int
    relationship_limit: int
    suppressed: int  # builder-made items an analyst removed


class LinkedEvidenceOut(EvidenceOut):
    finding_ref: str | None
    note: str | None
    linked_by: str | None
    linked_at: datetime | None


class RelationshipDetail(GraphRelationshipOut):
    source_label: str
    target_label: str
    evidence: list[LinkedEvidenceOut]
    history: list[HistoryItem]


class NodeDetail(GraphNodeOut):
    relationships_in: int
    relationships_out: int
    finding_evidence: list[EvidenceOut]  # the linked finding's evidence (newest first)
    finding_evidence_total: int
    history: list[HistoryItem]


class EvidenceOption(BaseModel):
    id: uuid.UUID
    title: str
    evidence_type: str
    finding_ref: str | None
    vulnerability_id: uuid.UUID | None
    created_at: datetime
    related: bool  # belongs to a finding at either end of the relationship
    linked: bool


class EvidenceOptionPage(BaseModel):
    items: list[EvidenceOption]
    total: int
    page: int
    page_size: int


class PathOut(BaseModel):
    node_ids: list[uuid.UUID]
    relationship_ids: list[uuid.UUID]
    labels: list[str]
    status: ValidationStatus
    hops: int
    max_severity: Severity | None
    findings: int


class PathPage(BaseModel):
    items: list[PathOut]
    total: int
    listed: int
    capped: bool
    by_status: dict[ValidationStatus, int]
    entry_points: int
    sensitive_resources: int
    left_out: int  # nodes of findings that are not live
    max_depth: int


class BuildOut(BaseModel):
    nodes_created: int
    nodes_updated: int  # builder-made nodes nobody edited follow their asset/finding
    relationships_created: int
    nodes_removed: int  # builder-made, untouched, and no longer backed by the data
    relationships_removed: int
    skipped_removed_by_analyst: int
    findings_drawn: int
    findings_not_drawn: int  # over the per-build finding limit
    findings_without_asset: int
    findings_below_medium: int
    restored: int
    limit_reached: bool  # the graph's node or relationship limit stopped the build


# --------------------------------------------------------------- write models
class NodeIn(_Strict):
    node_type: GraphNodeType
    label: Label
    description: Description | None = None
    asset_id: uuid.UUID | None = None
    vulnerability_id: uuid.UUID | None = None
    is_entry_point: bool = False
    is_sensitive_resource: bool = False


class NodePatch(_Strict):
    node_type: GraphNodeType | None = None
    label: Label | None = None
    description: Description | None = None
    asset_id: uuid.UUID | None = None
    vulnerability_id: uuid.UUID | None = None
    is_entry_point: bool | None = None
    is_sensitive_resource: bool | None = None


class RelationshipIn(_Strict):
    source_node_id: uuid.UUID
    target_node_id: uuid.UUID
    relationship_type: GraphRelationshipType
    explanation: Explanation
    confidence: Confidence = Confidence.LOW
    validation_status: SettableStatus = "unverified"
    evidence_ids: EvidenceIds = []
    note: Note | None = None


class RelationshipPatch(_Strict):
    relationship_type: GraphRelationshipType | None = None
    explanation: Explanation | None = None
    confidence: Confidence | None = None


class ValidationIn(_Strict):
    status: Literal["unverified", "ai_suggested", "analyst_validated", "evidence_confirmed"]
    note: Note | None = None


class EvidenceLinkIn(_Strict):
    evidence_ids: Annotated[list[uuid.UUID], Field(min_length=1, max_length=20)]
    note: (
        Annotated[str, StringConstraints(strip_whitespace=True, max_length=500, pattern=MULTI_LINE)]
        | None
    ) = None


class BuildIn(_Strict):
    restore_removed: bool = False
