"""AI Security Analyst (Phase 7): the analysis output contract and API shapes.

`AnalysisOutput` is both the schema the model must answer in (sent as the
input schema of a forced tool call) and what the API returns. Facts must
cite references; hypotheses carry reasoning and confidence; relationship
suggestions can only connect two findings and never carry a validation
status — anything the AI proposes for the graph is "AI-suggested".
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from app.models.enums import (
    AIAnalysisStatus,
    AIAnalysisType,
    Confidence,
    FindingStatus,
    GraphRelationshipType,
    Severity,
)

FindingRef = Annotated[str, StringConstraints(pattern=r"^VX-\d{4,7}$")]
EvidenceRef = Annotated[str, StringConstraints(pattern=r"^EV-\d{1,4}$")]


def _text(lo: int, hi: int):
    return Annotated[str, StringConstraints(strip_whitespace=True, min_length=lo, max_length=hi)]


class _Out(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Fact(_Out):
    statement: _text(5, 1000)
    finding_refs: list[FindingRef] = Field(default_factory=list, max_length=25)
    evidence_refs: list[EvidenceRef] = Field(default_factory=list, max_length=25)

    @model_validator(mode="after")
    def _cited(self) -> Fact:
        if not self.finding_refs and not self.evidence_refs:
            raise ValueError("a fact must cite at least one finding or evidence reference")
        return self


class Hypothesis(_Out):
    statement: _text(5, 1000)
    reasoning: _text(10, 1500)
    confidence: Confidence
    finding_refs: list[FindingRef] = Field(default_factory=list, max_length=25)
    evidence_refs: list[EvidenceRef] = Field(default_factory=list, max_length=25)


class Recommendation(_Out):
    title: _text(3, 200)
    detail: _text(10, 2000)
    priority: Confidence
    finding_refs: list[FindingRef] = Field(default_factory=list, max_length=25)


class RelationshipSuggestion(_Out):
    source_ref: FindingRef
    target_ref: FindingRef
    relationship_type: GraphRelationshipType
    explanation: _text(20, 1500)
    confidence: Confidence
    evidence_refs: list[EvidenceRef] = Field(default_factory=list, max_length=25)

    @model_validator(mode="after")
    def _two_findings(self) -> RelationshipSuggestion:
        if self.source_ref == self.target_ref:
            raise ValueError("a relationship connects two different findings")
        return self


class Priority(_Out):
    finding_ref: FindingRef
    rank: int = Field(ge=1, le=1000)
    reason: _text(10, 1000)


class AnalysisOutput(_Out):
    summary: _text(10, 4000)
    facts: list[Fact] = Field(default_factory=list, max_length=40)
    hypotheses: list[Hypothesis] = Field(default_factory=list, max_length=30)
    missing_information: list[_text(3, 500)] = Field(default_factory=list, max_length=30)
    recommendations: list[Recommendation] = Field(default_factory=list, max_length=40)
    relationships: list[RelationshipSuggestion] = Field(default_factory=list, max_length=30)
    priorities: list[Priority] = Field(default_factory=list, max_length=100)


def _inline(schema: dict[str, Any]) -> dict[str, Any]:
    """Pydantic's JSON schema with $refs resolved and titles dropped, for the
    tool definition."""
    defs = schema.get("$defs", {})

    def walk(node: Any) -> Any:
        if isinstance(node, dict):
            if "$ref" in node:
                return walk(defs[node["$ref"].split("/")[-1]])
            return {k: walk(v) for k, v in node.items() if k not in ("title", "$defs")}
        if isinstance(node, list):
            return [walk(v) for v in node]
        return node

    return walk(schema)


TOOL_NAME = "submit_analysis"
ANALYSIS_TOOL: dict[str, Any] = {
    "name": TOOL_NAME,
    "description": (
        "Submit the analysis. Facts cite the VX-/EV- references they rest on; "
        "inferences go in hypotheses; unknowns go in missing_information."
    ),
    "input_schema": _inline(AnalysisOutput.model_json_schema()),
}


# ------------------------------------------------------------------ API
class AnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    analysis_type: AIAnalysisType
    finding_ids: list[uuid.UUID] = Field(default_factory=list, max_length=60)
    # An attack path, as the ordered relationship ids from GET /attack-paths.
    path_relationship_ids: list[uuid.UUID] = Field(default_factory=list, max_length=20)
    force: bool = False  # run again even if an identical analysis exists


class AITypeOut(BaseModel):
    analysis_type: AIAnalysisType
    label: str
    description: str
    subject: Literal["finding", "findings", "assessment", "path"]
    min_findings: int
    max_findings: int


class AIStatusOut(BaseModel):
    configured: bool
    provider: str
    model: str | None
    max_output_tokens: int
    daily_token_budget: int  # 0 = no limit
    used_today: int  # tokens used today by the caller's workspace
    reuse_hours: int
    includes_evidence: bool
    cost_estimates: bool
    types: list[AITypeOut]


class FindingRefOut(BaseModel):
    id: uuid.UUID
    finding_ref: str
    title: str | None = None
    severity: Severity | None = None
    status: FindingStatus | None = None
    exists: bool = True


class EvidenceRefOut(BaseModel):
    id: uuid.UUID
    title: str | None = None
    finding_ref: str | None = None
    exists: bool = True


class SuggestionState(BaseModel):
    index: int
    relationship_id: uuid.UUID | None = None  # already in the graph
    blocked: str | None = None  # why it can't be added (e.g. a finding was deleted)


class AIPermissions(BaseModel):
    run: bool
    add_to_graph: bool


class AnalysisSummary(BaseModel):
    id: uuid.UUID
    assessment_id: uuid.UUID
    analysis_type: AIAnalysisType
    label: str
    status: AIAnalysisStatus
    subject_type: str
    subject_label: str
    finding_refs: list[str]
    model: str
    input_tokens: int
    output_tokens: int
    cost_estimate: float | None
    created_by: str | None
    created_at: datetime


class AnalysisDetail(AnalysisSummary):
    prompt_version: str
    failure_reason: str | None
    problems: list[str]
    masked: bool
    output: AnalysisOutput | None
    findings: dict[str, FindingRefOut]
    evidence: dict[str, EvidenceRefOut]
    suggestions: list[SuggestionState]
    permissions: AIPermissions
    reused: bool = False


class AnalysisPage(BaseModel):
    items: list[AnalysisSummary]
    total: int
    page: int
    page_size: int
    permissions: AIPermissions


class SuggestionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    index: int = Field(ge=0, le=29)
