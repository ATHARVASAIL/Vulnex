"""AI Security Analyst (Phase 7). Every call to the AI provider is made by
the backend; the API key never leaves the server."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy.orm import Session

from app.api.deps import AUTHENTICATED
from app.core.db import get_db
from app.models.enums import AIAnalysisType
from app.schemas.ai import (
    AIStatusOut,
    AnalysisDetail,
    AnalysisPage,
    AnalysisRequest,
    SuggestionIn,
)
from app.schemas.attack_graph import RelationshipDetail
from app.services.ai import analyst

router = APIRouter(tags=["ai analyst"], dependencies=AUTHENTICATED)


@router.get("/ai/status", response_model=AIStatusOut)
def ai_status(request: Request, db: Session = Depends(get_db)):
    """Whether AI is configured, the model, limits, today's usage and the analysis types."""
    return analyst.status(db, request.state.principal)


@router.post(
    "/assessments/{assessment_id}/ai/analyses", response_model=AnalysisDetail, status_code=201
)
def run_analysis(
    assessment_id: uuid.UUID,
    body: AnalysisRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    """Run an analysis (201), or return an identical recent one (200, `reused`).
    A provider failure or a rejected answer is stored and returned with its status."""
    out, created = analyst.run(db, request.state.principal, assessment_id, body)
    db.commit()
    if not created:
        response.status_code = 200
    return out


@router.get("/assessments/{assessment_id}/ai/analyses", response_model=AnalysisPage)
def list_analyses(
    assessment_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    analysis_type: AIAnalysisType | None = None,
    finding_id: uuid.UUID | None = None,
    page: Annotated[int, Query(ge=1, le=10_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 25,
):
    return analyst.list_analyses(
        db,
        request.state.principal,
        assessment_id,
        analysis_type=analysis_type,
        finding_id=finding_id,
        page=page,
        page_size=page_size,
    )


@router.get("/ai/analyses/{analysis_id}", response_model=AnalysisDetail)
def get_analysis(analysis_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    return analyst.detail(db, request.state.principal, analysis_id)


@router.post(
    "/ai/analyses/{analysis_id}/graph-suggestions",
    response_model=RelationshipDetail,
    status_code=201,
    response_model_by_alias=True,
)
def add_graph_suggestion(
    analysis_id: uuid.UUID, body: SuggestionIn, request: Request, db: Session = Depends(get_db)
):
    """Add one relationship suggestion to the attack graph as AI-suggested."""
    out = analyst.add_suggestion(db, request.state.principal, analysis_id, body.index)
    db.commit()
    return out
