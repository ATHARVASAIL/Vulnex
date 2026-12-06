"""Correlation and deduplication (Phase 5)."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy.orm import Session

from app.api.deps import AUTHENTICATED
from app.core.db import get_db
from app.schemas.dedup import (
    CorrelationBy,
    CorrelationPage,
    DismissalOut,
    DismissalPage,
    DismissIn,
    MergeIn,
    RelatedOut,
    SuggestionPage,
    UnmergeIn,
)
from app.schemas.vulnerability import VulnerabilityDetail
from app.services import vulnerabilities as vulns
from app.services.vulniq import dedup as svc
from app.services.vulniq.similarity import SUGGEST_AT

router = APIRouter(tags=["deduplication"], dependencies=AUTHENTICATED)
PageNo = Annotated[int, Query(ge=1, le=10_000)]
PageSize = Annotated[int, Query(ge=1, le=100)]


@router.get("/assessments/{assessment_id}/duplicate-suggestions", response_model=SuggestionPage)
def list_suggestions(
    assessment_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    finding_id: uuid.UUID | None = None,
    min_score: Annotated[int, Query(ge=SUGGEST_AT, le=100)] = SUGGEST_AT,
    page: PageNo = 1,
    page_size: PageSize = 25,
):
    """Pairs of findings that look like the same issue, with the reasons."""
    return svc.suggestions(
        db,
        request.state.principal,
        assessment_id,
        page=page,
        page_size=page_size,
        min_score=min_score,
        finding_id=finding_id,
    )


@router.get("/assessments/{assessment_id}/duplicate-dismissals", response_model=DismissalPage)
def list_dismissals(
    assessment_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    page: PageNo = 1,
    page_size: PageSize = 25,
):
    return svc.list_dismissals(
        db, request.state.principal, assessment_id, page=page, page_size=page_size
    )


@router.post(
    "/assessments/{assessment_id}/duplicate-dismissals",
    response_model=DismissalOut,
    status_code=201,
)
def dismiss_pair(
    assessment_id: uuid.UUID, body: DismissIn, request: Request, db: Session = Depends(get_db)
):
    """Record that two findings are not duplicates."""
    out = svc.dismiss(db, request.state.principal, assessment_id, body.finding_ids, body.note)
    db.commit()
    return out


@router.delete("/duplicate-dismissals/{dismissal_id}", status_code=204)
def withdraw_dismissal(dismissal_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    svc.restore_dismissal(db, request.state.principal, dismissal_id)
    db.commit()
    return Response(status_code=204)


@router.post("/vulnerabilities/{vuln_id}/merge", response_model=VulnerabilityDetail)
def merge(vuln_id: uuid.UUID, body: MergeIn, request: Request, db: Session = Depends(get_db)):
    """Merge `duplicate_ids` into this finding (the one kept)."""
    p = request.state.principal
    svc.merge(db, p, vuln_id, body.duplicate_ids, body.note)
    db.commit()
    return vulns.get_detail(db, p, vuln_id)


@router.post("/vulnerabilities/{vuln_id}/unmerge", response_model=VulnerabilityDetail)
def unmerge(vuln_id: uuid.UUID, body: UnmergeIn, request: Request, db: Session = Depends(get_db)):
    """Separate this finding from the finding it was merged into."""
    p = request.state.principal
    svc.unmerge(db, p, vuln_id, body.note, body.dismiss)
    db.commit()
    return vulns.get_detail(db, p, vuln_id)


@router.get("/vulnerabilities/{vuln_id}/related", response_model=RelatedOut)
def related(vuln_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    return svc.related(db, request.state.principal, vuln_id)


@router.get("/assessments/{assessment_id}/correlations", response_model=CorrelationPage)
def correlations(
    assessment_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    by: CorrelationBy = "weakness",
    page: PageNo = 1,
    page_size: PageSize = 25,
):
    """Active findings grouped by shared weakness, endpoint or asset."""
    return svc.correlations(
        db, request.state.principal, assessment_id, by=by, page=page, page_size=page_size
    )
