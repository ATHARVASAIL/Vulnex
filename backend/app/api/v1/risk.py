"""Risk intelligence engine (Phase 8).

The contextual risk score is VULNEX's own calculation, shown next to the
official CVSS score and never written over it. Every score comes with the
factors that produced it.
"""

import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.api.deps import AUTHENTICATED
from app.core.db import get_db
from app.schemas.common import SINGLE_LINE
from app.schemas.risk import (
    AcceptanceHistory,
    AcceptancePage,
    FindingRisk,
    PathRiskPage,
    RecalcOut,
    RenewIn,
    RiskContextIn,
    RiskPage,
    RiskSummary,
)
from app.services.risk import engine

router = APIRouter(tags=["risk"], dependencies=AUTHENTICATED)
PageNo = Annotated[int, Query(ge=1, le=10_000)]
PageSize = Annotated[int, Query(ge=1, le=100)]


@router.get("/assessments/{assessment_id}/risk/summary", response_model=RiskSummary)
def risk_summary(assessment_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    """Business-priority counts, score distribution, inputs still missing,
    acceptance states and attack-path risk for one assessment."""
    return engine.summary(db, request.state.principal, assessment_id)


@router.get("/assessments/{assessment_id}/risk/findings", response_model=RiskPage)
def risk_findings(
    assessment_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    q: Annotated[str | None, Query(max_length=200, pattern=SINGLE_LINE)] = None,
    band: Literal["P1", "P2", "P3", "P4"] | None = None,
    include_not_live: bool = False,
    sort: Literal["score", "cvss", "ref"] = "score",
    page: PageNo = 1,
    page_size: PageSize = 25,
):
    """Findings ranked by contextual risk (official CVSS alongside)."""
    return engine.ranked(
        db,
        request.state.principal,
        assessment_id,
        q=q,
        band=band,
        include_not_live=include_not_live,
        sort=sort,
        page=page,
        page_size=page_size,
    )


@router.get("/assessments/{assessment_id}/risk/paths", response_model=PathRiskPage)
def risk_paths(assessment_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    """Potential attack paths with their risk (worst finding × validation weight)."""
    return engine.path_risks(db, request.state.principal, assessment_id)


@router.post("/assessments/{assessment_id}/risk/recalculate", response_model=RecalcOut)
def recalculate(assessment_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    """Save the current contextual scores of every finding (a snapshot)."""
    out = engine.recalculate(db, request.state.principal, assessment_id)
    db.commit()
    return out


@router.get("/assessments/{assessment_id}/risk/acceptances", response_model=AcceptancePage)
def acceptances(
    assessment_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    state: Literal["active", "expiring", "expired"] | None = None,
    page: PageNo = 1,
    page_size: PageSize = 25,
):
    """Active risk acceptances, expired and soon-to-expire first."""
    return engine.list_acceptances(
        db, request.state.principal, assessment_id, state=state, page=page, page_size=page_size
    )


@router.get("/vulnerabilities/{vuln_id}/risk", response_model=FindingRisk)
def finding_risk(vuln_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    """The finding's contextual risk with every factor, next to its official CVSS."""
    return engine.finding_risk(db, request.state.principal, vuln_id)


@router.put("/vulnerabilities/{vuln_id}/risk/context", response_model=FindingRisk)
def set_risk_context(
    vuln_id: uuid.UUID, body: RiskContextIn, request: Request, db: Session = Depends(get_db)
):
    """Record what the analyst knows (data sensitivity, exploit maturity, business
    impact, login required). Replaces the recorded values; null = not recorded."""
    out = engine.set_context(db, request.state.principal, vuln_id, body)
    db.commit()
    return out


@router.get("/vulnerabilities/{vuln_id}/risk/acceptances", response_model=AcceptanceHistory)
def acceptance_history(vuln_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    """The finding's risk acceptances, newest first (ended ones included; the
    newest 100 are listed, `total` counts all)."""
    return engine.acceptance_history(db, request.state.principal, vuln_id)


@router.post("/vulnerabilities/{vuln_id}/risk/acceptance/renew", response_model=FindingRisk)
def renew(vuln_id: uuid.UUID, body: RenewIn, request: Request, db: Session = Depends(get_db)):
    """Review an accepted risk: end the current acceptance and start a new one
    with a new justification and expiry."""
    out = engine.renew_acceptance(db, request.state.principal, vuln_id, body)
    db.commit()
    return out
