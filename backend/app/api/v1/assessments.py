import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy.orm import Session

from app.api.deps import AUTHENTICATED
from app.core.db import get_db
from app.models.enums import AssessmentStatus, AssessmentType
from app.schemas.assessment import (
    AssessmentCreate,
    AssessmentDetail,
    AssessmentOut,
    AssessmentSort,
    AssessmentUpdate,
    MemberIn,
    MemberOut,
    MemberUpdate,
)
from app.schemas.common import SINGLE_LINE, Page
from app.schemas.dashboard import ActivityItem
from app.services import assessments as svc

router = APIRouter(prefix="/assessments", tags=["assessments"], dependencies=AUTHENTICATED)


@router.get("", response_model=Page[AssessmentOut])
def list_assessments(
    request: Request,
    db: Session = Depends(get_db),
    workspace_id: uuid.UUID | None = None,
    q: Annotated[str | None, Query(max_length=200, pattern=SINGLE_LINE)] = None,
    status: Annotated[list[AssessmentStatus] | None, Query(max_length=5)] = None,
    assessment_type: Annotated[list[AssessmentType] | None, Query(max_length=8)] = None,
    sort: AssessmentSort = "updated",
    page: Annotated[int, Query(ge=1, le=10_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 25,
):
    p = request.state.principal
    return svc.list_assessments(
        db,
        p,
        workspace_id or p.org_id,
        q=q,
        status=status,
        assessment_type=assessment_type,
        sort=sort,
        page=page,
        page_size=page_size,
    )


@router.post("", response_model=AssessmentDetail, status_code=201)
def create_assessment(body: AssessmentCreate, request: Request, db: Session = Depends(get_db)):
    out = svc.create_assessment(db, request.state.principal, body)
    db.commit()
    return out


@router.get("/{assessment_id}", response_model=AssessmentDetail)
def get_assessment(assessment_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    return svc.get_detail(db, request.state.principal, assessment_id)


@router.patch("/{assessment_id}", response_model=AssessmentDetail)
def update_assessment(
    assessment_id: uuid.UUID,
    body: AssessmentUpdate,
    request: Request,
    db: Session = Depends(get_db),
):
    out = svc.update_assessment(db, request.state.principal, assessment_id, body)
    db.commit()
    return out


@router.delete("/{assessment_id}", status_code=204)
def delete_assessment(assessment_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    from app.services.evidence.library import remove_files
    from app.services.reportforge.artifacts import remove_files as remove_report_files

    files = svc.delete_assessment(db, request.state.principal, assessment_id)
    db.commit()
    remove_files(files.evidence)  # stored files, once the rows are gone
    remove_report_files(files.reports)
    return Response(status_code=204)


@router.get("/{assessment_id}/members", response_model=list[MemberOut])
def list_members(assessment_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    return svc.get_detail(db, request.state.principal, assessment_id).members


@router.post("/{assessment_id}/members", response_model=list[MemberOut], status_code=201)
def add_member(
    assessment_id: uuid.UUID, body: MemberIn, request: Request, db: Session = Depends(get_db)
):
    out = svc.add_member(db, request.state.principal, assessment_id, body)
    db.commit()
    return out


@router.patch("/{assessment_id}/members/{user_id}", response_model=list[MemberOut])
def update_member(
    assessment_id: uuid.UUID,
    user_id: uuid.UUID,
    body: MemberUpdate,
    request: Request,
    db: Session = Depends(get_db),
):
    out = svc.update_member(db, request.state.principal, assessment_id, user_id, body)
    db.commit()
    return out


@router.delete("/{assessment_id}/members/{user_id}", response_model=list[MemberOut])
def remove_member(
    assessment_id: uuid.UUID, user_id: uuid.UUID, request: Request, db: Session = Depends(get_db)
):
    out = svc.remove_member(db, request.state.principal, assessment_id, user_id)
    db.commit()
    return out


@router.get("/{assessment_id}/activity", response_model=Page[ActivityItem])
def get_activity(
    assessment_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    page: Annotated[int, Query(ge=1, le=10_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 25,
):
    return svc.activity(db, request.state.principal, assessment_id, page=page, page_size=page_size)
