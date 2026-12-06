import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy.orm import Session

from app.api.deps import AUTHENTICATED
from app.core.db import get_db
from app.models.enums import FindingSource, FindingStatus, Severity
from app.schemas.common import SINGLE_LINE
from app.schemas.vulnerability import (
    StatusChange,
    VulnerabilityCreate,
    VulnerabilityDetail,
    VulnerabilityPage,
    VulnerabilityUpdate,
    VulnSort,
)
from app.services import vulnerabilities as svc
from app.services.access import infer_workspace

router = APIRouter(prefix="/vulnerabilities", tags=["vulnerabilities"], dependencies=AUTHENTICATED)


@router.get("", response_model=VulnerabilityPage)
def list_vulnerabilities(
    request: Request,
    db: Session = Depends(get_db),
    workspace_id: uuid.UUID | None = None,
    assessment_id: uuid.UUID | None = None,
    asset_id: uuid.UUID | None = None,
    import_id: uuid.UUID | None = None,
    q: Annotated[str | None, Query(max_length=200, pattern=SINGLE_LINE)] = None,
    severity: Annotated[list[Severity] | None, Query(max_length=5)] = None,
    status: Annotated[list[FindingStatus] | None, Query(max_length=7)] = None,
    source: Annotated[list[FindingSource] | None, Query(max_length=7)] = None,
    owner_id: uuid.UUID | None = None,
    assigned_to_me: bool = False,
    unassigned: bool = False,
    overdue: bool = False,
    include_duplicates: bool = False,
    only_duplicates: bool = False,
    sort: VulnSort = "severity",
    page: Annotated[int, Query(ge=1, le=10_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 25,
):
    p = request.state.principal
    return svc.list_vulnerabilities(
        db,
        p,
        infer_workspace(db, p, workspace_id, assessment_id=assessment_id, asset_id=asset_id),
        assessment_id=assessment_id,
        asset_id=asset_id,
        import_id=import_id,
        q=q,
        severity=severity,
        status=status,
        source=source,
        owner_id=owner_id,
        assigned_to_me=assigned_to_me,
        unassigned=unassigned,
        overdue=overdue,
        include_duplicates=include_duplicates,
        only_duplicates=only_duplicates,
        sort=sort,
        page=page,
        page_size=page_size,
    )


@router.post("", response_model=VulnerabilityDetail, status_code=201)
def create_vulnerability(
    body: VulnerabilityCreate, request: Request, db: Session = Depends(get_db)
):
    out = svc.create_vulnerability(db, request.state.principal, body)
    db.commit()
    return out


@router.get("/{vulnerability_id}", response_model=VulnerabilityDetail)
def get_vulnerability(vulnerability_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    return svc.get_detail(db, request.state.principal, vulnerability_id)


@router.patch("/{vulnerability_id}", response_model=VulnerabilityDetail)
def update_vulnerability(
    vulnerability_id: uuid.UUID,
    body: VulnerabilityUpdate,
    request: Request,
    db: Session = Depends(get_db),
):
    out = svc.update_vulnerability(db, request.state.principal, vulnerability_id, body)
    db.commit()
    return out


@router.post("/{vulnerability_id}/status", response_model=VulnerabilityDetail)
def change_status(
    vulnerability_id: uuid.UUID, body: StatusChange, request: Request, db: Session = Depends(get_db)
):
    out = svc.change_status(db, request.state.principal, vulnerability_id, body)
    db.commit()
    return out


@router.delete("/{vulnerability_id}", status_code=204)
def delete_vulnerability(
    vulnerability_id: uuid.UUID, request: Request, db: Session = Depends(get_db)
):
    svc.delete_vulnerability(db, request.state.principal, vulnerability_id)
    db.commit()
    return Response(status_code=204)
