import uuid

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.api.deps import AUTHENTICATED
from app.core.db import get_db
from app.schemas.dashboard import AssessmentOption, WorkspaceOut
from app.services.access import get_readable_org, visible_assessment_ids
from app.services.dashboard import list_assessment_options, list_workspaces

router = APIRouter(prefix="/workspaces", tags=["workspaces"], dependencies=AUTHENTICATED)


@router.get("", response_model=list[WorkspaceOut])
def get_workspaces(request: Request, db: Session = Depends(get_db)) -> list[WorkspaceOut]:
    """The caller's own workspace plus read-only demo workspaces."""
    return list_workspaces(db, request.state.principal)


@router.get("/{workspace_id}/assessments", response_model=list[AssessmentOption])
def get_assessment_options(
    workspace_id: uuid.UUID, request: Request, db: Session = Depends(get_db)
) -> list[AssessmentOption]:
    """Lightweight list of assessments the caller can see, for filters."""
    p = request.state.principal
    org = get_readable_org(db, p, workspace_id)
    return [
        AssessmentOption(
            id=a.id,
            name=a.name,
            client_name=a.client_name,
            application_name=a.application_name,
            status=a.status,
        )
        for a in list_assessment_options(db, org.id, visible_assessment_ids(db, p, org))
    ]
