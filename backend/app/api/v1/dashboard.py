import uuid
from datetime import date
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.api.deps import AUTHENTICATED
from app.core.db import get_db
from app.models.enums import FindingStatus, Severity
from app.schemas.common import SINGLE_LINE
from app.schemas.dashboard import DashboardOut
from app.services.access import get_readable_org, visible_assessment_ids
from app.services.dashboard import DashboardFilters, build_dashboard

router = APIRouter(prefix="/workspaces", tags=["dashboard"], dependencies=AUTHENTICATED)


@router.get("/{workspace_id}/dashboard", response_model=DashboardOut)
def get_dashboard(
    workspace_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    assessment_id: uuid.UUID | None = None,
    severity: Annotated[list[Severity] | None, Query(max_length=5)] = None,
    status: Annotated[list[FindingStatus] | None, Query(max_length=7)] = None,
    q: Annotated[str | None, Query(max_length=200, pattern=SINGLE_LINE)] = None,
    date_from: date | None = None,
    date_to: date | None = None,
    bucket: Literal["day", "week", "month"] = "week",
) -> DashboardOut:
    filters = DashboardFilters(
        assessment_id=assessment_id,
        severity=tuple(dict.fromkeys(severity or [])),
        status=tuple(dict.fromkeys(status or [])),
        q=q,
        date_from=date_from,
        date_to=date_to,
        bucket=bucket,
    )
    p = request.state.principal
    org = get_readable_org(db, p, workspace_id)
    return build_dashboard(
        db, org.id, filters, allowed_assessment_ids=visible_assessment_ids(db, p, org)
    )
