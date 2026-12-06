import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy.orm import Session

from app.api.deps import AUTHENTICATED
from app.core.db import get_db
from app.models.enums import AssetType, Criticality, Exposure
from app.schemas.asset import (
    AssetCreate,
    AssetDetail,
    AssetGraph,
    AssetOut,
    AssetSort,
    AssetUpdate,
    RelationshipCreate,
)
from app.schemas.common import SINGLE_LINE, Page
from app.services import assets as svc
from app.services.access import infer_workspace

router = APIRouter(tags=["assets"], dependencies=AUTHENTICATED)


@router.get("/assets", response_model=Page[AssetOut])
def list_assets(
    request: Request,
    db: Session = Depends(get_db),
    workspace_id: uuid.UUID | None = None,
    assessment_id: uuid.UUID | None = None,
    q: Annotated[str | None, Query(max_length=200, pattern=SINGLE_LINE)] = None,
    asset_type: Annotated[list[AssetType] | None, Query(max_length=9)] = None,
    criticality: Annotated[list[Criticality] | None, Query(max_length=4)] = None,
    exposure: Annotated[list[Exposure] | None, Query(max_length=4)] = None,
    sort: AssetSort = "name",
    page: Annotated[int, Query(ge=1, le=10_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 25,
):
    p = request.state.principal
    return svc.list_assets(
        db,
        p,
        infer_workspace(db, p, workspace_id, assessment_id=assessment_id),
        assessment_id=assessment_id,
        q=q,
        asset_type=asset_type,
        criticality=criticality,
        exposure=exposure,
        sort=sort,
        page=page,
        page_size=page_size,
    )


@router.post("/assets", response_model=AssetDetail, status_code=201)
def create_asset(body: AssetCreate, request: Request, db: Session = Depends(get_db)):
    out = svc.create_asset(db, request.state.principal, body)
    db.commit()
    return out


@router.get("/assets/{asset_id}", response_model=AssetDetail)
def get_asset(asset_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    return svc.get_detail(db, request.state.principal, asset_id)


@router.patch("/assets/{asset_id}", response_model=AssetDetail)
def update_asset(
    asset_id: uuid.UUID, body: AssetUpdate, request: Request, db: Session = Depends(get_db)
):
    out = svc.update_asset(db, request.state.principal, asset_id, body)
    db.commit()
    return out


@router.delete("/assets/{asset_id}", status_code=204)
def delete_asset(
    asset_id: uuid.UUID, request: Request, db: Session = Depends(get_db), detach: bool = False
):
    svc.delete_asset(db, request.state.principal, asset_id, detach=detach)
    db.commit()
    return Response(status_code=204)


@router.post("/asset-relationships", response_model=AssetDetail, status_code=201)
def add_relationship(body: RelationshipCreate, request: Request, db: Session = Depends(get_db)):
    out = svc.add_relationship(db, request.state.principal, body)
    db.commit()
    return out


@router.delete("/asset-relationships/{relationship_id}", status_code=204)
def remove_relationship(
    relationship_id: uuid.UUID, request: Request, db: Session = Depends(get_db)
):
    svc.remove_relationship(db, request.state.principal, relationship_id)
    db.commit()
    return Response(status_code=204)


@router.get("/assessments/{assessment_id}/asset-graph", response_model=AssetGraph)
def asset_graph(assessment_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    return svc.asset_graph(db, request.state.principal, assessment_id)
