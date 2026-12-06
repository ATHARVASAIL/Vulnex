"""AttackGraph AI (Phase 6)."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy.orm import Session

from app.api.deps import AUTHENTICATED
from app.core.db import get_db
from app.schemas.attack_graph import (
    BuildIn,
    BuildOut,
    EvidenceLinkIn,
    EvidenceOptionPage,
    GraphNodeOut,
    GraphOut,
    NodeDetail,
    NodeIn,
    NodePatch,
    PathPage,
    RelationshipDetail,
    RelationshipIn,
    RelationshipPatch,
    ValidationIn,
)
from app.schemas.common import SINGLE_LINE
from app.services.attackgraph import builder
from app.services.attackgraph import graph as svc

router = APIRouter(tags=["attack graph"], dependencies=AUTHENTICATED)
PageNo = Annotated[int, Query(ge=1, le=10_000)]
PageSize = Annotated[int, Query(ge=1, le=100)]


@router.get(
    "/assessments/{assessment_id}/graph", response_model=GraphOut, response_model_by_alias=True
)
def get_graph(assessment_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    """Every node and relationship of the assessment's attack graph."""
    return svc.get_graph(db, request.state.principal, assessment_id)


@router.get("/assessments/{assessment_id}/attack-paths", response_model=PathPage)
def list_paths(
    assessment_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    max_depth: Annotated[int, Query(ge=1, le=12)] = 8,
):
    """Potential attack paths from entry points to sensitive resources, strongest first."""
    return svc.list_paths(db, request.state.principal, assessment_id, max_depth=max_depth)


@router.post("/assessments/{assessment_id}/graph/build", response_model=BuildOut)
def build_graph(
    assessment_id: uuid.UUID, body: BuildIn, request: Request, db: Session = Depends(get_db)
):
    """Draw (or refresh) the graph from the assessment's assets and findings.
    Everything drawn is unverified."""
    out = builder.build(
        db, request.state.principal, assessment_id, restore_removed=body.restore_removed
    )
    db.commit()
    return out


@router.get("/assessments/{assessment_id}/graph/evidence", response_model=EvidenceOptionPage)
def evidence_options(
    assessment_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    relationship_id: uuid.UUID | None = None,
    q: Annotated[str | None, Query(max_length=200, pattern=SINGLE_LINE)] = None,
    page: PageNo = 1,
    page_size: PageSize = 25,
):
    """Evidence that can be linked to a relationship (titles only)."""
    return svc.evidence_options(
        db,
        request.state.principal,
        assessment_id,
        relationship_id=relationship_id,
        q=q,
        page=page,
        page_size=page_size,
    )


@router.post(
    "/assessments/{assessment_id}/graph/nodes", response_model=GraphNodeOut, status_code=201
)
def create_node(
    assessment_id: uuid.UUID, body: NodeIn, request: Request, db: Session = Depends(get_db)
):
    out = svc.create_node(db, request.state.principal, assessment_id, body)
    db.commit()
    return out


@router.get("/graph/nodes/{node_id}", response_model=NodeDetail)
def node_detail(node_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    return svc.node_detail(db, request.state.principal, node_id)


@router.patch("/graph/nodes/{node_id}", response_model=GraphNodeOut)
def update_node(
    node_id: uuid.UUID, body: NodePatch, request: Request, db: Session = Depends(get_db)
):
    out = svc.update_node(db, request.state.principal, node_id, body)
    db.commit()
    return out


@router.delete("/graph/nodes/{node_id}", status_code=204)
def delete_node(
    node_id: uuid.UUID, request: Request, db: Session = Depends(get_db), cascade: bool = False
):
    """Deletes the node and its relationships. With validated relationships
    attached, `cascade=true` is required."""
    svc.delete_node(db, request.state.principal, node_id, cascade=cascade)
    db.commit()
    return Response(status_code=204)


@router.post(
    "/assessments/{assessment_id}/graph/relationships",
    response_model=RelationshipDetail,
    status_code=201,
)
def create_relationship(
    assessment_id: uuid.UUID, body: RelationshipIn, request: Request, db: Session = Depends(get_db)
):
    out = svc.create_relationship(db, request.state.principal, assessment_id, body)
    db.commit()
    return out


@router.get("/graph/relationships/{rel_id}", response_model=RelationshipDetail)
def relationship_detail(rel_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    return svc.relationship_detail(db, request.state.principal, rel_id)


@router.patch("/graph/relationships/{rel_id}", response_model=RelationshipDetail)
def update_relationship(
    rel_id: uuid.UUID, body: RelationshipPatch, request: Request, db: Session = Depends(get_db)
):
    out = svc.update_relationship(db, request.state.principal, rel_id, body)
    db.commit()
    return out


@router.delete("/graph/relationships/{rel_id}", status_code=204)
def delete_relationship(rel_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    svc.delete_relationship(db, request.state.principal, rel_id)
    db.commit()
    return Response(status_code=204)


@router.post("/graph/relationships/{rel_id}/validation", response_model=RelationshipDetail)
def set_validation(
    rel_id: uuid.UUID, body: ValidationIn, request: Request, db: Session = Depends(get_db)
):
    """Set the validation status. Evidence-confirmed needs linked evidence;
    validating an AI suggestion needs a reason."""
    out = svc.set_validation(db, request.state.principal, rel_id, body.status, body.note)
    db.commit()
    return out


@router.post("/graph/relationships/{rel_id}/evidence", response_model=RelationshipDetail)
def link_evidence(
    rel_id: uuid.UUID, body: EvidenceLinkIn, request: Request, db: Session = Depends(get_db)
):
    out = svc.link_evidence(db, request.state.principal, rel_id, body.evidence_ids, body.note)
    db.commit()
    return out


@router.delete(
    "/graph/relationships/{rel_id}/evidence/{evidence_id}", response_model=RelationshipDetail
)
def unlink_evidence(
    rel_id: uuid.UUID, evidence_id: uuid.UUID, request: Request, db: Session = Depends(get_db)
):
    out = svc.unlink_evidence(db, request.state.principal, rel_id, evidence_id)
    db.commit()
    return out
