"""ReportForge (Phase 10): report drafts, preview and exports.

Every change carries the report version it was based on (409 if the report
changed since). Rendering runs in a worker thread so it never blocks the event
loop; issued files are stored and recorded, one-off downloads are not stored.
"""

import uuid
from typing import Annotated
from urllib.parse import quote

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from sqlalchemy.orm import Session

from app.api.deps import AUTHENTICATED
from app.core.db import get_db
from app.models.enums import ReportFormat, ReportStatus, ReportType
from app.schemas.common import Page
from app.schemas.report import (
    AIDraftIn,
    AIOption,
    ArtifactIn,
    ArtifactOut,
    CatalogOut,
    EvidenceChange,
    FindingField,
    FindingOption,
    FindingsChange,
    OverrideIn,
    ReportCreate,
    ReportDetail,
    ReportPatch,
    ReportPreview,
    ReportSummary,
    SectionKey,
    StatusIn,
)
from app.services.reportforge import artifacts
from app.services.reportforge import service as svc

router = APIRouter(tags=["reportforge"], dependencies=AUTHENTICATED)
PageNo = Annotated[int, Query(ge=1, le=10_000)]
PageSize = Annotated[int, Query(ge=1, le=100)]
Search = Annotated[str | None, Query(max_length=200)]


def _disposition(name: str) -> str:
    ascii_name = "".join(ch if 32 <= ord(ch) < 127 and ch not in '"\\' else "_" for ch in name)
    return f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(name, safe='')}"


def _file(data: bytes, name: str, mime: str) -> Response:
    return Response(
        content=data,
        media_type=mime,
        headers={
            "Content-Disposition": _disposition(name),
            "Content-Security-Policy": "default-src 'none'; sandbox",
            "Cache-Control": "no-store",
        },
    )


def _detail(db: Session, request: Request, report_id: uuid.UUID) -> ReportDetail:
    db.commit()
    return svc.detail(db, request.state.principal, report_id)


@router.get("/reportforge/catalog", response_model=CatalogOut)
def catalog():
    """Report types, sections, export formats and limits."""
    return svc.catalog()


@router.get("/assessments/{assessment_id}/reports", response_model=Page[ReportSummary])
def list_reports(
    assessment_id: uuid.UUID,
    request: Request,
    q: Search = None,
    status: ReportStatus | None = None,
    report_type: ReportType | None = None,
    page: PageNo = 1,
    page_size: PageSize = 25,
    db: Session = Depends(get_db),
):
    return svc.list_reports(
        db,
        request.state.principal,
        assessment_id,
        q=q,
        status=status,
        report_type=report_type,
        page=page,
        page_size=page_size,
    )


@router.post("/reports", response_model=ReportDetail, status_code=201)
def create_report(body: ReportCreate, request: Request, db: Session = Depends(get_db)):
    r = svc.create(db, request.state.principal, body)
    return _detail(db, request, r.id)


@router.get("/reports/{report_id}", response_model=ReportDetail)
def get_report(report_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    return svc.detail(db, request.state.principal, report_id)


@router.patch("/reports/{report_id}", response_model=ReportDetail)
def update_report(
    report_id: uuid.UUID, body: ReportPatch, request: Request, db: Session = Depends(get_db)
):
    """Title, settings and the section tree (texts, order, on/off)."""
    svc.update(db, request.state.principal, report_id, body)
    return _detail(db, request, report_id)


@router.post("/reports/{report_id}/status", response_model=ReportDetail)
def change_status(
    report_id: uuid.UUID, body: StatusIn, request: Request, db: Session = Depends(get_db)
):
    svc.change_status(db, request.state.principal, report_id, body)
    return _detail(db, request, report_id)


@router.delete("/reports/{report_id}", status_code=204)
def delete_report(report_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    keys = svc.delete(db, request.state.principal, report_id)
    db.commit()
    artifacts.remove_files(keys)  # issued files, once the rows are gone
    return Response(status_code=204)


@router.post("/reports/{report_id}/findings", response_model=ReportDetail)
def change_findings(
    report_id: uuid.UUID, body: FindingsChange, request: Request, db: Session = Depends(get_db)
):
    """Add, remove and reorder the findings in the report."""
    svc.change_findings(db, request.state.principal, report_id, body)
    return _detail(db, request, report_id)


@router.get("/reports/{report_id}/finding-options", response_model=Page[FindingOption])
def finding_options(
    report_id: uuid.UUID,
    request: Request,
    q: Search = None,
    page: PageNo = 1,
    page_size: PageSize = 25,
    db: Session = Depends(get_db),
):
    return svc.finding_options(
        db, request.state.principal, report_id, q=q, page=page, page_size=page_size
    )


@router.put(
    "/reports/{report_id}/findings/{finding_id}/overrides/{field}", response_model=ReportDetail
)
def set_override(
    report_id: uuid.UUID,
    finding_id: uuid.UUID,
    field: FindingField,
    body: OverrideIn,
    request: Request,
    db: Session = Depends(get_db),
):
    """Report-only wording of a finding's text (the finding itself is not changed)."""
    svc.set_override(db, request.state.principal, report_id, finding_id, field, body)
    return _detail(db, request, report_id)


@router.post("/reports/{report_id}/findings/{finding_id}/evidence", response_model=ReportDetail)
def change_evidence(
    report_id: uuid.UUID,
    finding_id: uuid.UUID,
    body: EvidenceChange,
    request: Request,
    db: Session = Depends(get_db),
):
    svc.change_evidence(db, request.state.principal, report_id, finding_id, body)
    return _detail(db, request, report_id)


@router.get("/reports/{report_id}/ai-options", response_model=list[AIOption])
def ai_options(
    report_id: uuid.UUID,
    request: Request,
    section: SectionKey | None = None,
    finding_id: uuid.UUID | None = None,
    field: FindingField | None = None,
    db: Session = Depends(get_db),
):
    """Completed AI analyses of this assessment that can fill a section or a field."""
    return svc.ai_options(
        db, request.state.principal, report_id, section=section, finding_id=finding_id, field=field
    )


@router.post("/reports/{report_id}/ai-draft", response_model=ReportDetail)
def ai_draft(
    report_id: uuid.UUID, body: AIDraftIn, request: Request, db: Session = Depends(get_db)
):
    """Copy an AI analysis into a section or a finding field as a draft to review."""
    svc.ai_draft(db, request.state.principal, report_id, body)
    return _detail(db, request, report_id)


# ------------------------------------------------------------------ exports
@router.get("/reports/{report_id}/preview", response_model=ReportPreview)
def preview(report_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    """The report as the files will show it (without images)."""
    return artifacts.preview(db, request.state.principal, report_id)


@router.get("/reports/{report_id}/render")
async def render(
    report_id: uuid.UUID,
    request: Request,
    format: ReportFormat,  # noqa: A002 - the query parameter's name
    db: Session = Depends(get_db),
):
    """Download the report as it is now; not stored (the download is audited)."""

    def work():
        data, name, mime = artifacts.render_now(db, request.state.principal, report_id, format)
        db.commit()
        return data, name, mime

    return _file(*(await run_in_threadpool(work)))


@router.get("/reports/{report_id}/artifacts", response_model=list[ArtifactOut])
def list_artifacts(report_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    return artifacts.list_artifacts(db, request.state.principal, report_id)


@router.post("/reports/{report_id}/artifacts", response_model=ArtifactOut, status_code=201)
async def issue(
    report_id: uuid.UUID, body: ArtifactIn, request: Request, db: Session = Depends(get_db)
):
    """Generate a file and keep it: an immutable record of this report version."""

    def work():
        storage = artifacts.get_report_storage()
        out, key = artifacts.issue(db, request.state.principal, report_id, body.format, storage)
        try:
            db.commit()
        except BaseException:
            db.rollback()
            artifacts.remove_files([key], storage)
            raise
        return out

    return await run_in_threadpool(work)


@router.get("/report-artifacts/{artifact_id}/download")
def download(artifact_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    data, name, mime = artifacts.download(db, request.state.principal, artifact_id)
    db.commit()
    return _file(data, name, mime)


@router.delete("/report-artifacts/{artifact_id}", status_code=204)
def delete_artifact(artifact_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    key = artifacts.delete_artifact(db, request.state.principal, artifact_id)
    db.commit()
    artifacts.remove_files([key])
    return Response(status_code=204)
