"""Scanner imports (Phase 4). Every importer is a file import — VULNEX never
connects to a scanner or a target."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from starlette.datastructures import UploadFile

from app.api.deps import AUTHENTICATED, UPLOAD
from app.core.config import get_settings
from app.core.db import get_db
from app.core.errors import NotFoundError, ValidationFailed
from app.models import Assessment, ImportJob
from app.models.enums import ImporterKind, ImportStatus
from app.schemas.common import Page
from app.schemas.imports import ImportDetail, ImporterOut, ImportStats, ImportSummary, UndoResult
from app.services.access import (
    AssessmentAccess,
    get_readable_org,
    infer_workspace,
    visible_assessment_ids,
)
from app.services.auth import as_utc
from app.services.integrations import disabled_importers
from app.services.vulniq import ingest
from app.services.vulniq.importers import IMPORTERS
from app.services.vulniq.importers.base import ImportSource
from app.services.vulniq.importers.csv_import import template_csv

router = APIRouter(tags=["imports"])


def _summary(job: ImportJob, assessment_name: str, uploader: str | None) -> dict:
    stats = job.stats or {}
    return dict(
        id=job.id,
        assessment_id=job.assessment_id,
        assessment_name=assessment_name,
        importer=job.importer,
        importer_label=IMPORTERS[job.importer].label,
        original_filename=job.original_filename,
        size_bytes=job.size_bytes,
        sha256=job.sha256,
        status=job.status,
        error_message=job.error_message,
        uploaded_by=uploader,
        created_at=as_utc(job.created_at),
        findings_created=stats.get("findings_created", 0),
        findings_matched=stats.get("findings_matched", 0),
        assets_created=stats.get("assets_created", 0),
        error_count=stats.get("error_count", 0),
        warning_count=stats.get("warning_count", 0),
    )


def _detail(db: Session, job: ImportJob, acc: AssessmentAccess, *, duplicate: bool = False):
    uploader = ingest.uploader_names(db, [job]).get(job.uploaded_by_id)  # type: ignore[arg-type]
    public = {k: v for k, v in (job.stats or {}).items() if not k.startswith("_")}
    return ImportDetail(
        **_summary(job, acc.assessment.name, uploader),
        stats=ImportStats(**public),
        can_undo=acc.caps.delete_findings and job.status != ImportStatus.FAILED,
        already_imported=duplicate,
    )


@router.get("/importers", response_model=list[ImporterOut], dependencies=AUTHENTICATED)
def list_importers(request: Request, db: Session = Depends(get_db)):
    limit = get_settings().import_max_bytes or None
    off = disabled_importers(db, request.state.principal.org_id)
    return [
        ImporterOut(
            kind=s.kind,
            label=s.label,
            scanner=s.scanner,
            extensions=list(s.extensions),
            creates=s.creates,
            instructions=list(s.instructions),
            max_bytes=limit,
            enabled=s.kind not in off,
        )
        for s in IMPORTERS.values()
    ]


@router.get("/importers/csv/template", dependencies=AUTHENTICATED)
def csv_template():
    return Response(
        content=template_csv(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="vulnex-findings-template.csv"'},
    )


_UPLOAD_DOC = {
    "requestBody": {
        "required": True,
        "content": {
            "multipart/form-data": {
                "schema": {
                    "type": "object",
                    "required": ["assessment_id", "importer", "file"],
                    "properties": {
                        "assessment_id": {"type": "string", "format": "uuid"},
                        "importer": {"type": "string", "enum": [k.value for k in ImporterKind]},
                        "file": {"type": "string", "format": "binary"},
                    },
                }
            }
        },
    }
}


def _form_error(field: str, message: str) -> ValidationFailed:
    return ValidationFailed(message, details=[{"loc": ["body", field], "msg": message}])


@router.post(
    "/imports",
    response_model=ImportDetail,
    status_code=201,
    dependencies=UPLOAD,
    openapi_extra=_UPLOAD_DOC,
)
async def create_import(request: Request, response: Response, db: Session = Depends(get_db)):
    # Parsed here, after the session/CSRF/content-type dependencies have passed.
    # The file part is spooled to a temporary file on disk (TMPDIR) by the
    # multipart parser, so its size doesn't drive memory.
    form = await request.form(max_files=1, max_fields=4, max_part_size=4096)
    try:
        assessment_id = uuid.UUID(str(form.get("assessment_id") or ""))
    except ValueError as exc:
        raise _form_error("assessment_id", "Choose an assessment.") from exc
    try:
        importer = ImporterKind(str(form.get("importer") or ""))
    except ValueError as exc:
        raise _form_error("importer", "Choose a supported file format.") from exc
    upload = form.get("file")
    if not isinstance(upload, UploadFile):
        raise _form_error("file", "Attach a file.")
    p = request.state.principal
    source = ImportSource(upload.file)

    def work():
        job, duplicate = ingest.run_import(
            db, p, assessment_id=assessment_id, kind=importer, filename=upload.filename, data=source
        )
        db.commit()  # a failed import is recorded too
        if job.status == ImportStatus.FAILED and not duplicate:
            raise ValidationFailed(
                job.error_message or "The file could not be imported.",
                details={"import_id": str(job.id)},
            )
        job_out, acc = ingest.resolve_import(db, p, job.id)
        return _detail(db, job_out, acc, duplicate=duplicate), duplicate

    try:
        out, duplicate = await run_in_threadpool(work)
    finally:
        await upload.close()  # removes the temporary file
    if duplicate:
        response.status_code = 200
    return out


@router.get("/imports", response_model=Page[ImportSummary], dependencies=AUTHENTICATED)
def list_imports(
    request: Request,
    db: Session = Depends(get_db),
    workspace_id: uuid.UUID | None = None,
    assessment_id: uuid.UUID | None = None,
    page: Annotated[int, Query(ge=1, le=10_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 25,
):
    p = request.state.principal
    org = get_readable_org(db, p, infer_workspace(db, p, workspace_id, assessment_id=assessment_id))
    a_stmt = select(Assessment.id, Assessment.name).where(Assessment.organization_id == org.id)
    visible = visible_assessment_ids(db, p, org)
    if visible is not None:
        a_stmt = a_stmt.where(Assessment.id.in_(visible or {uuid.UUID(int=0)}))
    if assessment_id is not None:
        a_stmt = a_stmt.where(Assessment.id == assessment_id)
    names = dict(db.execute(a_stmt).all())
    if assessment_id is not None and not names:
        raise NotFoundError("Assessment not found.")
    where = ImportJob.assessment_id.in_(list(names) or [uuid.UUID(int=0)])
    total = db.scalar(select(func.count()).select_from(ImportJob).where(where)) or 0
    jobs = db.scalars(
        select(ImportJob)
        .where(where)
        .order_by(ImportJob.created_at.desc(), ImportJob.id)
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    uploaders = ingest.uploader_names(db, list(jobs))
    return Page[ImportSummary](
        items=[
            ImportSummary(
                **_summary(j, names[j.assessment_id], uploaders.get(j.uploaded_by_id))  # type: ignore[arg-type]
            )
            for j in jobs
        ],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/imports/{import_id}", response_model=ImportDetail, dependencies=AUTHENTICATED)
def get_import(import_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    job, acc = ingest.resolve_import(db, request.state.principal, import_id)
    return _detail(db, job, acc)


@router.delete("/imports/{import_id}", response_model=UndoResult, dependencies=AUTHENTICATED)
def undo_import(import_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    counts = ingest.undo_import(db, request.state.principal, import_id)
    db.commit()
    return UndoResult(**counts)
