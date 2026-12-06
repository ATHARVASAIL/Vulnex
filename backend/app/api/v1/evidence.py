"""Evidence Library (Phase 9).

Uploads are multipart and pass the origin, session, CSRF and content-type
checks before the body is parsed. Files are typed from their bytes; their
names are never used as paths. Text is masked on every read; unmasked text,
restricted content and original text files need the reveal right, and every
such read is audited.
"""

import uuid
from datetime import datetime
from typing import Annotated, Literal
from urllib.parse import quote

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from pydantic import TypeAdapter, ValidationError
from sqlalchemy.orm import Session
from starlette.datastructures import UploadFile

from app.api.deps import AUTHENTICATED, UPLOAD
from app.core.config import get_settings
from app.core.db import get_db
from app.core.errors import ValidationFailed
from app.models.enums import EvidenceType
from app.schemas.common import SINGLE_LINE, Page
from app.schemas.evidence import (
    ChangeNote,
    CommentIn,
    CommentOut,
    Description,
    EvidenceDetail,
    EvidenceLimits,
    EvidencePatch,
    EvidenceSummary,
    Preview,
    RawRecordOut,
    RelationshipOptionPage,
    RevealIn,
    RevealOut,
    Title,
)
from app.services.evidence import library as svc

router = APIRouter(tags=["evidence"])
PageNo = Annotated[int, Query(ge=1, le=10_000)]
PageSize = Annotated[int, Query(ge=1, le=100)]
Version = Annotated[int | None, Query(ge=1, le=1_000_000)]

_UPLOAD_FIELDS = {
    "assessment_id": {"type": "string", "format": "uuid"},
    "evidence_type": {"type": "string", "enum": [t.value for t in EvidenceType]},
    "title": {"type": "string", "maxLength": 300},
    "description": {"type": "string", "maxLength": 5000},
    "vulnerability_id": {"type": "string", "format": "uuid"},
    "captured_at": {"type": "string", "format": "date-time"},
    "restricted": {"type": "boolean"},
    "file": {"type": "string", "format": "binary"},
    "text": {"type": "string"},
}


def _doc(required: list[str], fields: dict) -> dict:
    return {
        "requestBody": {
            "required": True,
            "content": {
                "multipart/form-data": {
                    "schema": {"type": "object", "required": required, "properties": fields}
                }
            },
        }
    }


def _form_error(field: str, message: str) -> ValidationFailed:
    return ValidationFailed(message, details=[{"loc": ["body", field], "msg": message}])


def _field(form, name: str) -> str | None:
    value = form.get(name)
    if value is None or isinstance(value, UploadFile):
        return None
    value = str(value)
    return value if value.strip() else None


def _parse(adapter: TypeAdapter, value, field: str, message: str):
    try:
        return adapter.validate_python(value)
    except ValidationError as exc:
        raise _form_error(field, message) from exc


_TITLE = TypeAdapter(Title)
_DESCRIPTION = TypeAdapter(Description)
_UUID = TypeAdapter(uuid.UUID)
_WHEN = TypeAdapter(datetime)
_NOTE = TypeAdapter(ChangeNote)


def _commit_or_remove(db: Session, key: str | None) -> None:
    """Commit; if that fails, the file just written has no row and is removed."""
    try:
        db.commit()
    except BaseException:
        db.rollback()
        if key:
            svc.remove_files([key])
        raise


async def _content(form):
    upload = form.get("file")
    file = None
    if isinstance(upload, UploadFile):
        limit = get_settings().evidence_max_bytes
        data = await upload.read(limit + 1)
        await upload.close()
        file = (data, upload.filename)
    return file, _field(form, "text")


async def _form(request: Request):
    s = get_settings()
    return await request.form(max_files=1, max_fields=10, max_part_size=s.evidence_max_bytes)


@router.get("/evidence/limits", response_model=EvidenceLimits, dependencies=AUTHENTICATED)
def limits(assessment_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    """What can be uploaded, and how much of the assessment's storage is used."""
    return svc.limits(db, request.state.principal, assessment_id)


@router.get(
    "/assessments/{assessment_id}/evidence",
    response_model=Page[EvidenceSummary],
    dependencies=AUTHENTICATED,
)
def list_evidence(
    assessment_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    q: Annotated[str | None, Query(max_length=200, pattern=SINGLE_LINE)] = None,
    evidence_type: Annotated[list[EvidenceType] | None, Query()] = None,
    vulnerability_id: uuid.UUID | None = None,
    source: Literal["upload", "import"] | None = None,
    restricted: bool | None = None,
    page: PageNo = 1,
    page_size: PageSize = 25,
):
    """The assessment's evidence, newest first (metadata only)."""
    items, total = svc.list_evidence(
        db,
        request.state.principal,
        assessment_id,
        q=q,
        evidence_type=evidence_type,
        vulnerability_id=vulnerability_id,
        source=source,
        restricted=restricted,
        page=page,
        page_size=page_size,
    )
    return Page[EvidenceSummary](items=items, total=total, page=page, page_size=page_size)


@router.post(
    "/evidence",
    response_model=EvidenceDetail,
    status_code=201,
    dependencies=UPLOAD,
    openapi_extra=_doc(["assessment_id", "evidence_type", "title"], _UPLOAD_FIELDS),
)
async def upload(request: Request, db: Session = Depends(get_db)):
    """Upload a file (image, PDF or text) or paste text as new evidence."""
    form = await _form(request)
    assessment_id = _parse(
        _UUID, _field(form, "assessment_id"), "assessment_id", "Choose an assessment."
    )
    try:
        etype = EvidenceType(_field(form, "evidence_type") or "")
    except ValueError as exc:
        raise _form_error("evidence_type", "Choose an evidence type.") from exc
    title = _parse(
        _TITLE,
        _field(form, "title"),
        "title",
        "Give the evidence a title (up to 300 characters, one line).",
    )
    description = _field(form, "description")
    if description is not None:
        description = _parse(
            _DESCRIPTION,
            description,
            "description",
            "The description is too long or has control characters.",
        )
    vuln = _field(form, "vulnerability_id")
    vuln_id = _parse(_UUID, vuln, "vulnerability_id", "Choose a finding.") if vuln else None
    when = _field(form, "captured_at")
    captured = (
        _parse(_WHEN, when, "captured_at", "Give the capture time as a date and time.")
        if when
        else None
    )
    flag = (_field(form, "restricted") or "false").lower()
    if flag not in ("true", "false", "1", "0", "on", "off", "yes", "no"):
        raise _form_error("restricted", "Use true or false.")
    restricted = flag in ("true", "1", "on", "yes")
    file, text = await _content(form)
    p = request.state.principal

    def work():
        content = svc.content_from(file, text)
        e = svc.create(
            db, p, assessment_id=assessment_id, evidence_type=etype, title=title,
            description=description, vulnerability_id=vuln_id, captured_at=captured,
            restricted=restricted, content=content,
        )  # fmt: skip
        eid, key = e.id, e.storage_key
        _commit_or_remove(db, key)
        return svc.detail(db, p, eid)

    return await run_in_threadpool(work)


@router.get("/evidence/{evidence_id}", response_model=EvidenceDetail, dependencies=AUTHENTICATED)
def get_evidence(evidence_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    """Metadata, a masked preview, links, history and comments."""
    return svc.detail(db, request.state.principal, evidence_id)


@router.patch("/evidence/{evidence_id}", response_model=EvidenceDetail, dependencies=AUTHENTICATED)
def edit(
    evidence_id: uuid.UUID, body: EvidencePatch, request: Request, db: Session = Depends(get_db)
):
    """Change the title, description, type, finding, restriction or capture time.
    The previous state is kept as a version."""
    p = request.state.principal
    svc.update(db, p, evidence_id, body)
    db.commit()
    return svc.detail(db, p, evidence_id)


@router.post(
    "/evidence/{evidence_id}/content",
    response_model=EvidenceDetail,
    dependencies=UPLOAD,
    openapi_extra=_doc(
        [],
        {
            "file": _UPLOAD_FIELDS["file"],
            "text": _UPLOAD_FIELDS["text"],
            "change_note": {"type": "string", "maxLength": 500},
        },
    ),
)
async def replace_content(evidence_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    """A new version of the content (uploaded evidence only)."""
    form = await _form(request)
    note = _field(form, "change_note")
    if note is not None:
        note = _parse(
            _NOTE, note, "change_note", "The note is too long (500) or has control characters."
        )
    file, text = await _content(form)
    p = request.state.principal

    def work():
        content = svc.content_from(file, text)
        e = svc.replace_content(db, p, evidence_id, content, note)
        _commit_or_remove(db, e.storage_key if content.data is not None else None)
        return svc.detail(db, p, evidence_id)

    return await run_in_threadpool(work)


@router.delete("/evidence/{evidence_id}", status_code=204, dependencies=AUTHENTICATED)
def delete(evidence_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    """Delete uploaded evidence with all its versions and comments."""
    keys = svc.delete(db, request.state.principal, evidence_id)
    db.commit()
    svc.remove_files(keys)  # only once the rows are gone
    return Response(status_code=204)


@router.get("/evidence/{evidence_id}/preview", response_model=Preview, dependencies=AUTHENTICATED)
def preview(
    evidence_id: uuid.UUID, request: Request, version: Version = None, db: Session = Depends(get_db)
):
    """The masked text preview of the current or an earlier version."""
    return svc.preview(db, request.state.principal, evidence_id, version)


def _disposition(kind: str, name: str) -> str:
    ascii_name = "".join(ch if 32 <= ord(ch) < 127 and ch not in '"\\' else "_" for ch in name)
    return f"{kind}; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(name, safe='')}"


@router.get("/evidence/{evidence_id}/text", dependencies=AUTHENTICATED)
def masked_text(
    evidence_id: uuid.UUID, request: Request, version: Version = None, db: Session = Depends(get_db)
):
    """The whole text, masked, as a download."""
    text, name = svc.masked_text(db, request.state.principal, evidence_id, version)
    db.commit()  # audit entry for restricted evidence
    return Response(
        content=text.encode("utf-8"),
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": _disposition("attachment", name)},
    )


@router.post("/evidence/{evidence_id}/reveal", response_model=RevealOut, dependencies=AUTHENTICATED)
def reveal(evidence_id: uuid.UUID, body: RevealIn, request: Request, db: Session = Depends(get_db)):
    """The text unmasked (audited). Not for observers."""
    out = svc.reveal(db, request.state.principal, evidence_id, body.version)
    db.commit()
    return out


@router.get("/evidence/{evidence_id}/file", dependencies=AUTHENTICATED)
def file(
    evidence_id: uuid.UUID,
    request: Request,
    version: Version = None,
    inline: bool = False,
    db: Session = Depends(get_db),
):
    """The stored file. Images may be shown inline; everything else is a download.
    Restricted files and original text files are audited and need the reveal right."""
    data, mime, name, image = svc.file_for(db, request.state.principal, evidence_id, version)
    db.commit()
    return Response(
        content=data,
        media_type=mime,
        headers={
            "Content-Disposition": _disposition(
                "inline" if inline and image else "attachment", name
            ),
            # Never rendered as a document of its own, whatever a browser guesses.
            "Content-Security-Policy": "default-src 'none'; img-src 'self'; sandbox",
        },
    )


@router.post(
    "/evidence/{evidence_id}/comments",
    response_model=CommentOut,
    status_code=201,
    dependencies=AUTHENTICATED,
)
def add_comment(
    evidence_id: uuid.UUID, body: CommentIn, request: Request, db: Session = Depends(get_db)
):
    out = svc.add_comment(db, request.state.principal, evidence_id, body.body)
    db.commit()
    return out


@router.delete("/evidence-comments/{comment_id}", status_code=204, dependencies=AUTHENTICATED)
def delete_comment(comment_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    svc.delete_comment(db, request.state.principal, comment_id)
    db.commit()
    return Response(status_code=204)


@router.get(
    "/vulnerability-sources/{source_id}/record",
    response_model=RawRecordOut,
    dependencies=AUTHENTICATED,
)
def raw_record(source_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    """The scanner's original record for a finding, masked."""
    return svc.raw_record(db, request.state.principal, source_id)


@router.post(
    "/vulnerability-sources/{source_id}/reveal",
    response_model=RevealOut,
    dependencies=AUTHENTICATED,
)
def reveal_record(source_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    """The scanner's original record unmasked (audited). Not for observers."""
    out = svc.reveal_record(db, request.state.principal, source_id)
    db.commit()
    return out


@router.get(
    "/assessments/{assessment_id}/graph/relationship-options",
    response_model=RelationshipOptionPage,
    dependencies=AUTHENTICATED,
)
def relationship_options(
    assessment_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    evidence_id: uuid.UUID | None = None,
    q: Annotated[str | None, Query(max_length=200, pattern=SINGLE_LINE)] = None,
    page: PageNo = 1,
    page_size: PageSize = 25,
):
    """Attack-graph relationships to link evidence to (searchable by node label)."""
    return svc.relationship_options(
        db, request.state.principal, assessment_id,
        evidence_id=evidence_id, q=q, page=page, page_size=page_size,
    )  # fmt: skip
