"""ReportForge exports: preview, one-off downloads and issued files (Phase 10).

* Exporting needs the export right; a report holding restricted evidence (masked
  either way) can only be exported, previewed or downloaded by people who may
  reveal evidence.
* An issued file is an immutable snapshot: it records the report version and
  status it was made from, its size and SHA-256, and is stored under a random
  key in the report storage folder. Issuing, downloading and deleting files are
  audited, and so is every one-off download.
* Rendering happens outside database locks. The version is checked again before
  the file is recorded, so a file never claims a version it doesn't show.
* At most `report_concurrent_renders` renders run at once per worker process;
  further requests wait briefly, then get a 429.
"""

from __future__ import annotations

import hashlib
import logging
import re
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.errors import ConflictError, NotFoundError, RateLimitedError
from app.models import Assessment, Report, ReportArtifact, User
from app.models.enums import ReportFormat
from app.schemas.report import ArtifactOut, ReportPreview
from app.services.access import AssessmentAccess, Principal, resolve_assessment
from app.services.auth import as_utc
from app.services.evidence.storage import LocalStorage, StorageError
from app.services.reportforge import document
from app.services.reportforge.service import _audit, _resolve, ensure_readable_files

log = logging.getLogger(__name__)
MIME = {
    ReportFormat.PDF: "application/pdf",
    ReportFormat.DOCX: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ReportFormat.XLSX: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
}
_EXPORT_MSG = "Only testers, reviewers, leads and managers of this assessment can export reports."
_ISSUE_MSG = (
    "Only testers, reviewers, leads and managers of this assessment can issue report files "
    "(never in the read-only demo workspace)."
)
_WAIT_SECONDS = 20
_lock = threading.Lock()
_slots: threading.BoundedSemaphore | None = None


def get_report_storage() -> LocalStorage:
    return LocalStorage(get_settings().report_storage_dir)


@contextmanager
def render_slot() -> Iterator[None]:
    global _slots
    with _lock:
        if _slots is None:
            _slots = threading.BoundedSemaphore(get_settings().report_concurrent_renders)
        slots = _slots
    if not slots.acquire(timeout=_WAIT_SECONDS):
        raise RateLimitedError("Other reports are being generated right now. Try again shortly.")
    try:
        yield
    finally:
        slots.release()


def render_bytes(doc: document.ReportDoc, fmt: ReportFormat) -> bytes:
    if fmt == ReportFormat.PDF:
        from app.services.reportforge.render_pdf import render
    elif fmt == ReportFormat.DOCX:
        from app.services.reportforge.render_docx import render
    else:
        from app.services.reportforge.render_xlsx import render
    return render(doc)


def filename_for(r: Report, fmt: ReportFormat) -> str:
    slug = re.sub(r"[^A-Za-z0-9]+", "-", r.title).strip("-").lower()[:80] or "report"
    return f"{slug}-v{r.version}-{r.status.value.replace('_', '-')}.{fmt.value}"


def _exportable(db: Session, p: Principal, report_id: uuid.UUID) -> tuple[Report, AssessmentAccess]:
    r, acc = _resolve(db, p, report_id)
    acc.require("export_reports", _EXPORT_MSG)
    return r, acc


def _doc(db: Session, r: Report, acc: AssessmentAccess, p: Principal, *, images: bool):
    d = document.build(db, r, acc, generated_by=p.user.full_name, with_images=images)
    ensure_readable_files(r, acc, d.contains_restricted)
    return d


# ------------------------------------------------------------------ preview
def preview(db: Session, p: Principal, report_id: uuid.UUID) -> ReportPreview:
    r, acc = _exportable(db, p, report_id)
    # Image headers are checked (not decoded), so the preview warns about the
    # same unreadable or oversized images the files leave out.
    with render_slot():
        d = _doc(db, r, acc, p, images=False)
    return ReportPreview.model_validate(d.to_json())


# ---------------------------------------------------------- one-off download
def render_now(
    db: Session, p: Principal, report_id: uuid.UUID, fmt: ReportFormat
) -> tuple[bytes, str, str]:
    """A file of the report as it is now; not stored, but the download is audited
    (except in the demo workspace: sample data only, and its shared log must not
    collect the names of people from other workspaces)."""
    r, acc = _exportable(db, p, report_id)
    with render_slot():
        d = _doc(db, r, acc, p, images=True)
        data = render_bytes(d, fmt)
    name = filename_for(r, fmt)
    if acc.org.is_demo:
        return data, name, MIME[fmt]
    _audit(
        db,
        acc,
        p,
        r,
        "report.exported",
        f"Report “{r.title}” downloaded as {fmt.value.upper()}",
        format=fmt.value,
        version=r.version,
        status=r.status.value,
        stored=False,
        findings=len(d.findings),
        contains_restricted=d.contains_restricted,
        sha256=hashlib.sha256(data).hexdigest(),
    )
    return data, name, MIME[fmt]


# ------------------------------------------------------------ issued files
def _names(db: Session, ids) -> dict[uuid.UUID, str]:
    ids = {i for i in ids if i}
    if not ids:
        return {}
    return dict(db.execute(select(User.id, User.full_name).where(User.id.in_(ids))).all())


def _out(x: ReportArtifact, acc: AssessmentAccess, names: dict) -> ArtifactOut:
    c = acc.caps
    return ArtifactOut(
        id=x.id,
        report_id=x.report_id,
        format=x.format,
        filename=x.filename,
        size_bytes=x.size_bytes,
        sha256=x.sha256,
        report_version=x.report_version,
        report_status=x.report_status,
        findings_count=x.findings_count,
        contains_restricted=x.contains_restricted,
        generated_at=as_utc(x.generated_at),  # SQLite returns naive times
        generated_by=names.get(x.generated_by_id),
        can_download=c.issue_reports and (c.reveal_evidence or not x.contains_restricted),
        can_delete=c.delete_reports,
    )


def list_artifacts(db: Session, p: Principal, report_id: uuid.UUID) -> list[ArtifactOut]:
    r, acc = _resolve(db, p, report_id)
    rows = list(
        db.scalars(
            select(ReportArtifact)
            .where(
                ReportArtifact.report_id == r.id, ReportArtifact.assessment_id == r.assessment_id
            )
            .order_by(ReportArtifact.generated_at.desc(), ReportArtifact.id)
        )
    )
    names = _names(db, [x.generated_by_id for x in rows])
    return [_out(x, acc, names) for x in rows]


def issue(
    db: Session,
    p: Principal,
    report_id: uuid.UUID,
    fmt: ReportFormat,
    storage: LocalStorage | None = None,
) -> tuple[ArtifactOut, str]:
    """Render, store and record a file. Returns the artifact and its storage key
    (the caller removes the file if the commit fails)."""
    storage = storage or get_report_storage()
    r, acc = _exportable(db, p, report_id)
    acc.require("issue_reports", _ISSUE_MSG)
    limit = get_settings().report_max_artifacts
    if _count(db, r) >= limit:
        raise ConflictError(
            f"This report already has {limit} issued files. Delete older ones to issue more."
        )
    version, status = r.version, r.status
    with render_slot():
        d = _doc(db, r, acc, p, images=True)
        data = render_bytes(d, fmt)
    digest = hashlib.sha256(data).hexdigest()
    key = storage.put(data)
    try:
        # Uploads and deletions of the assessment wait for each other (see
        # delete_assessment); the report row serialises changes to the report.
        db.execute(
            select(Assessment.id)
            .where(Assessment.id == r.assessment_id)
            .with_for_update(key_share=True)
        )
        r, acc = _resolve(db, p, report_id, lock=True)
        if r.version != version or r.status != status:
            raise ConflictError(
                "The report changed while the file was being generated. Generate it again."
            )
        if _count(db, r) >= limit:
            raise ConflictError(
                f"This report already has {limit} issued files. Delete older ones to issue more."
            )
        x = ReportArtifact(
            assessment_id=r.assessment_id,
            report_id=r.id,
            format=fmt,
            storage_key=key,
            sha256=digest,
            filename=filename_for(r, fmt),
            size_bytes=len(data),
            report_version=r.version,
            report_status=r.status,
            findings_count=len(d.findings),
            contains_restricted=d.contains_restricted,
            generated_by_id=p.user.id,
        )
        db.add(x)
        db.flush()
        _audit(
            db,
            acc,
            p,
            r,
            "report.issued",
            f"Report “{r.title}” issued as {fmt.value.upper()}",
            artifact_id=str(x.id),
            format=fmt.value,
            version=r.version,
            status=r.status.value,
            findings=len(d.findings),
            contains_restricted=d.contains_restricted,
            sha256=digest,
            size_bytes=len(data),
        )
        db.flush()
    except BaseException:
        remove_files([key], storage)
        raise
    return _out(x, acc, _names(db, [p.user.id])), key


def _count(db: Session, r: Report) -> int:
    return (
        db.scalar(
            select(func.count()).select_from(ReportArtifact).where(ReportArtifact.report_id == r.id)
        )
        or 0
    )


def _artifact(
    db: Session, p: Principal, artifact_id: uuid.UUID, *, lock: bool = False
) -> tuple[ReportArtifact, Report, AssessmentAccess]:
    q = select(ReportArtifact).where(ReportArtifact.id == artifact_id)
    if lock:
        q = q.with_for_update()
    x = db.scalars(q).first()
    if x is None:
        raise NotFoundError("File not found.")
    try:
        acc = resolve_assessment(db, p, x.assessment_id)
    except NotFoundError:
        raise NotFoundError("File not found.") from None
    r = db.get(Report, x.report_id)
    if r is None or r.assessment_id != x.assessment_id:
        raise NotFoundError("File not found.")
    return x, r, acc


def download(
    db: Session, p: Principal, artifact_id: uuid.UUID, storage: LocalStorage | None = None
) -> tuple[bytes, str, str]:
    x, r, acc = _artifact(db, p, artifact_id)
    acc.require("issue_reports", _EXPORT_MSG)  # issued files exist only outside the demo
    ensure_readable_files(r, acc, x.contains_restricted)
    try:
        data = (storage or get_report_storage()).read(x.storage_key)
    except StorageError:
        log.error("Report file %s (artifact %s) is missing", x.storage_key, x.id)
        raise NotFoundError("The stored file is missing. Generate the report again.") from None
    if hashlib.sha256(data).hexdigest() != x.sha256:
        log.error("Report file %s (artifact %s) does not match its checksum", x.storage_key, x.id)
        raise ConflictError("The stored file does not match its checksum and was not sent.")
    _audit(
        db,
        acc,
        p,
        r,
        "report.downloaded",
        f"Issued file {x.filename} downloaded",
        artifact_id=str(x.id),
        format=x.format.value,
        version=x.report_version,
        contains_restricted=x.contains_restricted,
    )
    return data, x.filename, MIME[x.format]


def delete_artifact(db: Session, p: Principal, artifact_id: uuid.UUID) -> str:
    """Returns the storage key to remove once the deletion has committed."""
    x, r, acc = _artifact(db, p, artifact_id, lock=True)
    acc.require("delete_reports", "Only leads and managers can delete issued files.")
    _audit(
        db,
        acc,
        p,
        r,
        "report.artifact_deleted",
        f"Issued file {x.filename} deleted",
        artifact_id=str(x.id),
        format=x.format.value,
        version=x.report_version,
        status=x.report_status.value,
        sha256=x.sha256,
    )
    key = x.storage_key
    db.delete(x)
    db.flush()
    return key


def keys_of_assessment(db: Session, assessment_id: uuid.UUID) -> list[str]:
    return list(
        db.scalars(
            select(ReportArtifact.storage_key).where(ReportArtifact.assessment_id == assessment_id)
        )
    )


def remove_files(keys: list[str], storage: LocalStorage | None = None) -> None:
    """After the rows are gone. A file that can't be removed is logged (the prune
    command finds it later); it never fails a change that has committed."""
    storage = storage or get_report_storage()
    for k in dict.fromkeys(keys):
        try:
            storage.delete(k)
        except (OSError, StorageError):
            log.exception("Could not remove report file %s", k)
