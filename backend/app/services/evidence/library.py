"""Evidence Library (Phase 9).

Rules:
* Evidence belongs to one assessment; every read and write goes through the
  assessment's access check (other workspaces: 404).
* Upload, edit and attach: the manage-evidence right (org-wide roles, leads,
  testers). Delete: leads and org-wide roles. Comments: also reviewers.
  Reveal (unmasked text, restricted content, original text files): everyone but
  observers, and every reveal is audited.
* Imported evidence is kept as imported: its content and finding can't change
  and it can't be deleted here (undo the import instead). Its title,
  description, restriction and capture time can be edited.
* Every change keeps the previous state as a revision; replaced files stay in
  storage until the evidence is deleted.
* Evidence that supports an attack-graph relationship can't be deleted (unlink
  it first, which the graph refuses for the last evidence of a confirmed
  relationship).
* Files are written before the database row and removed again if the row
  can't be stored; deleted evidence's files are removed after the commit.
"""

from __future__ import annotations

import hashlib
import json
import logging
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, or_, select, union_all
from sqlalchemy.orm import Session, aliased

from app.core.config import get_settings
from app.core.errors import ConflictError, ForbiddenError, NotFoundError, ValidationFailed
from app.models import (
    Assessment,
    AttackGraphNode,
    AttackGraphRelationship,
    Comment,
    Evidence,
    EvidenceRevision,
    ImportJob,
    RelationshipEvidence,
    User,
    Vulnerability,
    VulnerabilitySource,
)
from app.models.enums import EvidenceType
from app.schemas.evidence import (
    CommentOut,
    EvidenceDetail,
    EvidenceLimits,
    EvidencePatch,
    EvidencePermissions,
    EvidenceSummary,
    FindingRef,
    LinkedRelationship,
    Preview,
    RawRecordOut,
    RelationshipOption,
    RelationshipOptionPage,
    RevealOut,
    RevisionOut,
)
from app.services import audit
from app.services.access import AssessmentAccess, Principal, resolve_assessment
from app.services.auth import as_utc
from app.services.evidence.display import PREVIEW_CHARS, can_see, kind_of, masked_window
from app.services.evidence.files import (
    ALLOWED_EXTENSIONS,
    KIND_EXTENSIONS,
    TYPE_KINDS,
    Detected,
    EvidenceFileError,
    check_kind,
    detect,
    safe_filename,
)
from app.services.evidence.storage import LocalStorage, StorageError, get_storage
from app.services.vulniq.redact import looks_sensitive, redact

log = logging.getLogger("vulnex.evidence")

COMMENTS_LISTED = 200
REVISIONS_LISTED = 100
RECORD_CHARS = 50_000
ENTITY = "evidence"


def _err(field: str, msg: str) -> ValidationFailed:
    return ValidationFailed(msg, details=[{"loc": ["body", field], "msg": msg}])


def _like(q: str) -> str:
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


# ------------------------------------------------------------------- access
def resolve_evidence(
    db: Session, p: Principal, evidence_id: uuid.UUID, *, lock: bool = False
) -> tuple[Evidence, AssessmentAccess]:
    stmt = select(Evidence).where(Evidence.id == evidence_id)
    if lock:
        stmt = stmt.with_for_update().execution_options(populate_existing=True)
    e = db.scalars(stmt).first()
    if e is None:
        raise NotFoundError("Evidence not found.")
    try:
        acc = resolve_assessment(db, p, e.assessment_id)
    except NotFoundError as exc:
        raise NotFoundError("Evidence not found.") from exc
    return e, acc


def _require_visible(e: Evidence, acc: AssessmentAccess) -> None:
    if not can_see(e, acc.caps.reveal_evidence):
        raise ForbiddenError("This evidence is restricted; you can't view its content.")


def _finding(
    db: Session, assessment_id: uuid.UUID, vuln_id: uuid.UUID | None
) -> Vulnerability | None:
    if vuln_id is None:
        return None
    v = db.get(Vulnerability, vuln_id)
    if v is None or v.assessment_id != assessment_id:
        raise _err("vulnerability_id", "Choose a finding of this assessment.")
    if v.duplicate_of_id is not None:
        kept = db.get(Vulnerability, v.duplicate_of_id)
        raise _err(
            "vulnerability_id",
            f"{v.finding_ref} was merged into {kept.finding_ref if kept else 'another finding'}; "
            "attach the evidence to that finding.",
        )
    return v


def _used_bytes(db: Session, assessment_id: uuid.UUID) -> int:
    """Bytes of the distinct files the assessment keeps. A field-only edit copies
    the current file's key into the history, so each file counts once."""
    files = union_all(
        select(Evidence.storage_key.label("k"), Evidence.size_bytes.label("n")).where(
            Evidence.assessment_id == assessment_id, Evidence.storage_key.is_not(None)
        ),
        select(EvidenceRevision.storage_key, EvidenceRevision.size_bytes).where(
            EvidenceRevision.assessment_id == assessment_id,
            EvidenceRevision.storage_key.is_not(None),
        ),
    ).subquery()
    per_file = select(func.max(files.c.n).label("n")).group_by(files.c.k).subquery()
    return int(db.scalar(select(func.coalesce(func.sum(per_file.c.n), 0))) or 0)


def _check_quota(db: Session, assessment_id: uuid.UUID, adding: int) -> None:
    quota = get_settings().evidence_assessment_quota_bytes
    if quota and _used_bytes(db, assessment_id) + adding > quota:
        raise ConflictError(
            f"This assessment's evidence storage is full ({human_size(quota)}, all "
            "versions included). Delete evidence it no longer needs, or ask an administrator "
            "to raise EVIDENCE_ASSESSMENT_QUOTA_BYTES."
        )


def limits(db: Session, p: Principal, assessment_id: uuid.UUID) -> EvidenceLimits:
    resolve_assessment(db, p, assessment_id)
    s = get_settings()
    return EvidenceLimits(
        max_bytes=s.evidence_max_bytes,
        max_text_chars=s.evidence_max_text_chars,
        extensions=ALLOWED_EXTENSIONS,
        quota_bytes=s.evidence_assessment_quota_bytes,
        used_bytes=_used_bytes(db, assessment_id),
        type_kinds={t.value: list(k) for t, k in TYPE_KINDS.items()},
        kind_extensions=KIND_EXTENSIONS,
    )


# ------------------------------------------------------------------ content
@dataclass
class Content:
    """What an upload or a new version brings: a file and/or text."""

    kind: str
    mime: str
    text: str | None
    data: bytes | None
    filename: str | None
    sha256: str | None
    size: int


def human_size(n: int) -> str:
    """2_000_000_000 -> '2 GB', 10_000_000 -> '10 MB', 50_000 -> '50 KB' (decimal units)."""
    if n >= 1_000_000_000:
        return f"{n / 1_000_000_000:.3g} GB"
    if n >= 1_000_000:
        return f"{n / 1_000_000:.3g} MB"
    return f"{max(n // 1000, 1)} KB"


def content_from(file: tuple[bytes, str | None] | None, text: str | None) -> Content:
    s = get_settings()
    if file is not None and text:
        raise _err("file", "Attach a file or paste text, not both.")
    if file is not None:
        data, name = file
        if len(data) > s.evidence_max_bytes:
            raise _err("file", f"The file is larger than {human_size(s.evidence_max_bytes)}.")
        name = safe_filename(name)
        try:
            d: Detected = detect(data, name, max_text_chars=s.evidence_max_text_chars)
        except EvidenceFileError as exc:
            raise _err("file", str(exc)) from exc
        return Content(d.kind, d.mime, d.text, data, name, d.sha256, d.size)
    if text is not None and text.strip():
        if "\x00" in text:
            raise _err("text", "The text contains NUL characters.")
        if len(text) > s.evidence_max_text_chars:
            raise _err("text", f"At most {s.evidence_max_text_chars:,} characters can be stored.")
        raw = text.encode("utf-8")
        return Content(
            "text", "text/plain", text, None, None, hashlib.sha256(raw).hexdigest(), len(raw)
        )
    raise _err("file", "Attach a file or paste the text.")


def _store(storage: LocalStorage, c: Content) -> str | None:
    return storage.put(c.data) if c.data is not None else None


# ------------------------------------------------------------------- create
def create(
    db: Session,
    p: Principal,
    *,
    assessment_id: uuid.UUID,
    evidence_type: EvidenceType,
    title: str,
    description: str | None,
    vulnerability_id: uuid.UUID | None,
    captured_at: datetime | None,
    restricted: bool,
    content: Content,
    storage: LocalStorage | None = None,
) -> Evidence:
    acc = resolve_assessment(db, p, assessment_id)
    acc.require("manage_evidence", "You do not have permission to add evidence.")
    try:
        check_kind(evidence_type, content.kind)
    except EvidenceFileError as exc:
        raise _err("evidence_type", str(exc)) from exc
    v = _finding(db, assessment_id, vulnerability_id)
    _check_captured(captured_at)
    # Serialise uploads per assessment so the storage quota holds.
    db.execute(
        select(Assessment.id).where(Assessment.id == assessment_id).with_for_update(key_share=True)
    )
    if content.data is not None:
        _check_quota(db, assessment_id, content.size)
    storage = storage or get_storage()
    key = _store(storage, content)
    try:
        e = Evidence(
            assessment_id=assessment_id,
            vulnerability_id=v.id if v else None,
            evidence_type=evidence_type,
            title=title,
            description=(description or "").strip() or None,
            content_text=content.text,
            storage_key=key,
            original_filename=content.filename,
            mime_type=content.mime,
            size_bytes=content.size,
            sha256=content.sha256,
            is_sensitive=bool(content.text and looks_sensitive(content.text)),
            restricted=restricted,
            captured_at=captured_at,
            version=1,
            created_by_id=p.user.id,
            updated_by_id=p.user.id,
        )
        db.add(e)
        db.flush()
        audit.record(
            db,
            organization_id=acc.org.id,
            assessment_id=assessment_id,
            actor=p.user,
            action="evidence.created",
            entity_type=ENTITY,
            entity_id=e.id,
            summary=f"Added evidence “{title}”"
            + (f" to {v.finding_ref}" if v else "")
            + (" (restricted)" if restricted else ""),
            details={"type": evidence_type.value, "kind": content.kind, "size": content.size},
            ip_address=p.ip,
        )
        if v is not None:
            _finding_history(db, acc, p, v, f"Evidence “{title}” attached")
        db.flush()
    except BaseException:
        if key:
            storage.delete(key)
        raise
    return e


def _check_captured(captured_at: datetime | None) -> None:
    if captured_at is None:
        return
    at = captured_at if captured_at.tzinfo else captured_at.replace(tzinfo=UTC)
    if at > datetime.now(UTC):
        raise _err("captured_at", "The capture time can't be in the future.")
    if at.year < 1990:
        raise _err("captured_at", "The capture time must be 1990 or later.")


def _finding_history(db, acc, p, v: Vulnerability, summary: str) -> None:
    audit.record(
        db,
        organization_id=acc.org.id,
        assessment_id=v.assessment_id,
        actor=p.user,
        action="vulnerability.evidence_changed",
        entity_type="vulnerability",
        entity_id=v.id,
        summary=f"{v.finding_ref}: {summary}",
        ip_address=p.ip,
    )


# --------------------------------------------------------------- revisions
def _snapshot(db: Session, e: Evidence, p: Principal, note: str | None) -> None:
    db.add(
        EvidenceRevision(
            assessment_id=e.assessment_id,
            evidence_id=e.id,
            version=e.version,
            content_text=e.content_text,
            storage_key=e.storage_key,
            change_note=note,
            changed_by_id=p.user.id,
            changed_at=datetime.now(UTC),
            title=e.title,
            evidence_type=e.evidence_type,
            description=e.description,
            vulnerability_id=e.vulnerability_id,
            original_filename=e.original_filename,
            mime_type=e.mime_type,
            size_bytes=e.size_bytes,
            sha256=e.sha256,
            is_sensitive=e.is_sensitive,
            restricted=e.restricted,
            captured_at=e.captured_at,
        )
    )
    e.version += 1


def _fmt(x: Any) -> Any:
    if hasattr(x, "value"):
        return x.value
    if isinstance(x, datetime):
        return as_utc(x).isoformat()
    if isinstance(x, uuid.UUID):
        return str(x)
    return x


def update(db: Session, p: Principal, evidence_id: uuid.UUID, body: EvidencePatch) -> Evidence:
    e, acc = resolve_evidence(db, p, evidence_id, lock=True)
    acc.require("manage_evidence", "You do not have permission to edit evidence.")
    sent = body.model_fields_set - {"change_note"}
    imported = e.import_job_id is not None
    if imported and sent & {"evidence_type", "vulnerability_id"}:
        raise ConflictError(
            "Imported evidence is kept as imported: its type and finding can't change. "
            "Edit its title, description or restriction, or add your own evidence."
        )
    for f in ("title", "evidence_type", "restricted"):
        if f in sent and getattr(body, f) is None:
            raise _err(f, f"{f.replace('_', ' ').capitalize()} can't be empty.")
    new: dict[str, Any] = {}
    if "title" in sent:
        new["title"] = body.title
    if "description" in sent:
        new["description"] = (body.description or "").strip() or None
    if "restricted" in sent:
        new["restricted"] = body.restricted
    if "captured_at" in sent:
        _check_captured(body.captured_at)
        new["captured_at"] = body.captured_at
    if "evidence_type" in sent:
        try:
            check_kind(body.evidence_type, kind_of(e))  # type: ignore[arg-type]
        except EvidenceFileError as exc:
            raise _err("evidence_type", str(exc)) from exc
        new["evidence_type"] = body.evidence_type
    old_finding = new_finding = None
    if "vulnerability_id" in sent:
        new_finding = _finding(db, e.assessment_id, body.vulnerability_id)
        old_finding = db.get(Vulnerability, e.vulnerability_id) if e.vulnerability_id else None
        new["vulnerability_id"] = new_finding.id if new_finding else None

    def same(k: str, val: Any) -> bool:
        cur = getattr(e, k)
        if isinstance(cur, datetime) and isinstance(val, datetime):
            return as_utc(cur) == as_utc(val)
        return cur == val

    changes = {k: v for k, v in new.items() if not same(k, v)}
    if not changes:
        return e
    _snapshot(db, e, p, (body.change_note or "").strip() or None)
    log = {
        k: (
            {"changed": True}
            if k == "description"
            else {"from": _fmt(getattr(e, k)), "to": _fmt(v)}
        )
        for k, v in changes.items()
    }
    for k, v in changes.items():
        setattr(e, k, v)
    e.updated_by_id = p.user.id
    audit.record(
        db,
        organization_id=acc.org.id,
        assessment_id=e.assessment_id,
        actor=p.user,
        action="evidence.updated",
        entity_type=ENTITY,
        entity_id=e.id,
        summary=f"Updated evidence “{e.title}” ({', '.join(sorted(changes))})",
        details={"changes": log, "version": e.version},
        ip_address=p.ip,
    )
    if "vulnerability_id" in changes:
        if old_finding is not None:
            _finding_history(db, acc, p, old_finding, f"Evidence “{e.title}” detached")
        if new_finding is not None:
            _finding_history(db, acc, p, new_finding, f"Evidence “{e.title}” attached")
    db.flush()
    return e


def replace_content(
    db: Session,
    p: Principal,
    evidence_id: uuid.UUID,
    content: Content,
    change_note: str | None,
    storage: LocalStorage | None = None,
) -> Evidence:
    """A new version of the content. The previous one stays in the history."""
    e, acc = resolve_evidence(db, p, evidence_id, lock=True)
    acc.require("manage_evidence", "You do not have permission to edit evidence.")
    if e.import_job_id is not None:
        raise ConflictError("Imported evidence is kept as imported; add your own evidence instead.")
    try:
        check_kind(e.evidence_type, content.kind)
    except EvidenceFileError as exc:
        raise _err("file", str(exc)) from exc
    db.execute(
        select(Assessment.id)
        .where(Assessment.id == e.assessment_id)
        .with_for_update(key_share=True)
    )
    if content.data is not None:
        _check_quota(db, e.assessment_id, content.size)
    storage = storage or get_storage()
    key = _store(storage, content)
    try:
        _snapshot(db, e, p, (change_note or "").strip() or None)
        e.content_text = content.text
        e.storage_key = key
        e.original_filename = content.filename
        e.mime_type = content.mime
        e.size_bytes = content.size
        e.sha256 = content.sha256
        e.is_sensitive = bool(content.text and looks_sensitive(content.text))
        e.updated_by_id = p.user.id
        audit.record(
            db,
            organization_id=acc.org.id,
            assessment_id=e.assessment_id,
            actor=p.user,
            action="evidence.content_replaced",
            entity_type=ENTITY,
            entity_id=e.id,
            summary=f"New version {e.version} of evidence “{e.title}”",
            details={"version": e.version, "kind": content.kind, "size": content.size},
            ip_address=p.ip,
        )
        db.flush()
    except BaseException:
        if key:
            storage.delete(key)
        raise
    return e


# ------------------------------------------------------------------- delete
def delete(db: Session, p: Principal, evidence_id: uuid.UUID) -> list[str]:
    """Deletes the evidence, its versions and comments; returns the storage keys
    to remove once the transaction has committed."""
    e, acc = resolve_evidence(db, p, evidence_id, lock=True)
    acc.require("delete_evidence", "Only leads and managers can delete evidence.")
    if e.import_job_id is not None:
        raise ConflictError(
            "Imported evidence is kept with its import (original evidence is preserved). "
            "Undo the import to remove it, or restrict it."
        )
    links = _linked(db, e.id)
    if links:
        raise ConflictError(
            f"This evidence supports {len(links)} attack-graph relationship(s); unlink it in the "
            "attack graph first.",
            details={"relationships": [x.label for x in links[:20]]},
        )
    keys = [e.storage_key] if e.storage_key else []
    keys += [
        k
        for k in db.scalars(
            select(EvidenceRevision.storage_key).where(
                EvidenceRevision.evidence_id == e.id, EvidenceRevision.storage_key.is_not(None)
            )
        )
        if k
    ]
    finding = db.get(Vulnerability, e.vulnerability_id) if e.vulnerability_id else None
    db.query(Comment).filter(Comment.entity_type == ENTITY, Comment.entity_id == e.id).delete(
        synchronize_session=False
    )
    audit.record(
        db,
        organization_id=acc.org.id,
        assessment_id=e.assessment_id,
        actor=p.user,
        action="evidence.deleted",
        entity_type=ENTITY,
        entity_id=e.id,
        summary=f"Deleted evidence “{e.title}” and its {e.version - 1} earlier version(s)",
        details={"files": len(keys)},
        ip_address=p.ip,
    )
    if finding is not None:
        _finding_history(db, acc, p, finding, f"Evidence “{e.title}” deleted")
    db.delete(e)
    db.flush()
    return keys


def storage_keys_of_assessment(db: Session, assessment_id: uuid.UUID) -> list[str]:
    current = db.scalars(
        select(Evidence.storage_key).where(
            Evidence.assessment_id == assessment_id, Evidence.storage_key.is_not(None)
        )
    ).all()
    previous = db.scalars(
        select(EvidenceRevision.storage_key).where(
            EvidenceRevision.assessment_id == assessment_id,
            EvidenceRevision.storage_key.is_not(None),
        )
    ).all()
    return [k for k in (*current, *previous) if k]


def referenced_keys(db: Session) -> set[str]:
    return {
        k
        for k in (
            *db.scalars(select(Evidence.storage_key).where(Evidence.storage_key.is_not(None))),
            *db.scalars(
                select(EvidenceRevision.storage_key).where(
                    EvidenceRevision.storage_key.is_not(None)
                )
            ),
        )
        if k
    }


def remove_files(keys: list[str], storage: LocalStorage | None = None) -> None:
    """Called after the rows are gone: a file that can't be removed is logged (the
    prune command finds it later), never turned into an error for a change that
    has already been committed."""
    storage = storage or get_storage()
    for k in dict.fromkeys(keys):
        try:
            storage.delete(k)
        except (OSError, StorageError):
            log.exception("Could not remove evidence file %s", k)


# ----------------------------------------------------------------- comments
def add_comment(db: Session, p: Principal, evidence_id: uuid.UUID, body: str) -> CommentOut:
    e, acc = resolve_evidence(db, p, evidence_id)
    acc.require("comment", "You do not have permission to comment.")
    c = Comment(
        assessment_id=e.assessment_id,
        entity_type=ENTITY,
        entity_id=e.id,
        author_id=p.user.id,
        body=body,
    )
    db.add(c)
    db.flush()
    audit.record(
        db,
        organization_id=acc.org.id,
        assessment_id=e.assessment_id,
        actor=p.user,
        action="evidence.commented",
        entity_type=ENTITY,
        entity_id=e.id,
        summary=f"Commented on evidence “{e.title}”",
        ip_address=p.ip,
    )
    db.flush()
    return CommentOut(
        id=c.id,
        author=p.user.full_name,
        body=redact(c.body)[0],
        created_at=as_utc(c.created_at),
        can_delete=True,
    )


def delete_comment(db: Session, p: Principal, comment_id: uuid.UUID) -> None:
    # Locked, so two deletions of one comment delete and audit it once.
    c = db.scalars(
        select(Comment)
        .where(Comment.id == comment_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).first()
    if c is None or c.entity_type != ENTITY:
        raise NotFoundError("Comment not found.")
    try:
        e, acc = resolve_evidence(db, p, c.entity_id)
    except NotFoundError as exc:
        raise NotFoundError("Comment not found.") from exc
    if not _can_delete_comment(c, p, acc):
        acc.require("delete_evidence", "Only the author, leads and managers can delete a comment.")
    audit.record(
        db,
        organization_id=acc.org.id,
        assessment_id=e.assessment_id,
        actor=p.user,
        action="evidence.comment_deleted",
        entity_type=ENTITY,
        entity_id=e.id,
        summary=f"Deleted a comment on evidence “{e.title}”",
        ip_address=p.ip,
    )
    db.delete(c)
    db.flush()


def _can_delete_comment(c: Comment, p: Principal, acc: AssessmentAccess) -> bool:
    return (c.author_id == p.user.id and acc.caps.comment) or acc.caps.delete_evidence


# -------------------------------------------------------------------- reads
def _names(db: Session, ids) -> dict[uuid.UUID, str]:
    ids = {i for i in ids if i}
    if not ids:
        return {}
    return dict(db.execute(select(User.id, User.full_name).where(User.id.in_(ids))).all())


def _linked(db: Session, evidence_id: uuid.UUID) -> list[LinkedRelationship]:
    src, tgt, linker = aliased(AttackGraphNode), aliased(AttackGraphNode), aliased(User)
    R = AttackGraphRelationship
    rows = db.execute(
        select(
            R.id,
            R.relationship_type,
            R.validation_status,
            src.label,
            tgt.label,
            RelationshipEvidence.linked_at,
            linker.full_name,
        )  # fmt: skip
        .join(RelationshipEvidence, RelationshipEvidence.relationship_id == R.id)
        .join(src, src.id == R.source_node_id)
        .join(tgt, tgt.id == R.target_node_id)
        .outerjoin(linker, linker.id == RelationshipEvidence.linked_by_id)
        .where(RelationshipEvidence.evidence_id == evidence_id)
        .order_by(RelationshipEvidence.linked_at, R.id)
    ).all()
    return [
        LinkedRelationship(
            id=rid,
            label=f"{s} → {rtype.value.replace('_', ' ')} → {t}",
            validation_status=status,
            linked_at=as_utc(at) if at else None,
            linked_by=who,
        )
        for rid, rtype, status, s, t, at, who in rows
    ]


def _summaries(db: Session, rows: list[Evidence]) -> list[EvidenceSummary]:
    if not rows:
        return []
    ids = [e.id for e in rows]
    findings = {
        v.id: v
        for v in db.execute(
            select(Vulnerability.id, Vulnerability.finding_ref, Vulnerability.title).where(
                Vulnerability.id.in_({e.vulnerability_id for e in rows if e.vulnerability_id})
            )
        ).all()
    }
    rel_counts = dict(
        db.execute(
            select(RelationshipEvidence.evidence_id, func.count())
            .where(RelationshipEvidence.evidence_id.in_(ids))
            .group_by(RelationshipEvidence.evidence_id)
        ).all()
    )
    comment_counts = dict(
        db.execute(
            select(Comment.entity_id, func.count())
            .where(Comment.entity_type == ENTITY, Comment.entity_id.in_(ids))
            .group_by(Comment.entity_id)
        ).all()
    )
    names = _names(db, {e.created_by_id for e in rows})
    out = []
    for e in rows:
        f = findings.get(e.vulnerability_id) if e.vulnerability_id else None
        out.append(
            EvidenceSummary(
                id=e.id,
                assessment_id=e.assessment_id,
                evidence_type=e.evidence_type,
                title=e.title,
                kind=kind_of(e),  # type: ignore[arg-type]
                finding=FindingRef(id=f.id, finding_ref=f.finding_ref, title=f.title)
                if f
                else None,
                source="import" if e.import_job_id else "upload",
                import_id=e.import_job_id,
                original_filename=e.original_filename,
                mime_type=e.mime_type,
                size_bytes=e.size_bytes,
                has_file=e.storage_key is not None,
                is_sensitive=bool(e.is_sensitive),
                restricted=bool(e.restricted),
                version=e.version or 1,
                captured_at=as_utc(e.captured_at) if e.captured_at else None,
                created_at=as_utc(e.created_at),
                updated_at=as_utc(e.updated_at),
                created_by=names.get(e.created_by_id),  # type: ignore[arg-type]
                relationships=rel_counts.get(e.id, 0),
                comments=comment_counts.get(e.id, 0),
            )
        )
    return out


def list_evidence(
    db: Session,
    p: Principal,
    assessment_id: uuid.UUID,
    *,
    q: str | None = None,
    evidence_type: list[EvidenceType] | None = None,
    vulnerability_id: uuid.UUID | None = None,
    source: str | None = None,
    restricted: bool | None = None,
    page: int = 1,
    page_size: int = 25,
) -> tuple[list[EvidenceSummary], int]:
    acc = resolve_assessment(db, p, assessment_id)
    where = [Evidence.assessment_id == assessment_id]
    if q and q.strip():
        pat = _like(q.strip())
        in_description = Evidence.description.ilike(pat, escape="\\")
        if not acc.caps.reveal_evidence:
            # A restricted description is hidden, so it can't be searched either.
            in_description = in_description & Evidence.restricted.is_(False)
        where.append(
            or_(
                Evidence.title.ilike(pat, escape="\\"),
                in_description,
                Evidence.original_filename.ilike(pat, escape="\\"),
                # "VX-0001": evidence of findings whose ID matches.
                Evidence.vulnerability_id.in_(
                    select(Vulnerability.id).where(
                        Vulnerability.assessment_id == assessment_id,
                        Vulnerability.finding_ref.ilike(pat, escape="\\"),
                    )
                ),
            )
        )
    if evidence_type:
        where.append(Evidence.evidence_type.in_(evidence_type))
    if vulnerability_id is not None:
        # The finding's own evidence and that of duplicates merged into it.
        family = select(Vulnerability.id).where(
            or_(
                Vulnerability.id == vulnerability_id,
                Vulnerability.duplicate_of_id == vulnerability_id,
            )
        )
        where.append(Evidence.vulnerability_id.in_(family))
    if source == "upload":
        where.append(Evidence.import_job_id.is_(None))
    elif source == "import":
        where.append(Evidence.import_job_id.is_not(None))
    if restricted is not None:
        where.append(Evidence.restricted.is_(restricted))
    total = db.scalar(select(func.count()).select_from(Evidence).where(*where)) or 0
    rows = db.scalars(
        select(Evidence)
        .where(*where)
        .order_by(Evidence.created_at.desc(), Evidence.id)
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    return _summaries(db, list(rows)), total


def _preview(text: str | None, visible: bool) -> Preview:
    if not visible:
        return Preview(text=None, chars=len(text or ""), masked=False, truncated=False, hidden=True)
    if not text:
        return Preview(text=None, chars=0, masked=False, truncated=False, hidden=False)
    shown, masked, cut = masked_window(text, PREVIEW_CHARS)
    return Preview(text=shown, chars=len(text), masked=masked, truncated=cut, hidden=False)


def detail(db: Session, p: Principal, evidence_id: uuid.UUID) -> EvidenceDetail:
    e, acc = resolve_evidence(db, p, evidence_id)
    return detail_of(db, p, e, acc)


def detail_of(db: Session, p: Principal, e: Evidence, acc: AssessmentAccess) -> EvidenceDetail:
    base = _summaries(db, [e])[0]
    caps = acc.caps
    revs = db.scalars(
        select(EvidenceRevision)
        .where(EvidenceRevision.evidence_id == e.id)
        .order_by(EvidenceRevision.version.desc())
        .limit(REVISIONS_LISTED)
    ).all()
    comments = db.scalars(
        select(Comment)
        .where(Comment.entity_type == ENTITY, Comment.entity_id == e.id)
        .order_by(Comment.created_at, Comment.id)
        .limit(COMMENTS_LISTED)
    ).all()
    names = _names(
        db, {e.updated_by_id} | {r.changed_by_id for r in revs} | {c.author_id for c in comments}
    )
    refs = dict(
        db.execute(
            select(Vulnerability.id, Vulnerability.finding_ref).where(
                Vulnerability.id.in_({r.vulnerability_id for r in revs if r.vulnerability_id})
            )
        ).all()
    )
    import_name = (
        db.scalar(select(ImportJob.original_filename).where(ImportJob.id == e.import_job_id))
        if e.import_job_id
        else None
    )
    imported = e.import_job_id is not None
    # Free text written about restricted evidence (description, change notes,
    # comments) often repeats what it shows, so it is hidden with the content.
    # For everyone else it is masked like the content.
    visible = can_see(e, caps.reveal_evidence)

    def free(text: str | None) -> str | None:
        return redact(text)[0] if (visible and text) else None

    return EvidenceDetail(
        **base.model_dump(),
        assessment_name=acc.assessment.name,
        description=free(e.description),
        import_file_name=import_name,
        sha256=e.sha256,
        updated_by=names.get(e.updated_by_id),  # type: ignore[arg-type]
        preview=_preview(e.content_text, can_see(e, caps.reveal_evidence)),
        permissions=EvidencePermissions(
            edit=caps.manage_evidence,
            replace_content=caps.manage_evidence and not imported,
            delete=caps.delete_evidence and not imported,
            reveal=caps.reveal_evidence,
            comment=caps.comment,
            link_graph=caps.validate_graph,
        ),
        linked_relationships=_linked(db, e.id),
        revisions=[
            RevisionOut(
                version=r.version,
                changed_at=as_utc(r.changed_at),
                changed_by=names.get(r.changed_by_id),  # type: ignore[arg-type]
                change_note=free(r.change_note),
                title=r.title,
                evidence_type=r.evidence_type,
                kind=_kind(r.mime_type, r.content_text)
                if (r.mime_type or r.content_text)
                else None,  # type: ignore[arg-type]
                finding_ref=refs.get(r.vulnerability_id),  # type: ignore[arg-type]
                original_filename=r.original_filename,
                size_bytes=r.size_bytes,
                has_file=r.storage_key is not None,
                has_text=r.content_text is not None,
                restricted=r.restricted,
            )
            for r in revs
        ],
        comments_list=[
            CommentOut(
                id=c.id,
                author=names.get(c.author_id),  # type: ignore[arg-type]
                body=free(c.body) or "",
                created_at=as_utc(c.created_at),
                can_delete=_can_delete_comment(c, p, acc),
            )
            for c in comments
        ]
        if visible
        else [],
    )


def _kind(mime: str | None, text: str | None) -> str:
    if mime and mime.startswith("image/"):
        return "image"
    if mime == "application/pdf":
        return "pdf"
    return "text"


@dataclass
class VersionView:
    version: int
    text: str | None
    storage_key: str | None
    mime: str | None
    filename: str | None
    restricted: bool


def _version(db: Session, e: Evidence, version: int | None) -> VersionView:
    if version is None or version == e.version:
        return VersionView(e.version, e.content_text, e.storage_key, e.mime_type,
                           e.original_filename, bool(e.restricted))  # fmt: skip
    r = db.scalar(
        select(EvidenceRevision).where(
            EvidenceRevision.evidence_id == e.id, EvidenceRevision.version == version
        )
    )
    if r is None:
        raise NotFoundError("That version doesn't exist.")
    # A version is restricted if it was then or the evidence is now.
    return VersionView(r.version, r.content_text, r.storage_key, r.mime_type, r.original_filename,
                       bool(r.restricted) or bool(e.restricted))  # fmt: skip


def preview(db: Session, p: Principal, evidence_id: uuid.UUID, version: int | None) -> Preview:
    e, acc = resolve_evidence(db, p, evidence_id)
    vv = _version(db, e, version)
    return _preview(vv.text, acc.caps.reveal_evidence or not vv.restricted)


def masked_text(
    db: Session, p: Principal, evidence_id: uuid.UUID, version: int | None
) -> tuple[str, str]:
    """(full masked text, file name) for a download."""
    e, acc = resolve_evidence(db, p, evidence_id)
    vv = _version(db, e, version)
    if vv.restricted and not acc.caps.reveal_evidence:
        raise ForbiddenError("This evidence is restricted; you can't view its content.")
    if vv.text is None:
        raise ConflictError("This evidence has no text; download its file instead.")
    if vv.restricted:
        _audit_reveal(db, p, acc, e, vv.version, "evidence.downloaded", "Downloaded (masked)")
    return redact(vv.text)[0], _download_name(e, vv, "masked")


def reveal(db: Session, p: Principal, evidence_id: uuid.UUID, version: int | None) -> RevealOut:
    e, acc = resolve_evidence(db, p, evidence_id)
    if not acc.caps.reveal_evidence:
        raise ForbiddenError("Observers can't see evidence unmasked.")
    vv = _version(db, e, version)
    if vv.text is None:
        raise ConflictError("This evidence has no text to reveal; open its file instead.")
    _audit_reveal(db, p, acc, e, vv.version, "evidence.revealed", "Revealed unmasked")
    return RevealOut(text=vv.text, version=vv.version)


def file_for(
    db: Session, p: Principal, evidence_id: uuid.UUID, version: int | None
) -> tuple[bytes, str, str, bool]:
    """(bytes, content type, download name, may be shown inline). Original text
    files are unmasked, so they need the reveal right."""
    e, acc = resolve_evidence(db, p, evidence_id)
    vv = _version(db, e, version)
    if vv.storage_key is None:
        raise NotFoundError("This evidence has no file.")
    image = bool(vv.mime and vv.mime.startswith("image/"))
    original_text = not image and vv.mime != "application/pdf"
    if (vv.restricted or original_text) and not acc.caps.reveal_evidence:
        raise ForbiddenError("This file is restricted or holds unmasked text; you can't open it.")
    try:
        data = get_storage().read(vv.storage_key)
    except StorageError as exc:
        # The row survived but the file didn't (e.g. a database restored without
        # the evidence folder). Logged for the operator; a plain 404 for the user.
        log.error("Evidence file %s of evidence %s is missing", vv.storage_key, e.id)
        raise NotFoundError(
            "The stored file is missing. Ask an administrator to restore the evidence folder."
        ) from exc
    if vv.restricted or original_text:
        _audit_reveal(
            db, p, acc, e, vv.version, "evidence.file_opened", "Opened the original file of"
        )
    mime = vv.mime if (image or vv.mime == "application/pdf") else "text/plain; charset=utf-8"
    return data, mime or "application/octet-stream", _download_name(e, vv, None), image


def _download_name(e: Evidence, vv: VersionView, suffix: str | None) -> str:
    name = vv.filename or f"evidence-{str(e.id)[:8]}.txt"
    if suffix:
        # A derived view is plain text whatever the original was, so a masked
        # .csv or .html doesn't open in a spreadsheet or a browser by default.
        stem, dot, _ext = name.rpartition(".")
        name = f"{stem if dot else name}-{suffix}.txt"
    if vv.version != e.version:
        stem, dot, ext = name.rpartition(".")
        name = f"{stem}-v{vv.version}.{ext}" if dot else f"{name}-v{vv.version}"
    return name


def _audit_reveal(db, p, acc, e: Evidence, version: int, action: str, verb: str) -> None:
    audit.record(
        db,
        organization_id=acc.org.id,
        assessment_id=e.assessment_id,
        actor=p.user,
        action=action,
        entity_type=ENTITY,
        entity_id=e.id,
        summary=f"{verb} evidence “{e.title}” (version {version})",
        details={"version": version, "restricted": bool(e.restricted)},
        ip_address=p.ip,
    )


# ------------------------------------------------------- raw scanner records
def _source(
    db: Session, p: Principal, source_id: uuid.UUID
) -> tuple[VulnerabilitySource, AssessmentAccess]:
    s = db.get(VulnerabilitySource, source_id)
    if s is None:
        raise NotFoundError("Scanner record not found.")
    try:
        acc = resolve_assessment(db, p, s.assessment_id)
    except NotFoundError as exc:
        raise NotFoundError("Scanner record not found.") from exc
    return s, acc


def _record_text(s: VulnerabilitySource) -> str:
    return json.dumps(s.raw_record or {}, indent=2, ensure_ascii=False, sort_keys=True)


def restricted_records(db: Session, finding_ids) -> set[tuple[uuid.UUID, uuid.UUID]]:
    """(finding, import) pairs whose imported evidence an analyst restricted. The
    scanner's record holds the same requests and responses, so it follows."""
    ids = list(finding_ids)
    if not ids:
        return set()
    return {
        (vid, jid)
        for vid, jid in db.execute(
            select(Evidence.vulnerability_id, Evidence.import_job_id)
            .where(
                Evidence.vulnerability_id.in_(ids),
                Evidence.import_job_id.is_not(None),
                Evidence.restricted.is_(True),
            )
            .distinct()
        ).all()
    }


def raw_record(db: Session, p: Principal, source_id: uuid.UUID) -> RawRecordOut:
    s, acc = _source(db, p, source_id)
    if not acc.caps.reveal_evidence and (s.vulnerability_id, s.import_job_id) in (
        restricted_records(db, [s.vulnerability_id])
    ):
        raise ForbiddenError(
            "Evidence from this scanner record is restricted, so the record is too."
        )
    shown, masked, cut = masked_window(_record_text(s), RECORD_CHARS)
    return RawRecordOut(scanner=s.scanner.value, scanner_ref=s.scanner_ref, text=shown,
                        masked=masked, truncated=cut)  # fmt: skip


def reveal_record(db: Session, p: Principal, source_id: uuid.UUID) -> RevealOut:
    s, acc = _source(db, p, source_id)
    if not acc.caps.reveal_evidence:
        raise ForbiddenError("Observers can't see scanner records unmasked.")
    audit.record(
        db,
        organization_id=acc.org.id,
        assessment_id=s.assessment_id,
        actor=p.user,
        action="evidence.record_revealed",
        entity_type="vulnerability",
        entity_id=s.vulnerability_id,
        summary="Revealed a scanner's original record unmasked",
        details={"source_id": str(s.id), "scanner": s.scanner.value},
        ip_address=p.ip,
    )
    return RevealOut(text=_record_text(s), version=1)


# ------------------------------------------------------ relationship options
def relationship_options(
    db: Session,
    p: Principal,
    assessment_id: uuid.UUID,
    *,
    evidence_id: uuid.UUID | None,
    q: str | None,
    page: int,
    page_size: int,
) -> RelationshipOptionPage:
    resolve_assessment(db, p, assessment_id)
    src, tgt = aliased(AttackGraphNode), aliased(AttackGraphNode)
    R = AttackGraphRelationship
    where = [R.assessment_id == assessment_id]
    if q and q.strip():
        pat = _like(q.strip())
        where.append(or_(src.label.ilike(pat, escape="\\"), tgt.label.ilike(pat, escape="\\")))
    base = (
        select(R.id)
        .join(src, src.id == R.source_node_id)
        .join(tgt, tgt.id == R.target_node_id)
        .where(*where)
    )
    total = db.scalar(select(func.count()).select_from(base.subquery())) or 0
    rows = db.execute(
        select(R.id, R.relationship_type, R.validation_status, src.label, tgt.label)
        .join(src, src.id == R.source_node_id)
        .join(tgt, tgt.id == R.target_node_id)
        .where(*where)
        .order_by(src.label, tgt.label, R.id)
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    linked: set[uuid.UUID] = set()
    if evidence_id is not None and rows:
        linked = set(
            db.scalars(
                select(RelationshipEvidence.relationship_id).where(
                    RelationshipEvidence.evidence_id == evidence_id,
                    RelationshipEvidence.relationship_id.in_([r[0] for r in rows]),
                )
            )
        )
    return RelationshipOptionPage(
        items=[
            RelationshipOption(
                id=rid,
                label=f"{s} → {rtype.value.replace('_', ' ')} → {t}",
                validation_status=status,
                linked=rid in linked,
            )
            for rid, rtype, status, s, t in rows
        ],
        total=total,
        page=page,
        page_size=page_size,
    )
