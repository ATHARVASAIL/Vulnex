"""Scanner import: parse → normalise → match → store, in one transaction.

* **Idempotent:** a file whose SHA-256 was already imported into the
  assessment is not processed again (also enforced by `uq_import_once`).
* **Serialised per assessment:** the assessment row is locked, so concurrent
  imports and manual findings never race for finding IDs or duplicates.
* **Assets** are matched by their natural key (the same rules as manual
  entry) and created only when new.
* **Findings** with the same fingerprint as an existing finding of the
  assessment (or an earlier record of the same file) are not duplicated: the
  scanner record is attached as another source of that finding.
* **Evidence** (requests, responses, scanner output) is stored per finding and
  linked to the import; the scanner's raw record is kept as the source.
* Nothing from the file is trusted: every value goes through the same
  validation as a manual entry, and problems are reported per record.
"""

from __future__ import annotations

import hashlib
import threading
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any

from sqlalchemy import delete, func, insert, or_, select, update
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.errors import (
    ConflictError,
    NotFoundError,
    RateLimitedError,
    ValidationFailed,
    lock_conflict,
)
from app.models import (
    Assessment,
    Asset,
    AssetRelationship,
    AttackGraphNode,
    AuditLog,
    Evidence,
    FindingRiskContext,
    ImportJob,
    RelationshipEvidence,
    ReportFinding,
    RiskAcceptance,
    User,
    Vulnerability,
    VulnerabilitySource,
)
from app.models.enums import FindingStatus, ImporterKind, ImportStatus
from app.services import audit
from app.services.access import AssessmentAccess, Principal, resolve_assessment
from app.services.assets import _normalized as normalize_asset
from app.services.auth import as_utc
from app.services.cvss import CvssError, parse_vector
from app.services.normalize import (
    HTTP_METHODS,
    NormalizationError,
    finding_fingerprint,
    normalize_cwe,
    normalize_technology,
)
from app.services.vulnerabilities import (
    _EARLIEST_FIRST_SEEN,
    _is_unsafe_reference,
    _next_ref,
    resolve_scoring,
)
from app.services.vulniq.importers import IMPORTERS, ImporterSpec
from app.services.vulniq.importers.base import (
    MAX_ISSUES_KEPT,
    AssetRecord,
    FindingRecord,
    ImportFormatError,
    ImportSource,
    Issue,
    ParseResult,
    as_source,
    clean_line,
)
from app.services.vulniq.redact import looks_sensitive, redact

# A 25 MB file takes a few hundred MB while it is parsed and written. At most
# this many imports run at once per API worker; others wait, then get 429.
IMPORT_SLOTS = threading.BoundedSemaphore(2)
IMPORT_WAIT_SECONDS = 60

RESOLVED = (
    FindingStatus.FIXED,
    FindingStatus.CLOSED,
    FindingStatus.FALSE_POSITIVE,
    FindingStatus.ACCEPTED_RISK,
)
_MIME = {"http_request": "message/http", "http_response": "message/http"}


def safe_filename(name: str | None) -> str:
    """Display name only (never used as a path): no directories, no control
    chars, at most 255 characters with the extension kept."""
    base = PureWindowsPath(PurePosixPath(name or "").name).name
    cleaned = clean_line(base, 4096) or "upload"
    if len(cleaned) <= 255:
        return cleaned
    stem, dot, ext = cleaned.rpartition(".")
    if dot and 0 < len(ext) <= 10:
        return f"{stem[: 254 - len(ext)]}.{ext}"
    return cleaned[:255]


@dataclass
class _Known:
    """A finding a record can match: what matching needs, not the whole row."""

    id: uuid.UUID
    ref: str
    status: FindingStatus
    last_seen: datetime
    preexisting: bool


class _Run:
    """State of one import while it is being written."""

    def __init__(self, db: Session, p: Principal, acc: AssessmentAccess, job: ImportJob):
        self.db, self.p, self.acc, self.job = db, p, acc, job
        self.aid = acc.assessment.id
        self.errors: list[Issue] = []
        self.warnings: list[Issue] = []
        self.counts = dict.fromkeys(
            (
                "findings_created",
                "findings_matched",
                "findings_merged",
                "assets_created",
                "assets_matched",
                "relationships_created",
                "evidence_items",
            ),
            0,
        )
        self.reappeared: list[dict[str, str]] = []
        self.created_findings: list[str] = []
        self.created_assets: list[str] = []
        self.created_relationships: list[str] = []
        self.asset_ids: dict[str, uuid.UUID | None] = {}
        self._masked_now = False

    # ------------------------------------------------------------- assets
    def _normalize_asset(self, rec: AssetRecord) -> tuple[str, str | None, str | None, str] | None:
        """The manual-entry rules. A URL or IP the rules refuse is dropped
        (with a warning) rather than the whole asset, so the findings on it
        stay linked to it."""
        attempts = [(rec.url, rec.ip_address)]
        if rec.ip_address:
            attempts.append((rec.url, None))
        if rec.url:
            attempts.append((None, rec.ip_address))
            if rec.ip_address:
                attempts.append((None, None))
        first_error: ValidationFailed | None = None
        for url, ip in attempts:
            try:
                out = normalize_asset(rec.asset_type, rec.name, url, ip)
            except ValidationFailed as exc:
                first_error = first_error or exc
                continue
            if first_error is not None:
                dropped = [
                    label
                    for label, before, after in (
                        ("URL", rec.url, url),
                        ("IP address", rec.ip_address, ip),
                    )
                    if before and not after
                ]
                self.warnings.append(
                    Issue(
                        None,
                        f"Asset '{clean_line(rec.name, 80)}': {first_error.message} "
                        f"Imported without its {' and '.join(dropped)}.",
                    )
                )
            return out
        assert first_error is not None
        self.warnings.append(
            Issue(None, f"Asset '{clean_line(rec.name, 80)}' not created: {first_error.message}")
        )
        return None

    def assets(self, result: ParseResult) -> None:
        existing = {
            (a.asset_type, a.natural_key): a
            for a in self.db.scalars(select(Asset).where(Asset.assessment_id == self.aid))
        }
        new: list[Asset] = []
        seen: set[uuid.UUID] = set()
        for key, rec in result.assets.items():
            normalized = self._normalize_asset(rec)
            if normalized is None:
                self.asset_ids[key] = None
                continue
            name, url, ip, natural = normalized
            asset = existing.get((rec.asset_type, natural))
            if asset is None:
                asset = Asset(
                    id=uuid.uuid4(),
                    assessment_id=self.aid,
                    name=name,
                    asset_type=rec.asset_type,
                    url=url,
                    ip_address=ip,
                    technology=normalize_technology(rec.technology)[:25],
                    description=rec.description,
                    natural_key=natural,
                    source=self.job_scanner,
                )
                new.append(asset)
                existing[(rec.asset_type, natural)] = asset
                self.counts["assets_created"] += 1
                self.created_assets.append(str(asset.id))
            else:
                if asset.id not in seen:
                    self.counts["assets_matched"] += 1
                merged = normalize_technology([*(asset.technology or []), *rec.technology])[:25]
                if merged != (asset.technology or []):
                    asset.technology = merged
                asset.url = asset.url or url
                asset.ip_address = asset.ip_address or ip
            seen.add(asset.id)
            self.asset_ids[key] = asset.id
        if new:
            self.db.add_all(new)
            self.db.flush()

    def relationships(self, result: ParseResult) -> None:
        if not result.relationships:
            return
        existing = set(
            self.db.execute(
                select(
                    AssetRelationship.source_asset_id,
                    AssetRelationship.target_asset_id,
                    AssetRelationship.relationship_type,
                ).where(AssetRelationship.assessment_id == self.aid)
            ).all()
        )
        new: list[AssetRelationship] = []
        for src_key, dst_key, kind in result.relationships:
            src, dst = self.asset_ids.get(src_key), self.asset_ids.get(dst_key)
            if not src or not dst or src == dst or (src, dst, kind) in existing:
                continue
            rel = AssetRelationship(
                id=uuid.uuid4(),
                assessment_id=self.aid,
                source_asset_id=src,
                target_asset_id=dst,
                relationship_type=kind,
            )
            new.append(rel)
            existing.add((src, dst, kind))
            self.counts["relationships_created"] += 1
            self.created_relationships.append(str(rel.id))
        if new:
            self.db.add_all(new)
            self.db.flush()

    # ----------------------------------------------------------- findings
    def _scoring(self, rec: FindingRecord) -> tuple[Any, Any, Any, Any] | None:
        """Scanner CVSS through the manual-entry rules, with honest fallbacks.

        A valid vector wins over a contradicting score or version (the vector
        is the more precise statement) and the discrepancy is reported; CVSS
        data that cannot be validated is dropped with a warning, keeping the
        scanner's severity. Nothing is changed silently."""
        try:
            return resolve_scoring(rec.severity, rec.cvss_version, rec.cvss_score, rec.cvss_vector)
        except ValidationFailed:
            pass
        parsed = None
        if rec.cvss_vector:
            try:
                parsed = parse_vector(rec.cvss_vector)
            except CvssError:
                parsed = None
        if parsed is not None:
            score = None if parsed.base_score is not None else rec.cvss_score
            try:
                out = resolve_scoring(rec.severity, None, score, rec.cvss_vector)
            except ValidationFailed:
                out = None
            if out is not None:
                if rec.cvss_score is not None and parsed.base_score is not None:
                    detail = (
                        f"Scanner score {rec.cvss_score} does not match its vector (base score "
                        f"{parsed.base_score}); the vector's score is used."
                    )
                else:
                    detail = f"CVSS version taken from the vector ({parsed.version})."
                self.warnings.append(Issue(rec.record, detail))
                return out
        if rec.severity is None:
            self.errors.append(
                Issue(rec.record, "No usable severity or CVSS data; record skipped.")
            )
            return None
        if rec.cvss_vector or rec.cvss_score is not None:
            self.warnings.append(
                Issue(rec.record, "CVSS data was not valid and was ignored; severity kept.")
            )
        return resolve_scoring(rec.severity, None, None, None)

    def _first_seen(self, rec: FindingRecord, now: datetime) -> datetime:
        dt = rec.first_seen_at
        if dt is None:
            return now
        dt = dt.astimezone(UTC)  # SQLite would keep the wall-clock time and drop the offset
        if dt > now + timedelta(minutes=5) or dt < _EARLIEST_FIRST_SEEN:
            self.warnings.append(
                Issue(rec.record, "Scanner timestamp is out of range; the import time is used.")
            )
            return now
        return dt

    def _known_findings(self) -> dict[str, _Known]:
        """Fingerprint → the finding a record with it belongs to. Only the
        columns matching needs are read, however many findings exist."""
        V = Vulnerability
        rows = self.db.execute(
            select(V.id, V.fingerprint, V.finding_ref, V.status, V.last_seen_at, V.duplicate_of_id)
            .where(V.assessment_id == self.aid, V.fingerprint.is_not(None))
            .order_by(V.created_at, V.id)
        ).all()
        by_fp: dict[str, _Known] = {}
        kept: dict[uuid.UUID, _Known] = {}
        for r in rows:
            if r.duplicate_of_id is None:
                k = _Known(r.id, r.finding_ref, r.status, as_utc(r.last_seen_at), True)
                kept[r.id] = k
                by_fp.setdefault(r.fingerprint, k)
        # A record matching a finding that was merged as a duplicate goes to
        # the finding it was merged into, so a re-scan doesn't re-create it.
        dupes = [r for r in rows if r.duplicate_of_id is not None]
        missing = {r.duplicate_of_id for r in dupes if r.duplicate_of_id not in kept}
        if missing:
            for r in self.db.execute(
                select(V.id, V.finding_ref, V.status, V.last_seen_at).where(V.id.in_(missing))
            ):
                kept[r.id] = _Known(r.id, r.finding_ref, r.status, as_utc(r.last_seen_at), True)
        for r in dupes:
            if r.fingerprint not in by_fp and r.duplicate_of_id in kept:
                by_fp[r.fingerprint] = kept[r.duplicate_of_id]
        return by_fp

    def _mask(self, value: str | None) -> str | None:
        """Text copied from a scanner record into the finding is masked like
        evidence on display; the scanner's original record is kept."""
        if not value:
            return value
        masked, changed = redact(value, prose=True)
        self._masked_now = self._masked_now or changed
        return masked

    def findings(self, result: ParseResult, spec: ImporterSpec) -> None:
        db = self.db
        by_fp = self._known_findings()
        next_number = int(_next_ref(db, self.aid)[3:])
        now = datetime.now(UTC)
        matched_ids: set[uuid.UUID] = set()
        last_seen: dict[uuid.UUID, datetime] = {}
        masked_findings = 0
        # Written in batches (bulk INSERTs of plain rows, ids assigned here)
        # instead of a round trip per finding; findings before what refers to them.
        new_findings: list[dict[str, Any]] = []
        sources: list[dict[str, Any]] = []
        evidence: list[dict[str, Any]] = []

        def write() -> None:
            for model, rows in (
                (Vulnerability, new_findings),
                (VulnerabilitySource, sources),
                (Evidence, evidence),
            ):
                if rows:
                    db.execute(insert(model), rows)
                    rows.clear()

        for rec in result.findings:
            scoring = self._scoring(rec)
            if scoring is None:
                continue
            severity, version, score, vector = scoring
            cwe = None
            if rec.cwe:
                try:
                    cwe = normalize_cwe(rec.cwe)
                except NormalizationError:
                    self.warnings.append(Issue(rec.record, f"Ignored invalid CWE '{rec.cwe}'."))
            refs = [r for r in rec.references if not _is_unsafe_reference(r)][:25]
            if len(refs) < min(len(rec.references), 25):
                self.warnings.append(Issue(rec.record, "Dropped references with unsafe links."))
            method = rec.http_method if rec.http_method in HTTP_METHODS else None
            asset_id = self.asset_ids.get(rec.asset) if rec.asset else None
            seen = self._first_seen(rec, now)
            self._masked_now = False
            endpoint = self._mask(rec.endpoint)
            fp = finding_fingerprint(
                asset_id=str(asset_id) if asset_id else None,
                endpoint=endpoint,
                http_method=method,
                parameter=rec.parameter,
                cwe=cwe,
                category=rec.category,
                title=rec.title,
            )
            known = by_fp.get(fp)
            if known is not None:
                if known.preexisting:
                    if known.id not in matched_ids:
                        matched_ids.add(known.id)
                        self.counts["findings_matched"] += 1
                        if known.status in RESOLVED and len(self.reappeared) < 50:
                            self.reappeared.append(
                                {"finding_ref": known.ref, "status": known.status.value}
                            )
                else:
                    self.counts["findings_merged"] += 1
                if seen > known.last_seen:
                    known.last_seen = last_seen[known.id] = seen
                vid = known.id
            else:
                vid = uuid.uuid4()
                ref = f"VX-{next_number:04d}"
                new_findings.append(
                    dict(
                        id=vid,
                        assessment_id=self.aid,
                        finding_ref=ref,
                        title=rec.title,
                        category=rec.category,
                        asset_id=asset_id,
                        endpoint=endpoint,
                        http_method=method,
                        parameter=rec.parameter,
                        severity=severity,
                        cvss_version=version,
                        cvss_score=score,
                        cvss_vector=vector,
                        cwe=cwe,
                        owasp_category=rec.owasp_category,
                        description=self._mask(rec.description),
                        reproduction_steps=self._mask(rec.reproduction_steps),
                        business_impact=self._mask(rec.business_impact),
                        remediation=self._mask(rec.remediation),
                        references=refs,
                        source=spec.scanner,
                        status=rec.status,
                        fingerprint=fp,
                        first_seen_at=seen,
                        last_seen_at=seen,
                    )
                )
                next_number += 1
                by_fp[fp] = _Known(vid, ref, rec.status, seen, False)
                self.counts["findings_created"] += 1
                self.created_findings.append(str(vid))
                masked_findings += self._masked_now
            sources.append(
                dict(
                    id=uuid.uuid4(),
                    assessment_id=self.aid,
                    vulnerability_id=vid,
                    import_job_id=self.job.id,
                    scanner=spec.scanner,
                    scanner_ref=clean_line(rec.scanner_ref, 256),
                    raw_record=rec.raw,
                )
            )
            for ev in rec.evidence:
                content = ev.content
                evidence.append(
                    dict(
                        id=uuid.uuid4(),
                        assessment_id=self.aid,
                        vulnerability_id=vid,
                        import_job_id=self.job.id,
                        evidence_type=ev.evidence_type,
                        title=ev.title,
                        content_text=content,
                        mime_type=_MIME.get(ev.evidence_type.value, "text/plain"),
                        size_bytes=len(content.encode()),
                        sha256=hashlib.sha256(content.encode()).hexdigest(),
                        is_sensitive=looks_sensitive(content),
                        created_by_id=self.p.user.id,
                    )
                )
                self.counts["evidence_items"] += 1
            if len(new_findings) >= 1000 or len(evidence) >= 2000:
                write()
        write()
        if last_seen:
            db.execute(
                update(Vulnerability),
                [{"id": vid, "last_seen_at": when} for vid, when in last_seen.items()],
            )
        if masked_findings:
            self.warnings.append(
                Issue(
                    None,
                    f"Values that look like credentials were masked in the text of "
                    f"{masked_findings} finding(s). The scanner's original record is kept "
                    "with each finding.",
                )
            )

    @property
    def job_scanner(self):
        return IMPORTERS[self.job.importer].scanner


# --------------------------------------------------------------------- run
def _stats(run: _Run, result: ParseResult) -> dict[str, Any]:
    errors = [*result.errors, *run.errors]
    warnings = [*result.warnings, *run.warnings]
    return {
        "records": result.records,
        **run.counts,
        "skipped": len(errors),
        "error_count": len(errors),
        "warning_count": len(warnings),
        "errors": [{"record": e.record, "message": e.message} for e in errors[:MAX_ISSUES_KEPT]],
        "warnings": [
            {"record": w.record, "message": w.message} for w in warnings[:MAX_ISSUES_KEPT]
        ],
        "reappeared": run.reappeared,
        # Internal (not returned by the API): what undo must remove.
        "_created_finding_ids": run.created_findings,
        "_created_asset_ids": run.created_assets,
        "_created_relationship_ids": run.created_relationships,
    }


def _record_failure(
    db: Session, p: Principal, acc: AssessmentAccess, job: ImportJob, message: str
) -> ImportJob:
    job.status = ImportStatus.FAILED
    job.error_message = message
    job.stats = {"records": 0, "error_count": 1, "errors": [{"record": None, "message": message}]}
    db.add(job)
    db.flush()
    audit.record(
        db,
        organization_id=acc.org.id,
        assessment_id=acc.assessment.id,
        actor=p.user,
        action="import.failed",
        entity_type="import_job",
        entity_id=job.id,
        summary=f"Import of “{job.original_filename}” failed",
        details={"importer": job.importer.value, "reason": message[:300]},
        ip_address=p.ip,
    )
    return job


def run_import(
    db: Session,
    p: Principal,
    *,
    assessment_id: uuid.UUID,
    kind: ImporterKind,
    filename: str | None,
    data: bytes | ImportSource,
) -> tuple[ImportJob, bool]:
    """Returns (job, already_imported). A FAILED job is returned (and must be
    committed) when the file itself cannot be imported. `data` is the upload
    on disk (ImportSource) or bytes; it is read as a stream."""
    src = as_source(data)
    settings = get_settings()
    spec = IMPORTERS[kind]
    acc = resolve_assessment(db, p, assessment_id)
    acc.require("write_findings", "You do not have permission to import into this assessment.")
    acc.require("manage_assets", "You do not have permission to import into this assessment.")
    from app.services.integrations import BY_IMPORTER, importer_enabled

    if not importer_enabled(db, acc.org.id, kind):
        raise ConflictError(
            f"{BY_IMPORTER[kind].name} imports are turned off for this workspace. "
            "An administrator can turn them on in Integrations."
        )
    name = safe_filename(filename)
    if not name.lower().endswith(spec.extensions):
        raise ValidationFailed(
            f"{spec.label} files must end in {', '.join(spec.extensions)}.",
            details=[{"loc": ["body", "file"], "msg": "Unexpected file type for this importer."}],
        )
    if not src.size:
        raise ValidationFailed(
            "The file is empty.", details=[{"loc": ["body", "file"], "msg": "Empty file."}]
        )
    if settings.import_max_bytes and src.size > settings.import_max_bytes:
        raise ValidationFailed(
            f"The file is larger than {settings.import_max_bytes // 1_000_000} MB.",
            details=[{"loc": ["body", "file"], "msg": "File too large."}],
        )
    if not IMPORT_SLOTS.acquire(timeout=IMPORT_WAIT_SECONDS):
        raise RateLimitedError(
            "Other imports are running on this server. Try again in a minute.",
            headers={"Retry-After": "30"},
        )
    try:
        return _run_import(db, p, acc, spec, kind, name, src)
    finally:
        IMPORT_SLOTS.release()


def _run_import(
    db: Session,
    p: Principal,
    acc: AssessmentAccess,
    spec: ImporterSpec,
    kind: ImporterKind,
    name: str,
    src: ImportSource,
) -> tuple[ImportJob, bool]:
    settings = get_settings()
    digest = src.sha256()
    job = ImportJob(
        assessment_id=acc.assessment.id,
        importer=kind,
        original_filename=name,
        sha256=digest,
        size_bytes=src.size,
        status=ImportStatus.PENDING,
        uploaded_by_id=p.user.id,
        stats={},
    )

    # The same file imported before: answer at once, without parsing it again
    # (large exports take a while). Checked again under the lock below.
    earlier = db.scalar(
        select(ImportJob)
        .where(
            ImportJob.assessment_id == acc.assessment.id,
            ImportJob.sha256 == digest,
            ImportJob.status.in_((ImportStatus.SUCCEEDED, ImportStatus.PARTIAL)),
        )
        .limit(1)
    )
    if earlier is not None:
        return earlier, True

    # Parse before taking the lock: it is pure and may take a moment.
    try:
        result = spec.parse(src, name)
        if settings.import_max_findings and len(result.findings) > settings.import_max_findings:
            raise ImportFormatError(
                f"The file has {len(result.findings)} findings; at most "
                f"{settings.import_max_findings} can be imported at once. Split it."
            )
    except ImportFormatError as exc:
        return _record_failure(db, p, acc, job, str(exc)), False

    # FOR NO KEY UPDATE: serialises the writers that take it, but doesn't block
    # the share lock an insert referencing this row takes (an audit entry),
    # which deadlocked with a change holding a finding row (Phase 8 review).
    db.execute(
        select(Assessment.id)
        .where(Assessment.id == acc.assessment.id)
        .with_for_update(key_share=True)
    )
    previous = db.scalar(
        select(ImportJob)
        .where(
            ImportJob.assessment_id == acc.assessment.id,
            ImportJob.sha256 == digest,
            ImportJob.status.in_((ImportStatus.SUCCEEDED, ImportStatus.PARTIAL)),
        )
        .limit(1)
    )
    if previous is not None:
        return previous, True

    db.add(job)
    db.flush()
    run = _Run(db, p, acc, job)
    run.assets(result)
    run.relationships(result)
    run.findings(result, spec)
    stats = _stats(run, result)
    imported = (
        run.counts["findings_created"]
        + run.counts["findings_matched"]
        + run.counts["findings_merged"]
        + run.counts["assets_created"]
        + run.counts["assets_matched"]
    )
    job.stats = stats
    job.status = (
        ImportStatus.FAILED
        if stats["error_count"] and not imported
        else ImportStatus.PARTIAL
        if stats["error_count"]
        else ImportStatus.SUCCEEDED
    )
    if job.status == ImportStatus.FAILED:
        job.error_message = "No record in the file could be imported."
    c = run.counts
    summary = (
        f"Imported “{name}” ({spec.label}): {c['findings_created']} new finding(s), "
        f"{c['findings_matched']} already known, {c['assets_created']} new asset(s)"
    )
    audit.record(
        db,
        organization_id=acc.org.id,
        assessment_id=acc.assessment.id,
        actor=p.user,
        action="import.completed" if job.status != ImportStatus.FAILED else "import.failed",
        entity_type="import_job",
        entity_id=job.id,
        summary=summary,
        details={
            "importer": kind.value,
            "sha256": digest,
            **{k: v for k, v in stats.items() if isinstance(v, int)},
        },
        ip_address=p.ip,
    )
    db.flush()
    return job, False


# ------------------------------------------------------------------- reads
def resolve_import(
    db: Session, p: Principal, import_id: uuid.UUID
) -> tuple[ImportJob, AssessmentAccess]:
    job = db.get(ImportJob, import_id)
    if job is None:
        raise NotFoundError("Import not found.")
    try:
        acc = resolve_assessment(db, p, job.assessment_id)
    except NotFoundError as exc:
        raise NotFoundError("Import not found.") from exc
    return job, acc


def uploader_names(db: Session, jobs: list[ImportJob]) -> dict[uuid.UUID, str]:
    ids = {j.uploaded_by_id for j in jobs if j.uploaded_by_id}
    if not ids:
        return {}
    return dict(db.execute(select(User.id, User.full_name).where(User.id.in_(ids))).all())


# -------------------------------------------------------------------- undo
def undo_import(db: Session, p: Principal, import_id: uuid.UUID) -> dict[str, int]:
    """Remove everything an import added, if none of it has been worked on.

    Created findings are deleted only when untouched: no history entries (no
    edits or status changes), no risk decisions, no report inclusion, no
    attack-graph nodes, no duplicates, no sources or evidence from elsewhere.
    Matched findings keep everything except this import's sources and
    evidence. Assets it created go when nothing else refers to them."""
    job, acc = resolve_import(db, p, import_id)
    acc.require("delete_findings", "Only assessment leads and managers can undo an import.")
    # FOR NO KEY UPDATE: serialises the writers that take it, but doesn't block
    # the share lock an insert referencing this row takes (an audit entry),
    # which deadlocked with a change holding a finding row (Phase 8 review).
    db.execute(
        select(Assessment.id)
        .where(Assessment.id == acc.assessment.id)
        .with_for_update(key_share=True)
    )
    # Read again under the lock: another undo may have finished while this
    # one waited, and must not be repeated (or audited twice).
    job = db.scalars(
        select(ImportJob)
        .where(ImportJob.id == import_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).first()
    if job is None:
        raise NotFoundError("Import not found.")
    if job.status == ImportStatus.FAILED:
        raise ConflictError("A failed import added nothing, so there is nothing to undo.")
    stats = job.stats or {}
    created = [uuid.UUID(x) for x in stats.get("_created_finding_ids", [])]
    created_assets = [uuid.UUID(x) for x in stats.get("_created_asset_ids", [])]
    created_rels = [uuid.UUID(x) for x in stats.get("_created_relationship_ids", [])]

    from app.services.attackgraph.graph import prune_derived_nodes

    # Lock the findings and their drawn graph nodes before checking them for
    # analyst work. Without waiting: a status change, merge or node edit in
    # flight holds its row and needs this assessment's lock to record its
    # history, so waiting here would deadlock. It is refused instead.
    try:
        if created:
            db.execute(
                select(Vulnerability.id)
                .where(Vulnerability.id.in_(created))
                .order_by(Vulnerability.id)
                .with_for_update(nowait=True)
            )
        # Nodes the graph builder drew for these findings/assets and nobody
        # worked on are derived data and go with them; others count as work.
        prune_derived_nodes(db, vulnerability_ids=created, asset_ids=created_assets, nowait=True)
    except OperationalError as exc:
        if not lock_conflict(exc):
            raise
        raise ConflictError(
            "Findings from this import are being changed right now. Try again in a moment."
        ) from exc
    graph_links = db.scalar(
        select(func.count())
        .select_from(RelationshipEvidence)
        .join(Evidence, Evidence.id == RelationshipEvidence.evidence_id)
        .where(Evidence.import_job_id == job.id)
    )
    if graph_links:
        raise ConflictError(
            f"Evidence from this import supports {graph_links} attack-graph relationship(s). "
            "Undo would remove that evidence; unlink it in the attack graph first.",
            details={"graph_evidence_links": graph_links},
        )

    touched: set[uuid.UUID] = set()
    if created:
        for stmt in (
            select(AuditLog.entity_id).where(
                AuditLog.entity_type == "vulnerability", AuditLog.entity_id.in_(created)
            ),
            select(RiskAcceptance.vulnerability_id).where(
                RiskAcceptance.vulnerability_id.in_(created)
            ),
            select(FindingRiskContext.vulnerability_id).where(  # analyst risk input (P8)
                FindingRiskContext.vulnerability_id.in_(created)
            ),
            select(ReportFinding.vulnerability_id).where(
                ReportFinding.vulnerability_id.in_(created)
            ),
            select(AttackGraphNode.vulnerability_id).where(
                AttackGraphNode.vulnerability_id.in_(created)
            ),
            select(Vulnerability.duplicate_of_id).where(Vulnerability.duplicate_of_id.in_(created)),
            select(VulnerabilitySource.vulnerability_id).where(
                VulnerabilitySource.vulnerability_id.in_(created),
                or_(
                    VulnerabilitySource.import_job_id.is_(None),
                    VulnerabilitySource.import_job_id != job.id,
                ),
            ),
            select(Evidence.vulnerability_id).where(
                Evidence.vulnerability_id.in_(created),
                or_(Evidence.import_job_id.is_(None), Evidence.import_job_id != job.id),
            ),
        ):
            touched.update(x for x in db.scalars(stmt) if x)
    if touched:
        refs = db.scalars(
            select(Vulnerability.finding_ref)
            .where(Vulnerability.id.in_(touched))
            .order_by(func.length(Vulnerability.finding_ref), Vulnerability.finding_ref)
            .limit(20)
        ).all()
        raise ConflictError(
            f"{len(touched)} finding(s) from this import have been worked on since "
            f"({', '.join(refs)}{'…' if len(touched) > len(refs) else ''}). Undo is only "
            "possible while every imported finding is untouched; triage them instead.",
            details={"touched": len(touched), "finding_refs": list(refs)},
        )

    removed_evidence = db.execute(delete(Evidence).where(Evidence.import_job_id == job.id)).rowcount
    db.execute(delete(VulnerabilitySource).where(VulnerabilitySource.import_job_id == job.id))
    removed_findings = 0
    if created:
        removed_findings = db.execute(
            delete(Vulnerability).where(Vulnerability.id.in_(created))
        ).rowcount
    if created_rels:
        db.execute(delete(AssetRelationship).where(AssetRelationship.id.in_(created_rels)))
    removed_assets = 0
    for asset_id in created_assets:
        in_use = (
            db.scalar(select(func.count()).where(Vulnerability.asset_id == asset_id))
            or db.scalar(select(func.count()).where(AttackGraphNode.asset_id == asset_id))
            or db.scalar(
                select(func.count()).where(
                    or_(
                        AssetRelationship.source_asset_id == asset_id,
                        AssetRelationship.target_asset_id == asset_id,
                    )
                )
            )
            or db.scalar(
                select(func.count()).where(
                    AuditLog.entity_type == "asset", AuditLog.entity_id == asset_id
                )
            )
        )
        if not in_use:
            removed_assets += db.execute(delete(Asset).where(Asset.id == asset_id)).rowcount
    counts = {
        "findings_removed": removed_findings or 0,
        "assets_removed": removed_assets,
        "evidence_removed": removed_evidence or 0,
    }
    audit.record(
        db,
        organization_id=acc.org.id,
        assessment_id=acc.assessment.id,
        actor=p.user,
        action="import.reverted",
        entity_type="import_job",
        entity_id=job.id,
        summary=(
            f"Undid import of “{job.original_filename}”: {counts['findings_removed']} finding(s) "
            f"and {counts['assets_removed']} asset(s) removed"
        ),
        details={"importer": job.importer.value, "sha256": job.sha256, **counts},
        ip_address=p.ip,
    )
    db.delete(job)
    db.flush()
    return counts
