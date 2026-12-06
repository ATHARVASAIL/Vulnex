from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.models.enums import FindingSource, ImporterKind, ImportStatus


class ImporterOut(BaseModel):
    kind: ImporterKind
    label: str
    scanner: FindingSource
    extensions: list[str]
    creates: str
    instructions: list[str]
    mode: Literal["file_import"] = "file_import"  # no live connection to any tool
    max_bytes: int | None  # None = no limit
    # Phase 11: an administrator may turn a tool's imports off for the workspace.
    enabled: bool = True


class ImportIssue(BaseModel):
    record: int | None
    message: str


class ReappearedFinding(BaseModel):
    finding_ref: str
    status: str


class ImportStats(BaseModel):
    records: int = 0
    findings_created: int = 0
    findings_matched: int = 0
    findings_merged: int = 0
    assets_created: int = 0
    assets_matched: int = 0
    relationships_created: int = 0
    evidence_items: int = 0
    skipped: int = 0
    error_count: int = 0
    warning_count: int = 0
    errors: list[ImportIssue] = Field(default_factory=list)
    warnings: list[ImportIssue] = Field(default_factory=list)
    reappeared: list[ReappearedFinding] = Field(default_factory=list)


class ImportSummary(BaseModel):
    id: uuid.UUID
    assessment_id: uuid.UUID
    assessment_name: str
    importer: ImporterKind
    importer_label: str
    original_filename: str
    size_bytes: int
    sha256: str
    status: ImportStatus
    error_message: str | None
    uploaded_by: str | None
    created_at: datetime
    findings_created: int
    findings_matched: int
    assets_created: int
    error_count: int
    warning_count: int


class ImportDetail(ImportSummary):
    stats: ImportStats
    can_undo: bool
    already_imported: bool = False


class UndoResult(BaseModel):
    findings_removed: int
    assets_removed: int
    evidence_removed: int
