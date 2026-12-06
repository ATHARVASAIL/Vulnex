"""Evidence Library (Phase 9): API shapes."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.models.enums import EvidenceType, ValidationStatus
from app.schemas.common import MULTI_LINE, SINGLE_LINE

Title = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300, pattern=SINGLE_LINE)
]
Description = Annotated[str, StringConstraints(max_length=5000, pattern=MULTI_LINE)]
ChangeNote = Annotated[
    str, StringConstraints(strip_whitespace=True, max_length=500, pattern=MULTI_LINE)
]
CommentBody = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=5000, pattern=MULTI_LINE)
]
Kind = Literal["text", "image", "pdf"]


class FindingRef(BaseModel):
    id: uuid.UUID
    finding_ref: str
    title: str


class EvidenceSummary(BaseModel):
    id: uuid.UUID
    assessment_id: uuid.UUID
    evidence_type: EvidenceType
    title: str
    kind: Kind
    finding: FindingRef | None
    source: Literal["upload", "import"]
    import_id: uuid.UUID | None
    original_filename: str | None
    mime_type: str | None
    size_bytes: int | None
    has_file: bool
    is_sensitive: bool  # credential-like values detected (masked on read)
    restricted: bool
    version: int
    captured_at: datetime | None
    created_at: datetime
    updated_at: datetime
    created_by: str | None
    relationships: int
    comments: int


class Preview(BaseModel):
    """Masked text, cut to the preview length. `hidden`: restricted and the
    caller can't reveal it (no content at all)."""

    text: str | None
    chars: int
    masked: bool
    truncated: bool
    hidden: bool


class EvidencePermissions(BaseModel):
    edit: bool
    replace_content: bool  # uploaded evidence only; imported evidence is kept as imported
    delete: bool
    reveal: bool
    comment: bool
    link_graph: bool


class LinkedRelationship(BaseModel):
    id: uuid.UUID
    label: str
    validation_status: ValidationStatus
    linked_at: datetime | None
    linked_by: str | None


class RevisionOut(BaseModel):
    version: int
    changed_at: datetime
    changed_by: str | None
    change_note: str | None
    title: str | None
    evidence_type: EvidenceType | None
    kind: Kind | None
    finding_ref: str | None
    original_filename: str | None
    size_bytes: int | None
    has_file: bool
    has_text: bool
    restricted: bool | None


class CommentOut(BaseModel):
    id: uuid.UUID
    author: str | None
    body: str
    created_at: datetime
    can_delete: bool


class EvidenceDetail(EvidenceSummary):
    assessment_name: str
    description: str | None
    import_file_name: str | None
    sha256: str | None
    updated_by: str | None
    preview: Preview
    permissions: EvidencePermissions
    linked_relationships: list[LinkedRelationship]
    revisions: list[RevisionOut]  # newest first
    comments_list: list[CommentOut]  # oldest first, at most 200


class EvidencePatch(BaseModel):
    """Fields left out are unchanged. `vulnerability_id: null` detaches."""

    model_config = ConfigDict(extra="forbid")
    title: Title | None = None
    description: Description | None = None
    evidence_type: EvidenceType | None = None
    vulnerability_id: uuid.UUID | None = None
    restricted: bool | None = None
    captured_at: datetime | None = None
    change_note: ChangeNote | None = None


class CommentIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    body: CommentBody


class RevealIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # A previous version; default the current one.
    version: Annotated[int, Field(ge=1, le=1_000_000)] | None = None


class RevealOut(BaseModel):
    """Unmasked text. Every reveal is audited."""

    text: str
    version: int


class RawRecordOut(BaseModel):
    """A scanner's original record, pretty-printed and masked (Phase 4 kept it)."""

    scanner: str
    scanner_ref: str | None
    text: str
    masked: bool
    truncated: bool


class RelationshipOption(BaseModel):
    id: uuid.UUID
    label: str
    validation_status: ValidationStatus
    linked: bool  # already supported by this evidence


class RelationshipOptionPage(BaseModel):
    items: list[RelationshipOption]
    total: int
    page: int
    page_size: int


class EvidenceLimits(BaseModel):
    max_bytes: int
    max_text_chars: int
    extensions: list[str]
    quota_bytes: int
    used_bytes: int
    type_kinds: dict[str, list[str]]
    kind_extensions: dict[str, list[str]]
