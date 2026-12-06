"""How evidence is shown (shared by the finding page, the attack graph and the
Evidence Library).

* Text is masked before it is shortened, so a secret cut at the boundary can't
  slip through. Only a window is masked: the preview (20,000 characters) plus a
  margin longer than any credential the patterns know (private-key blocks are
  the longest), so a 2 MB log doesn't cost a full masking pass per view.
* Restricted evidence shows no content to people without the reveal right.
"""

from __future__ import annotations

from app.models import Evidence
from app.schemas.vulnerability import EvidenceOut
from app.services.auth import as_utc
from app.services.vulniq.redact import redact

PREVIEW_CHARS = 20_000
_MARGIN = 8_192


def masked_window(text: str, limit: int = PREVIEW_CHARS) -> tuple[str, bool, bool]:
    """(masked text cut to `limit`, anything masked, cut)."""
    if len(text) <= limit:
        masked, hit = redact(text)
        return masked, hit, False
    masked, hit = redact(text[: limit + _MARGIN])
    return masked[:limit], hit, True


def can_see(e: Evidence, can_reveal: bool) -> bool:
    return can_reveal or not e.restricted


def kind_of(e: Evidence) -> str:
    if e.mime_type and e.mime_type.startswith("image/"):
        return "image"
    if e.mime_type == "application/pdf":
        return "pdf"
    return "text"


def evidence_out(e: Evidence, via: str | None = None, *, can_reveal: bool) -> EvidenceOut:
    visible = can_see(e, can_reveal)
    content, masked, truncated = None, False, False
    if visible and e.content_text:
        content, masked, truncated = masked_window(e.content_text)
    return EvidenceOut(
        id=e.id,
        evidence_type=e.evidence_type.value,
        title=e.title,
        content=content,
        masked=masked,
        truncated=truncated,
        size_bytes=e.size_bytes,
        import_id=e.import_job_id,
        created_at=as_utc(e.created_at),
        via_finding_ref=via,
        restricted=bool(e.restricted),
        hidden=not visible,
        kind=kind_of(e),
        has_file=e.storage_key is not None,
    )
