"""The report's editable content: settings and the section tree.

`content` is stored as JSON on the report: {"settings": {...}, "sections": [...]}.
Each section: {key, enabled, title, body, source, ai_analysis_id, ai_reviewed}.
This module builds the defaults, merges an edit into the stored content and
turns an AI analysis into draft text. Everything here is pure.
"""

from __future__ import annotations

import re
import uuid
from datetime import date
from typing import Any

from app.models import Assessment
from app.models.enums import AIAnalysisType, ReportType
from app.schemas.ai import AnalysisOutput
from app.schemas.report import ReportSettings, SectionIn
from app.services.reportforge.catalog import (
    _METHOD_COMMON,
    CONFIDENTIALITY,
    LIMITATIONS,
    SECTION_BY_KEY,
    SECTION_KEYS,
    SECTIONS,
    TYPES,
)


def default_settings(a: Assessment, org_name: str, today: date) -> dict:
    return ReportSettings(
        client_name=a.client_name[:200],
        prepared_by=org_name[:200] or None,
        report_date=today,
    ).model_dump(mode="json")


def _window(a: Assessment) -> str:
    if a.start_date and a.end_date:
        return f" ({a.start_date.isoformat()} to {a.end_date.isoformat()})"
    if a.start_date:
        return f" (from {a.start_date.isoformat()})"
    return ""


def default_body(key: str, report_type: ReportType, a: Assessment, settings: dict) -> str | None:
    """The template text a section starts with (None: no default text)."""
    if key == "confidentiality":
        client = settings.get("client_name") or a.client_name
        recipient = settings.get("prepared_for") or client
        return CONFIDENTIALITY.format(client=client, recipient=recipient)
    if key == "scope":
        return (a.scope or "").strip() or None
    if key == "methodology":
        return TYPES[report_type].methodology + "\n\n" + _METHOD_COMMON
    if key == "limitations":
        return LIMITATIONS.format(window=_window(a))
    return None


def default_sections(report_type: ReportType, a: Assessment, settings: dict) -> list[dict]:
    """Template sections store no text: they print the template as it is when
    the report is exported, so it follows later changes to the settings."""
    enabled = TYPES[report_type].sections
    out = []
    for s in SECTIONS:
        has_template = default_body(s.key, report_type, a, settings) is not None
        out.append(
            {
                "key": s.key,
                "enabled": s.key in enabled,
                "title": None,
                "body": None,
                "source": "template" if has_template else None,
                "ai_analysis_id": None,
                "ai_reviewed": None,
            }
        )
    return out


def own_text(section: dict) -> str | None:
    """The section's own text (analyst or AI); None means "use the template"."""
    if section.get("source") in ("analyst", "ai") and section.get("body"):
        return section["body"]
    return None


def effective_body(section: dict, default: str | None) -> str | None:
    return own_text(section) or default


def normalized(content: dict | None) -> tuple[dict, list[dict]]:
    """Settings and sections as stored, with any catalogue section missing from
    an older report added (disabled) and unknown keys dropped."""
    content = content or {}
    settings = dict(content.get("settings") or {})
    stored = [s for s in content.get("sections") or [] if s.get("key") in SECTION_BY_KEY]
    seen = {s["key"] for s in stored}
    for key in SECTION_KEYS:
        if key not in seen:
            stored.append(
                {"key": key, "enabled": False, "title": None, "body": None, "source": None,
                 "ai_analysis_id": None, "ai_reviewed": None}
            )  # fmt: skip
    # The cover page always comes first.
    stored.sort(key=lambda s: 0 if s["key"] == "cover" else 1)
    return settings, stored


def merge_sections(
    stored: list[dict], incoming: list[SectionIn], defaults: dict[str, str | None]
) -> list[dict]:
    """Apply an edit of the whole section list. Order follows `incoming`. Text
    that is empty or exactly the template (`defaults`) means "use the template";
    other text is the analyst's. An AI draft stays an AI draft (edited or not)
    until it is cleared or replaced, and only its review flag changes when asked."""
    keys = [s.key for s in incoming]
    if sorted(keys) != sorted(SECTION_KEYS):
        missing = sorted(set(SECTION_KEYS) - set(keys))
        dup = sorted({k for k in keys if keys.count(k) > 1})
        raise ValueError(
            "Send every section once"
            + (f"; missing: {', '.join(missing)}" if missing else "")
            + (f"; repeated: {', '.join(dup)}" if dup else "")
            + "."
        )
    by_key = {s["key"]: s for s in stored}
    out: list[dict] = []
    for s in incoming:
        old = by_key[s.key]
        default = defaults.get(s.key)
        body = (s.body if s.body is not None else "").strip("\n") or None
        if body is not None and default is not None and body.strip() == default.strip():
            body = None  # the template, unchanged
        new = dict(old)
        new["enabled"] = s.enabled
        new["title"] = s.title or None
        if body != own_text(old):
            new["body"] = body
            if old.get("source") == "ai" and body:
                new["source"] = "ai"  # an edited AI draft is still an AI draft to review
            else:
                new["source"] = "analyst" if body else ("template" if default else None)
                new["ai_analysis_id"] = None
                new["ai_reviewed"] = None
        elif body is None and old.get("source") == "template" and old.get("body"):
            new["body"] = None  # an older report's stored copy of the template
        if new.get("source") == "ai" and s.ai_reviewed is not None:
            new["ai_reviewed"] = s.ai_reviewed
        out.append(new)
    out.sort(key=lambda x: 0 if x["key"] == "cover" else 1)
    return out


def unreviewed_ai(sections: list[dict], overrides: list[dict]) -> int:
    n = sum(
        1
        for s in sections
        if s.get("enabled") and s.get("source") == "ai" and not s.get("ai_reviewed")
    )
    for o in overrides:
        n += sum(1 for v in o.values() if v.get("source") == "ai" and not v.get("reviewed"))
    return n


def uses_ai(sections: list[dict], overrides: list[dict]) -> bool:
    return any(s.get("enabled") and s.get("source") == "ai" for s in sections) or any(
        v.get("source") == "ai" for o in overrides for v in o.values()
    )


# --------------------------------------------------------------- AI drafts
_EV = re.compile(r"\bEV-\d+\b")


def ai_draft_text(
    analysis_type: AIAnalysisType,
    out: AnalysisOutput,
    evidence_titles: dict[str, str],
    *,
    finding_field: str | None = None,
    only_ref: str | None = None,
) -> str:
    """Draft text from a validated analysis: its summary, facts with their
    citations, hypotheses clearly marked as not verified, and what the data
    didn't cover. Evidence references become the evidence titles.

    `only_ref` (a finding field drafted from an analysis of several findings):
    only the facts and recommendations that cite that finding, without the
    analysis's overall summary; "" if it says nothing specific about it."""

    def ev(text: str) -> str:
        return _EV.sub(lambda m: f"evidence “{evidence_titles.get(m.group(0), m.group(0))}”", text)

    def cites(fr: list[str], er: list[str]) -> str:
        refs = list(fr) + [f"evidence “{evidence_titles.get(e, e)}”" for e in er]
        return f" ({', '.join(refs)})" if refs else ""

    facts, recs = list(out.facts), list(out.recommendations)
    if only_ref is not None:
        facts = [f for f in facts if only_ref in f.finding_refs]
        recs = [r for r in recs if only_ref in r.finding_refs]
    parts = [ev(out.summary.strip())] if only_ref is None else []
    if facts:
        parts.append(
            "\n".join(f"- {ev(f.statement)}{cites(f.finding_refs, f.evidence_refs)}" for f in facts)
        )
    want_recs = finding_field in (None, "remediation") and analysis_type in (
        AIAnalysisType.REMEDIATION, AIAnalysisType.PRIORITIZATION, AIAnalysisType.RETEST,
        AIAnalysisType.EXECUTIVE_SUMMARY, AIAnalysisType.ATTACK_PATH,
    )  # fmt: skip
    if recs and want_recs:
        parts.append(
            "Recommendations:\n"
            + "\n".join(f"- {ev(r.title)}: {ev(r.detail)}{cites(r.finding_refs, [])}" for r in recs)
        )
    if out.priorities and finding_field is None:
        ranked = sorted(out.priorities, key=lambda p: p.rank)
        parts.append(
            "Suggested order of work:\n"
            + "\n".join(f"- {p.rank}. {p.finding_ref}: {ev(p.reason)}" for p in ranked)
        )
    if out.hypotheses and finding_field is None:
        parts.append(
            "Hypotheses (not verified):\n"
            + "\n".join(
                f"- {ev(h.statement)} (confidence: {h.confidence.value})"
                f"{cites(h.finding_refs, h.evidence_refs)}"
                for h in out.hypotheses
            )
        )
    if out.missing_information and finding_field is None:
        parts.append(
            "Not covered by the recorded data:\n"
            + "\n".join(f"- {ev(m)}" for m in out.missing_information)
        )
    return "\n\n".join(p for p in parts if p.strip())


def section_with_ai(section: dict, text: str, analysis_id: uuid.UUID) -> dict:
    new = dict(section)
    new.update(
        body=text, source="ai", ai_analysis_id=str(analysis_id), ai_reviewed=False, enabled=True
    )
    return new


def as_uuid(value: Any) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(value)) if value else None
    except ValueError:
        return None
