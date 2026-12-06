"""Checks every AI answer before VULNEX stores or shows it as an analysis.

An answer is **rejected** (stored only as a rejected attempt, with the
reasons) when it:

* doesn't fit the schema (`schemas.ai.AnalysisOutput`), e.g. a fact without
  a citation or a relationship from a finding to itself;
* cites a finding (VX-…) or evidence (EV-…) reference that wasn't in the
  context it was given;
* lacks a section its analysis type needs (remediation without
  recommendations, prioritization without priorities);
* contains an HTTP request line or status line that is not in the evidence
  it was given — the model must not invent traffic;
* claims that something was exploited, or that the model tested or verified
  something, unless the sentence negates it ("no evidence it was exploited").

Accepted answers are masked like evidence (credential-like values replaced),
so an echoed secret is never stored in an analysis.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError

from app.models.enums import AIAnalysisType
from app.schemas.ai import AnalysisOutput
from app.services.ai.context import Context
from app.services.ai.prompts import SPECS
from app.services.vulniq.redact import redact

_HTTP_LINE = re.compile(
    r"\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+\S{1,2048}\s+HTTP/\d(?:\.\d)?\b"
    r"|\bHTTP/\d(?:\.\d)?\s+[1-5]\d\d\b"
)
_CLAIMS = re.compile(
    r"(?i)\b(?:"
    r"(?:was|were|has\s+been|have\s+been|had\s+been|got|is|are|being)\s+(?:successfully\s+)?exploited"
    r"|successfully\s+(?:exploited|compromised|breached|accessed|bypassed|exfiltrated|dumped"
    r"|escalated|executed|injected|attacked)"
    r"|exploitation\s+(?:was|has\s+been|is|had\s+been)\s+(?:confirmed|successful|demonstrated"
    r"|achieved|verified)"
    r"|confirmed\s+(?:exploitation|compromise|breach|exploitable)"
    r"|(?:I|we)\s+(?:have\s+|had\s+)?(?:tested|exploited|verified|confirmed|sent|ran|executed"
    r"|scanned|accessed|reproduced|attacked|probed|injected|tried)"
    r")\b"
)
_NEGATION = re.compile(
    r"(?i)\b(?:no|not|never|without|cannot|can't|isn't|wasn't|weren't|hasn't|haven't|"
    r"unless|if|whether|nothing|neither|nor|unconfirmed|unverified|unknown)\b|n't\b"
)
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_WS = re.compile(r"\s+")


@dataclass
class Checked:
    output: AnalysisOutput | None
    problems: list[str] = field(default_factory=list)
    masked: bool = False


def _strings(node: Any):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for v in node.values():
            yield from _strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from _strings(v)


def _schema_problems(exc: ValidationError) -> list[str]:
    out = []
    for err in exc.errors()[:8]:
        loc = ".".join(str(x) for x in err.get("loc", ()))
        out.append(f"Schema: {loc or 'answer'}: {err.get('msg', 'invalid')}.")
    if exc.error_count() > 8:
        out.append(f"Schema: {exc.error_count() - 8} more problem(s).")
    return out


def _citation_problems(out: AnalysisOutput, ctx: Context) -> list[str]:
    finding_refs: set[str] = set()
    evidence_refs: set[str] = set()
    for item in [*out.facts, *out.hypotheses]:
        finding_refs.update(item.finding_refs)
        evidence_refs.update(item.evidence_refs)
    for r in out.recommendations:
        finding_refs.update(r.finding_refs)
    for rel in out.relationships:
        finding_refs.update((rel.source_ref, rel.target_ref))
        evidence_refs.update(rel.evidence_refs)
    finding_refs.update(p.finding_ref for p in out.priorities)
    problems = []
    unknown_f = sorted(finding_refs - set(ctx.findings))
    unknown_e = sorted(evidence_refs - set(ctx.evidence))
    if unknown_f:
        problems.append(
            "Cited finding reference(s) that were not in the data supplied: "
            + ", ".join(unknown_f[:10])
            + "."
        )
    if unknown_e:
        problems.append(
            "Cited evidence reference(s) that were not in the data supplied: "
            + ", ".join(unknown_e[:10])
            + "."
        )
    ranked = [p.finding_ref for p in out.priorities]
    if len(ranked) != len(set(ranked)):
        problems.append("Ranked a finding more than once.")
    return problems


def _fabricated_http(texts: list[str], evidence: str) -> list[str]:
    known = _WS.sub(" ", evidence)
    problems = []
    for text in texts:
        for m in _HTTP_LINE.finditer(text):
            line = _WS.sub(" ", m.group(0))
            if line not in known:
                problems.append(
                    "Contains an HTTP request or response line that is not in the supplied "
                    f"evidence (“{line[:120]}”). The AI must not invent traffic."
                )
                return problems
    return problems


def _exploitation_claims(texts: list[str]) -> list[str]:
    for text in texts:
        for m in _CLAIMS.finditer(text):
            before = text[max(0, m.start() - 60) : m.start()]
            # Look back within the same clause only: "there is no WAF, so the
            # server was exploited" is not negated by the "no".
            before = re.split(r"[.!?;:,\n]", before)[-1]
            if _NEGATION.search(before):
                continue
            snippet = text[max(0, m.start() - 40) : m.end() + 40].strip()
            return [
                "Claims exploitation or testing that VULNEX cannot verify "
                f"(“…{snippet[:160]}…”). The AI may only describe potential impact."
            ]
    return []


def _clean(node: Any) -> tuple[Any, bool]:
    """Strip control characters and mask credential-like values in every string."""
    if isinstance(node, str):
        s = _CONTROL.sub("", node)
        masked, changed = redact(s, prose=True)
        return masked, changed
    if isinstance(node, dict):
        changed = False
        out = {}
        for k, v in node.items():
            out[k], c = _clean(v)
            changed = changed or c
        return out, changed
    if isinstance(node, list):
        changed = False
        items = []
        for v in node:
            nv, c = _clean(v)
            items.append(nv)
            changed = changed or c
        return items, changed
    return node, False


def _safe(problems: list[str]) -> list[str]:
    """Reasons quote the answer; mask anything credential-like in them."""
    return [redact(p, prose=True)[0] for p in problems]


def check(data: dict[str, Any], ctx: Context, kind: AIAnalysisType) -> Checked:
    try:
        out = AnalysisOutput.model_validate(data)
    except ValidationError as exc:
        return Checked(None, _safe(_schema_problems(exc)))
    problems = _citation_problems(out, ctx)
    for section in SPECS[kind].sections:
        if not getattr(out, section):
            problems.append(f"The answer has no {section.replace('_', ' ')}.")
    texts = list(_strings(out.model_dump(mode="json")))
    problems += _fabricated_http(texts, ctx.evidence_text)
    problems += _exploitation_claims(texts)
    if problems:
        return Checked(None, _safe(problems))
    cleaned, masked = _clean(out.model_dump(mode="json"))
    try:
        return Checked(AnalysisOutput.model_validate(cleaned), [], masked)
    except ValidationError:  # masking pushed a value past its length limit
        return Checked(
            None, ["The answer could not be stored after masking credential-like values."]
        )
