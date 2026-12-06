"""CVSS vector validation and base-score calculation.

* CVSS v3.0 / v3.1 vectors are parsed, validated and their **base score
  computed** exactly as the FIRST specifications define it (v3.1 uses the
  float-safe Roundup from Appendix A; v3.0 the original ceiling).
* CVSS v4.0 and v2 vectors are validated metric by metric against their
  specifications (every base metric present, known metrics and values only, no
  repeats) and stored in canonical order; their scores must be supplied (we do
  not compute them).
* Bare `3.1/AV:…` vectors (as emitted by Nuclei) are accepted and stored in
  canonical `CVSS:3.1/…` form. The parsing approach is ported from Kompromap.

The official score is whatever the analyst or scanner recorded; this module
only checks consistency. Contextual risk is a separate number (Phase 8).
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

from app.models.enums import Severity

V3_BASE_ORDER = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
V3_VALUES: dict[str, dict[str, float]] = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "S": {"U": 0.0, "C": 0.0},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
# Temporal/environmental metrics may appear in a vector; they don't change the
# base score, but they must be well-formed.
V3_OPTIONAL = {
    "E": "XUPFH",
    "RL": "XOTWU",
    "RC": "XURC",
    "CR": "XLMH",
    "IR": "XLMH",
    "AR": "XLMH",
    "MAV": "XNALP",
    "MAC": "XLH",
    "MPR": "XNLH",
    "MUI": "XNR",
    "MS": "XUC",
    "MC": "XNLH",
    "MI": "XNLH",
    "MA": "XNLH",
}

# CVSS v4.0 (FIRST specification, section 7): metric → allowed values, in the
# specification's order. Base metrics are mandatory; the rest are optional.
V4_BASE = ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")
_HLN = ("H", "L", "N")
V4_METRICS: dict[str, tuple[str, ...]] = {
    "AV": ("N", "A", "L", "P"),
    "AC": ("L", "H"),
    "AT": ("N", "P"),
    "PR": ("N", "L", "H"),
    "UI": ("N", "P", "A"),
    "VC": _HLN,
    "VI": _HLN,
    "VA": _HLN,
    "SC": _HLN,
    "SI": _HLN,
    "SA": _HLN,
    "E": ("X", "A", "P", "U"),
    "CR": ("X", "H", "M", "L"),
    "IR": ("X", "H", "M", "L"),
    "AR": ("X", "H", "M", "L"),
    "MAV": ("X", "N", "A", "L", "P"),
    "MAC": ("X", "L", "H"),
    "MAT": ("X", "N", "P"),
    "MPR": ("X", "N", "L", "H"),
    "MUI": ("X", "N", "P", "A"),
    "MVC": ("X", *_HLN),
    "MVI": ("X", *_HLN),
    "MVA": ("X", *_HLN),
    "MSC": ("X", *_HLN),
    "MSI": ("X", "S", *_HLN),
    "MSA": ("X", "S", *_HLN),
    "S": ("X", "N", "P"),
    "AU": ("X", "N", "Y"),
    "R": ("X", "A", "U", "I"),
    "V": ("X", "D", "C"),
    "RE": ("X", "L", "M", "H"),
    "U": ("X", "Clear", "Green", "Amber", "Red"),
}
# CVSS v2 (FIRST v2 guide, section 2): base, temporal and environmental metrics.
V2_BASE = ("AV", "AC", "Au", "C", "I", "A")
V2_METRICS: dict[str, tuple[str, ...]] = {
    "AV": ("L", "A", "N"),
    "AC": ("H", "M", "L"),
    "Au": ("M", "S", "N"),
    "C": ("N", "P", "C"),
    "I": ("N", "P", "C"),
    "A": ("N", "P", "C"),
    "E": ("U", "POC", "F", "H", "ND"),
    "RL": ("OF", "TF", "W", "U", "ND"),
    "RC": ("UC", "UR", "C", "ND"),
    "CDP": ("N", "L", "LM", "MH", "H", "ND"),
    "TD": ("N", "L", "M", "H", "ND"),
    "CR": ("L", "M", "H", "ND"),
    "IR": ("L", "M", "H", "ND"),
    "AR": ("L", "M", "H", "ND"),
}

_V3_RE = re.compile(r"^(?:CVSS:)?(3\.[01])/(.+)$", re.IGNORECASE)
_V4_RE = re.compile(r"^CVSS:4\.0/(.+)$", re.IGNORECASE)
_V2_RE = re.compile(r"^(?:CVSS:2\.0/)?\(?(AV:.+?)\)?$", re.IGNORECASE)


class CvssError(ValueError):
    pass


@dataclass(frozen=True)
class ParsedVector:
    version: str  # "2.0" | "3.0" | "3.1" | "4.0"
    canonical: str
    base_score: float | None  # computed for 3.x only


def _roundup_31(x: float) -> float:
    i = round(x * 100_000)
    if i % 10_000 == 0:
        return i / 100_000.0
    return (math.floor(i / 10_000) + 1) / 10.0


def _roundup_30(x: float) -> float:
    return math.ceil(x * 10) / 10.0


def _v3(version: str, body: str) -> ParsedVector:
    metrics: dict[str, str] = {}
    for part in body.split("/"):
        if ":" not in part:
            raise CvssError(f"Malformed metric '{part}'.")
        k, v = (s.strip().upper() for s in part.split(":", 1))
        if k in metrics:
            raise CvssError(f"Metric {k} appears more than once.")
        if k == "PR":
            if v not in PR_UNCHANGED:
                raise CvssError("Invalid value for PR.")
        elif k in V3_VALUES:
            if v not in V3_VALUES[k]:
                raise CvssError(f"Invalid value for {k}.")
        elif k in V3_OPTIONAL:
            if v not in V3_OPTIONAL[k]:
                raise CvssError(f"Invalid value for {k}.")
        else:
            raise CvssError(f"Unknown metric '{k}'.")
        metrics[k] = v
    missing = [k for k in V3_BASE_ORDER if k not in metrics]
    if missing:
        raise CvssError(f"Missing base metrics: {', '.join(missing)}.")

    changed = metrics["S"] == "C"
    iss = 1 - (
        (1 - V3_VALUES["C"][metrics["C"]])
        * (1 - V3_VALUES["I"][metrics["I"]])
        * (1 - V3_VALUES["A"][metrics["A"]])
    )
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    pr = (PR_CHANGED if changed else PR_UNCHANGED)[metrics["PR"]]
    exploitability = (
        8.22
        * V3_VALUES["AV"][metrics["AV"]]
        * V3_VALUES["AC"][metrics["AC"]]
        * pr
        * V3_VALUES["UI"][metrics["UI"]]
    )
    roundup = _roundup_31 if version == "3.1" else _roundup_30
    if impact <= 0:
        score = 0.0
    elif changed:
        score = roundup(min(1.08 * (impact + exploitability), 10))
    else:
        score = roundup(min(impact + exploitability, 10))

    extras = [k for k in metrics if k not in V3_BASE_ORDER]
    canonical = f"CVSS:{version}/" + "/".join(
        f"{k}:{metrics[k]}" for k in (*V3_BASE_ORDER, *extras)
    )
    return ParsedVector(version=version, canonical=canonical, base_score=score)


def parse_vector(vector: str) -> ParsedVector:
    """Validate a vector; compute the base score for v3.x. Raises CvssError."""
    v = vector.strip()
    if not v or len(v) > 256:
        raise CvssError("Vector is empty or too long.")
    m = _V3_RE.match(v)
    if m:
        return _v3(m.group(1), m.group(2))
    m = _V4_RE.match(v)
    if m:
        body = _tabled("4.0", m.group(1), V4_METRICS, V4_BASE)
        return ParsedVector(version="4.0", canonical=f"CVSS:4.0/{body}", base_score=None)
    m = _V2_RE.match(v)
    if m and "AU:" in m.group(1).upper():
        body = _tabled("2.0", m.group(1), V2_METRICS, V2_BASE)
        return ParsedVector(version="2.0", canonical=body, base_score=None)
    if m:  # looks like a vector without "Au": almost always a v3 vector missing its prefix
        raise CvssError("Not a recognised vector. CVSS v3 vectors start with CVSS:3.1/.")
    raise CvssError("Not a recognised CVSS v2, v3.0, v3.1 or v4.0 vector.")


def _tabled(
    version: str, body: str, table: dict[str, tuple[str, ...]], base: tuple[str, ...]
) -> str:
    """Validate a v2/v4 vector body against its metric table; return it canonicalised.

    Metric names and values are matched case-insensitively and written back in
    the specification's spelling and order.
    """
    names = {k.upper(): k for k in table}
    seen: dict[str, str] = {}
    for part in body.split("/"):
        if ":" not in part:
            raise CvssError(f"Malformed metric '{part}'.")
        raw_k, raw_v = (x.strip() for x in part.split(":", 1))
        key = names.get(raw_k.upper())
        if key is None:
            raise CvssError(f"Unknown CVSS {version} metric '{raw_k}'.")
        if key in seen:
            raise CvssError(f"Metric {key} appears more than once.")
        value = next((a for a in table[key] if a.upper() == raw_v.upper()), None)
        if value is None:
            raise CvssError(f"Invalid value for {key}.")
        seen[key] = value
    missing = [k for k in base if k not in seen]
    if missing:
        raise CvssError(f"Missing base metrics: {', '.join(missing)}.")
    return "/".join(f"{k}:{seen[k]}" for k in table if k in seen)


def severity_for_score(score: float, version: str | None = "3.1") -> Severity:
    """Qualitative severity band (CVSS v3/v4 ratings; v2 uses its own bands)."""
    if version == "2.0":
        return Severity.HIGH if score >= 7 else Severity.MEDIUM if score >= 4 else Severity.LOW
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score >= 0.1:
        return Severity.LOW
    return Severity.INFO
