"""The contextual risk model (pure functions, no database).

The model is deliberately plain so an analyst can check it with a pencil:

    contextual score (0–100) = sum of eight factor scores

| Factor | Max | Source |
|---|---|---|
| Technical severity | 40 | the **official** CVSS score ÷ 10 × 40 (else the band midpoint) |
| Asset criticality | 12 | the asset's recorded business criticality |
| Exposure | 10 | the asset's recorded exposure |
| Exploitability | 12 | analyst's exploit maturity (8) + evidence attached (2) + confirmed (2) |
| Authentication | 6 | the CVSS vector (privileges required) or the analyst's entry |
| Sensitive data | 6 | analyst-recorded data sensitivity |
| Business impact | 8 | analyst-recorded business impact |
| Attack path | 6 | the finding sits on a potential attack path, by the path's validation |

Rules that keep it honest:

* The official CVSS score and the severity are **inputs, never outputs**.
  Nothing here (or anywhere in the risk engine) writes to them.
* A factor with no recorded input adds **0** and is listed as "not recorded",
  so a score is never inflated by a guess. `recorded` of `total` says how much
  of the model had real input.
* VULNEX has no threat-intelligence feed: exploit maturity is what the analyst
  records, not a lookup, and the model never claims "known exploited".
* An attack-path factor is about a *potential* path, weighted by how far the
  path's weakest step has been validated.

`MODEL_VERSION` changes whenever a weight or rule changes, so a stored score
says which model produced it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from app.models.enums import (
    AuthRequirement,
    BusinessImpact,
    Criticality,
    DataSensitivity,
    ExploitMaturity,
    Exposure,
    FindingStatus,
    Severity,
    ValidationStatus,
)

MODEL_VERSION = "vulnex-risk-1"

# Findings in these states have no live risk to rank.
NOT_LIVE = (FindingStatus.FALSE_POSITIVE, FindingStatus.FIXED, FindingStatus.CLOSED)

SEVERITY_MIDPOINT = {
    Severity.CRITICAL: 9.5,
    Severity.HIGH: 8.0,
    Severity.MEDIUM: 5.5,
    Severity.LOW: 2.5,
    Severity.INFO: 0.5,
}
CRITICALITY = {
    Criticality.CRITICAL: 12,
    Criticality.HIGH: 9,
    Criticality.MEDIUM: 5,
    Criticality.LOW: 2,
}
EXPOSURE = {Exposure.INTERNET: 10, Exposure.PARTNER: 6, Exposure.INTERNAL: 2, Exposure.UNKNOWN: 0}
MATURITY = {
    ExploitMaturity.WEAPONISED: 8,
    ExploitMaturity.FUNCTIONAL: 6,
    ExploitMaturity.PROOF_OF_CONCEPT: 3,
    ExploitMaturity.NONE: 0,
}
AUTH = {AuthRequirement.NONE: 6, AuthRequirement.USER: 3, AuthRequirement.ADMIN: 0}
SENSITIVITY = {
    DataSensitivity.REGULATED: 6,
    DataSensitivity.CONFIDENTIAL: 4,
    DataSensitivity.INTERNAL: 2,
    DataSensitivity.NONE: 0,
}
IMPACT = {
    BusinessImpact.CRITICAL: 8,
    BusinessImpact.HIGH: 6,
    BusinessImpact.MEDIUM: 3,
    BusinessImpact.LOW: 1,
}
PATH_POINTS = {
    ValidationStatus.EVIDENCE_CONFIRMED: 6,
    ValidationStatus.ANALYST_VALIDATED: 5,
    ValidationStatus.UNVERIFIED: 2,
    ValidationStatus.AI_SUGGESTED: 2,
}
# How much a path's risk counts, by how far its weakest step is validated.
PATH_WEIGHT = {
    ValidationStatus.EVIDENCE_CONFIRMED: 1.0,
    ValidationStatus.ANALYST_VALIDATED: 0.9,
    ValidationStatus.UNVERIFIED: 0.6,
    ValidationStatus.AI_SUGGESTED: 0.5,
}
MAX_POINTS = {
    "severity": 40,
    "criticality": 12,
    "exposure": 10,
    "exploitability": 12,
    "authentication": 6,
    "sensitive_data": 6,
    "business_impact": 8,
    "attack_path": 6,
}
assert sum(MAX_POINTS.values()) == 100

LABELS = {
    "severity": "Technical severity",
    "criticality": "Asset criticality",
    "exposure": "Exposure",
    "exploitability": "Exploitability",
    "authentication": "Authentication required",
    "sensitive_data": "Sensitive data",
    "business_impact": "Business impact",
    "attack_path": "Potential attack path",
}

# Business priority bands (a position in the work queue, not a severity).
BANDS: tuple[tuple[float, str, str], ...] = (
    (75.0, "P1", "Immediate"),
    (55.0, "P2", "High"),
    (35.0, "P3", "Medium"),
    (0.0, "P4", "Low"),
)

_PR_V3 = re.compile(r"/PR:([NLH])(?:/|$)")
_AU_V2 = re.compile(r"(?:^|/)Au:([NSM])(?:/|$)")


@dataclass(frozen=True)
class RiskInput:
    status: FindingStatus
    severity: Severity
    cvss_version: str | None = None
    cvss_score: float | None = None
    cvss_vector: str | None = None
    has_asset: bool = False
    criticality: Criticality | None = None
    exposure: Exposure | None = None
    evidence_count: int = 0
    exploit_maturity: ExploitMaturity | None = None
    data_sensitivity: DataSensitivity | None = None
    business_impact: BusinessImpact | None = None
    authentication: AuthRequirement | None = None  # the analyst's entry
    path_status: ValidationStatus | None = None  # strongest path through the finding
    on_paths: int = 0
    in_graph: bool = False  # the finding has a node in the attack graph


@dataclass(frozen=True, slots=True)
class Factor:
    key: str
    label: str
    points: float
    max_points: int
    recorded: bool
    source: (
        str  # official_cvss | severity | asset | analyst | cvss_vector | evidence | graph | none
    )
    detail: str


@dataclass(frozen=True, slots=True)
class Band:
    code: str
    label: str


@dataclass(slots=True)
class RiskResult:
    live: bool
    score: float | None
    band: Band | None
    factors: list[Factor] = field(default_factory=list)
    recorded: int = 0
    total: int = len(MAX_POINTS)
    model_version: str = MODEL_VERSION
    note: str | None = None
    missing: tuple[str, ...] = ()  # factor keys without a recorded input


_BAND_OBJECTS = {code: Band(code, label) for _, code, label in BANDS}


def band_for(score: float) -> Band:
    for floor, code, _ in BANDS:
        if score >= floor:
            return _BAND_OBJECTS[code]  # shared: results are cached in bulk
    return _BAND_OBJECTS["P4"]  # pragma: no cover - the last floor is 0


def authentication_from_vector(version: str | None, vector: str | None) -> AuthRequirement | None:
    """What the CVSS vector says about the login needed (v3.x and v4.0 'privileges
    required'; v2 'authentication'); None when it doesn't say."""
    if not vector:
        return None
    m = _PR_V3.search(vector)
    if m:
        return {"N": AuthRequirement.NONE, "L": AuthRequirement.USER, "H": AuthRequirement.ADMIN}[
            m.group(1)
        ]
    m = _AU_V2.search(vector)
    if m:
        return {"N": AuthRequirement.NONE, "S": AuthRequirement.USER, "M": AuthRequirement.ADMIN}[
            m.group(1)
        ]
    return None


def _round(x: float) -> float:
    return round(x + 1e-9, 1)


def score(r: RiskInput) -> RiskResult:
    if r.status in NOT_LIVE:
        return RiskResult(
            live=False,
            score=None,
            band=None,
            note=f"Not scored: the finding is {r.status.value.replace('_', ' ')}.",
        )
    factors: list[Factor] = []

    def add(key: str, points: float, recorded: bool, source: str, detail: str) -> None:
        factors.append(
            Factor(key, LABELS[key], _round(points), MAX_POINTS[key], recorded, source, detail)
        )

    # 1. Technical severity: the official CVSS score, or the severity band.
    if r.cvss_score is not None:
        version = f" {r.cvss_version}" if r.cvss_version else ""
        add(
            "severity",
            r.cvss_score / 10 * 40,
            True,
            "official_cvss",
            f"Official CVSS{version} score {r.cvss_score:g}, as recorded (never changed here)",
        )
    else:
        mid = SEVERITY_MIDPOINT[r.severity]
        add(
            "severity",
            mid / 10 * 40,
            True,
            "severity",
            f"No CVSS score recorded: the midpoint of the {r.severity.value} band ({mid:g})",
        )
    # 2. Asset criticality.
    if r.has_asset and r.criticality is not None:
        add(
            "criticality",
            CRITICALITY[r.criticality],
            True,
            "asset",
            f"The asset's business criticality is {r.criticality.value}",
        )
    else:
        add("criticality", 0, False, "none", "No asset is linked to this finding")
    # 3. Exposure.
    if r.has_asset and r.exposure not in (None, Exposure.UNKNOWN):
        add(
            "exposure",
            EXPOSURE[r.exposure],
            True,
            "asset",
            f"The asset is exposed: {r.exposure.value}",
        )
    else:
        add("exposure", 0, False, "none", "The asset's exposure is not recorded")
    # 4. Exploitability: analyst's maturity + evidence + confirmation. The factor
    # counts as recorded only with the maturity: evidence and confirmation add
    # points, but without the maturity up to 8 points are still unknown.
    parts = []
    pts = 0
    if r.exploit_maturity is not None:
        pts += MATURITY[r.exploit_maturity]
        parts.append(f"exploit maturity {r.exploit_maturity.value.replace('_', ' ')} (analyst)")
    else:
        parts.append("exploit maturity not recorded")
    if r.evidence_count > 0:
        pts += 2
        parts.append(f"{r.evidence_count} evidence item(s) attached")
    if r.status == FindingStatus.CONFIRMED:
        pts += 2
        parts.append("confirmed by an analyst")
    source = "analyst" if r.exploit_maturity is not None else "evidence" if pts else "none"
    detail = "; ".join(parts)
    add("exploitability", pts, r.exploit_maturity is not None, source,
        detail[:1].upper() + detail[1:])  # fmt: skip
    # 5. Authentication.
    auth = r.authentication
    auth_src = "analyst"
    if auth is None:
        auth = authentication_from_vector(r.cvss_version, r.cvss_vector)
        auth_src = "cvss_vector"
    if auth is not None:
        origin = "analyst entry" if auth_src == "analyst" else "from the CVSS vector"
        add(
            "authentication", AUTH[auth], True, auth_src, f"Login required: {auth.value} ({origin})"
        )
    else:
        add("authentication", 0, False, "none", "Login requirement not recorded; no CVSS vector")
    # 6. Sensitive data.
    if r.data_sensitivity is not None:
        add(
            "sensitive_data",
            SENSITIVITY[r.data_sensitivity],
            True,
            "analyst",
            f"Data at stake: {r.data_sensitivity.value} (analyst)",
        )
    else:
        add("sensitive_data", 0, False, "none", "Data sensitivity not recorded")
    # 7. Business impact.
    if r.business_impact is not None:
        add(
            "business_impact",
            IMPACT[r.business_impact],
            True,
            "analyst",
            f"Business impact: {r.business_impact.value} (analyst)",
        )
    else:
        add("business_impact", 0, False, "none", "Business impact not recorded")
    # 8. Attack path (potential).
    if r.path_status is not None:
        strongest = r.path_status.value.replace("_", " ")
        add(
            "attack_path",
            PATH_POINTS[r.path_status],
            True,
            "graph",
            f"On {r.on_paths} potential attack path(s); the strongest is {strongest} "
            "(a potential path, not an exploit)",
        )
    elif r.in_graph:
        add("attack_path", 0, True, "graph",
            "In the attack graph, but on no potential attack path")  # fmt: skip
    else:
        add("attack_path", 0, False, "none", "Not in the attack graph")

    total = min(100.0, _round(sum(f.points for f in factors)))
    missing = tuple(f.key for f in factors if not f.recorded)
    note = (
        "Inputs that aren't recorded add nothing, so this score is a floor, not an estimate."
        if missing
        else None
    )
    return RiskResult(
        live=True,
        score=total,
        band=band_for(total),
        factors=factors,
        recorded=len(factors) - len(missing),
        note=note,
        missing=missing,
    )


def path_risk(finding_scores: list[float], status: ValidationStatus) -> tuple[float, Band] | None:
    """Risk of a potential path: its worst finding's contextual score, weighted by
    how far the path's weakest step is validated. None when no finding on it is scored."""
    if not finding_scores:
        return None
    value = _round(max(finding_scores) * PATH_WEIGHT[status])
    return value, band_for(value)
