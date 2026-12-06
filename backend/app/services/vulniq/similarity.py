"""How alike two findings are, explained point by point (pure functions, no DB).

Duplicates are judged on meaningful attributes, never on the title alone:

* **Location must agree.** Findings on different assets (and different hosts)
  are never duplicates. A different endpoint or a different parameter keeps
  a pair below the suggestion threshold whatever else agrees: the same
  weakness in two places is two findings.
* **The weakness must agree.** Same CWE, a closely related CWE, the same
  category, or (only when neither has a CWE that disagrees) strongly similar
  titles. Titles add points but cannot carry a match on their own, because a
  match also needs the location points.

Each rule that fires is returned as a reason with its points, so the UI can
show exactly why a pair was suggested. Exact fingerprint equality (same
asset, endpoint, method, parameter and weakness) is a certain match.
"""

from __future__ import annotations

import heapq
import itertools
import re
import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit

SUGGEST_AT = 60  # minimum score for a suggestion
STRONG_AT = 85  # "strong" suggestions

# Points per rule (also documented in docs/ARCHITECTURE.md, A27).
P_SAME_ASSET = 15
P_SAME_HOST = 8
P_SAME_CWE = 35
P_RELATED_CWE = 25
P_SAME_CATEGORY = 20
P_DIFFERENT_CWE = -15
P_TITLE_MAX = 25
P_SAME_ENDPOINT = 15
P_DIFFERENT_ENDPOINT = -40
P_SAME_PARAMETER = 10
P_DIFFERENT_PARAMETER = -40
P_SAME_METHOD = 3
P_DIFFERENT_METHOD = -10

TITLE_ONLY_MIN = 0.5  # title overlap needed when no CWE/category agrees
TITLE_COUNTS_FROM = 0.3
DIFFERENT_CWE_TITLE_MIN = 0.8

# Weakness families: CWEs scanners use interchangeably for one issue.
CWE_FAMILIES: dict[str, tuple[str, ...]] = {
    "cross-site scripting": ("79", "80", "83", "84", "85", "86", "87"),
    "SQL/NoSQL injection": ("89", "564", "943"),
    "command injection": ("77", "78", "88"),
    "code or template injection": ("94", "95", "96", "1336"),
    "path traversal": ("22", "23", "35", "36", "73"),
    "XML external entities": ("611", "776", "827"),
    "information exposure": ("200", "209", "215", "497", "538", "548"),
    "authentication": ("287", "306", "307", "1390"),
    "access control": ("284", "285", "639", "862", "863"),
    "transport or crypto weakness": ("311", "319", "326", "327", "523"),
    "cookie attributes": ("565", "614", "1004", "1275"),
    "security headers / framing": ("16", "693", "1021"),
}
_FAMILY_OF = {f"CWE-{n}": name for name, nums in CWE_FAMILIES.items() for n in nums}

_STOPWORDS = frozenset(
    """a an and are as at be by for from has have in into is it its of on or the this
    to via was were with without detected detection found identified issue issues
    possible potential possibly vulnerability vulnerabilities vulnerable reported
    may might could not no""".split()
)
_EXPAND = {
    "xss": ("cross", "site", "scripting"),
    "sqli": ("sql", "injection"),
    "csrf": ("cross", "site", "request", "forgery"),
    "xsrf": ("cross", "site", "request", "forgery"),
    "ssrf": ("server", "side", "request", "forgery"),
    "rce": ("remote", "code", "execution"),
    "lfi": ("local", "file", "inclusion"),
    "rfi": ("remote", "file", "inclusion"),
    "idor": ("insecure", "direct", "object", "reference"),
    "xxe": ("xml", "external", "entity"),
    "hsts": ("strict", "transport", "security"),
    "csp": ("content", "security", "policy"),
    "tls": ("ssl",),
    "dos": ("denial", "service"),
}
_WORD = re.compile(r"[a-z0-9]+")
_ID_SEGMENT = re.compile(
    r"\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}"
)
_TEMPLATE_SEGMENT = re.compile(r"\{[^}]*\}|:[a-z_][\w-]*|<[^>]*>")
_PORT_ENDPOINT = re.compile(r"\d{1,5}/(tcp|udp|sctp)")


# ------------------------------------------------------------ normalisation
def cwe_family(cwe: str | None) -> str | None:
    return _FAMILY_OF.get(cwe or "")


def title_tokens(title: str) -> frozenset[str]:
    """Significant words of a title, with common abbreviations expanded."""
    out: set[str] = set()
    for w in _WORD.findall(title.lower()):
        if w in _EXPAND:
            out.update(_EXPAND[w])
            continue
        if w in _STOPWORDS or (len(w) < 2 and not w.isdigit()):
            continue
        if len(w) > 4 and w.endswith("s") and not w.endswith("ss"):
            w = w[:-1]  # headers → header, cookies → cookie
        out.add(w)
    return frozenset(out)


def overlap(a: frozenset[str], b: frozenset[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def match_path(endpoint: str | None) -> str | None:
    """Endpoint identity for comparing findings on one asset: the path only,
    lowercase, without query or trailing slash, with IDs and route templates
    (/users/42, /users/{id}, /users/:id) folded into one placeholder."""
    if not endpoint or not endpoint.strip():
        return None
    e = endpoint.strip()
    if "://" in e:
        e = urlsplit(e).path or "/"
    e = e.split("?", 1)[0].split("#", 1)[0]
    if _PORT_ENDPOINT.fullmatch(e.lower()):
        return e.lower()
    segments = []
    for raw in e.split("/"):
        if not raw:
            continue
        seg = unquote(raw).lower()
        if _ID_SEGMENT.fullmatch(seg) or _TEMPLATE_SEGMENT.fullmatch(seg):
            seg = "{}"
        segments.append(seg)
    return "/" + "/".join(segments)


def category_key(category: str | None) -> str | None:
    if not category:
        return None
    key = " ".join(_WORD.findall(category.lower()))
    return key or None


def host_identity(
    asset_type: str | None, name: str | None, url: str | None, ip: str | None
) -> str | None:
    """The host an asset lives on, so a web application and the host record
    for the same machine can be recognised as one place."""
    host = None
    if url:
        try:
            host = urlsplit(url).hostname
        except ValueError:
            host = None
    if not host and asset_type in ("domain", "subdomain", "host") and name:
        host = name
    if not host and ip:
        host = ip
    return host.strip().lower().rstrip(".") if host else None


# ------------------------------------------------------------------- facts
@dataclass(frozen=True)
class FindingFacts:
    id: uuid.UUID
    ref: str
    title: str
    category: str | None = None
    cwe: str | None = None
    asset_id: uuid.UUID | None = None
    host: str | None = None
    endpoint: str | None = None
    method: str | None = None
    parameter: str | None = None
    fingerprint: str | None = None
    tokens: frozenset[str] = field(default=frozenset(), compare=False)
    path: str | None = field(default=None, compare=False)
    cat: str | None = field(default=None, compare=False)

    @classmethod
    def build(cls, **kw) -> FindingFacts:
        f = cls(**kw)
        object.__setattr__(f, "tokens", title_tokens(f.title))
        object.__setattr__(f, "path", match_path(f.endpoint))
        object.__setattr__(f, "cat", category_key(f.category))
        return f

    def place(self) -> str:
        """Blocking key: findings in different places are never compared."""
        if self.host:
            return f"host:{self.host}"
        if self.asset_id:
            return f"asset:{self.asset_id}"
        return "none"

    def class_keys(self) -> Iterable[str]:
        if self.cwe:
            yield f"cwe:{self.cwe}"
            fam = cwe_family(self.cwe)
            if fam:
                yield f"fam:{fam}"
        if self.cat:
            yield f"cat:{self.cat}"
        for t in self.tokens:
            yield f"tok:{t}"


@dataclass(frozen=True)
class Reason:
    code: str
    label: str
    points: int


@dataclass
class PairScore:
    score: int
    reasons: list[Reason]

    @property
    def strength(self) -> str:
        return "strong" if self.score >= STRONG_AT else "likely"


def score_pair(a: FindingFacts, b: FindingFacts) -> PairScore | None:
    """Score two findings of one assessment, or None when they can't be the
    same issue (different place, or a different weakness)."""
    if a.fingerprint and a.fingerprint == b.fingerprint:
        return PairScore(
            100,
            [
                Reason(
                    "fingerprint",
                    "Identical fingerprint: same asset, endpoint, method, parameter and weakness",
                    100,
                )
            ],
        )
    reasons: list[Reason] = []

    # Place.
    if a.asset_id and a.asset_id == b.asset_id:
        reasons.append(Reason("same_asset", "Same asset", P_SAME_ASSET))
    elif a.host and a.host == b.host:
        reasons.append(
            Reason("same_host", f"Same host ({a.host}), recorded as different assets", P_SAME_HOST)
        )
    elif a.asset_id or b.asset_id or a.host or b.host:
        return None

    # Weakness.
    sim = overlap(a.tokens, b.tokens)
    weakness_agrees = False
    if a.cwe and b.cwe:
        if a.cwe == b.cwe:
            reasons.append(Reason("same_cwe", f"Same weakness ({a.cwe})", P_SAME_CWE))
            weakness_agrees = True
        elif cwe_family(a.cwe) and cwe_family(a.cwe) == cwe_family(b.cwe):
            reasons.append(
                Reason(
                    "related_cwe",
                    f"Related weaknesses ({a.cwe} and {b.cwe}: {cwe_family(a.cwe)})",
                    P_RELATED_CWE,
                )
            )
            weakness_agrees = True
        else:
            if sim < DIFFERENT_CWE_TITLE_MIN:
                return None
            reasons.append(
                Reason(
                    "different_cwe", f"Different weaknesses ({a.cwe} and {b.cwe})", P_DIFFERENT_CWE
                )
            )
    if not weakness_agrees and a.cat and a.cat == b.cat:
        reasons.append(Reason("same_category", f"Same category ({a.category})", P_SAME_CATEGORY))
        weakness_agrees = True
    if not weakness_agrees and sim < TITLE_ONLY_MIN:
        return None
    if sim >= TITLE_COUNTS_FROM:
        reasons.append(
            Reason(
                "similar_title",
                f"Similar titles ({round(sim * 100)}% of significant words shared)",
                round(P_TITLE_MAX * sim),
            )
        )

    # Exact location on the asset.
    if a.path and b.path:
        if a.path == b.path:
            reasons.append(
                Reason("same_endpoint", f"Same endpoint ({a.endpoint})", P_SAME_ENDPOINT)
            )
        else:
            reasons.append(
                Reason(
                    "different_endpoint",
                    f"Different endpoints ({a.endpoint} and {b.endpoint})",
                    P_DIFFERENT_ENDPOINT,
                )
            )
    pa, pb = (a.parameter or "").strip().lower(), (b.parameter or "").strip().lower()
    if pa and pb:
        if pa == pb:
            reasons.append(
                Reason("same_parameter", f"Same parameter ({a.parameter})", P_SAME_PARAMETER)
            )
        else:
            reasons.append(
                Reason(
                    "different_parameter",
                    f"Different parameters ({a.parameter} and {b.parameter})",
                    P_DIFFERENT_PARAMETER,
                )
            )
    ma, mb = (a.method or "").upper(), (b.method or "").upper()
    if ma and mb:
        if ma == mb:
            reasons.append(Reason("same_method", f"Same HTTP method ({ma})", P_SAME_METHOD))
        else:
            reasons.append(
                Reason(
                    "different_method",
                    f"Different HTTP methods ({ma} and {mb})",
                    P_DIFFERENT_METHOD,
                )
            )
    total = max(0, min(100, sum(r.points for r in reasons)))
    return PairScore(total, reasons)


# --------------------------------------------------------------- candidates
def ref_num(ref: str) -> int:
    """VX-0042 → 42 (0 when the ID has another shape)."""
    try:
        return int(ref.split("-", 1)[1])
    except (IndexError, ValueError):
        return 0


@dataclass
class CandidateResult:
    pairs: list[tuple[FindingFacts, FindingFacts, PairScore]]  # best first
    compared: int
    capped: bool  # the comparison budget ran out before every pair was scored
    total: int = 0  # pairs at or above min_score (also those not kept)
    strong: int = 0


def _rank(a: FindingFacts, b: FindingFacts, s: PairScore) -> tuple[int, int, int]:
    """Higher is listed first: score, then the lower finding IDs."""
    ra, rb = ref_num(a.ref), ref_num(b.ref)
    return (s.score, -min(ra, rb), -max(ra, rb))


# The best score a pair can reach when its endpoints or parameters differ.
# Below the suggestion threshold, so such pairs are never even scored.
LOCATION_CONFLICT_MAX = max(
    P_SAME_ASSET + P_SAME_CWE + P_TITLE_MAX + P_SAME_PARAMETER + P_SAME_METHOD
    + P_DIFFERENT_ENDPOINT,
    P_SAME_ASSET + P_SAME_CWE + P_TITLE_MAX + P_SAME_ENDPOINT + P_SAME_METHOD
    + P_DIFFERENT_PARAMETER,
)  # fmt: skip
assert LOCATION_CONFLICT_MAX < SUGGEST_AT


def _location_conflict(a: FindingFacts, b: FindingFacts) -> bool:
    if a.path and b.path and a.path != b.path:
        return True
    pa, pb = (a.parameter or "").strip().lower(), (b.parameter or "").strip().lower()
    return bool(pa and pb and pa != pb)


def _pairs(
    free: list[int], located: dict[str, list[int]], focus: int | None, focus_path: str | None
):
    """Index pairs that may match for one key: within one endpoint, and
    between findings without an endpoint and everything else."""
    if focus is not None:
        if focus_path:
            pool = free + located.get(focus_path, [])
        else:
            pool = free + [i for members in located.values() for i in members]
        yield from ((focus, j) for j in pool if j != focus)
        return
    for x in range(len(free)):
        for y in range(x + 1, len(free)):
            yield free[x], free[y]
    for members in located.values():
        for x in range(len(members)):
            for y in range(x + 1, len(members)):
                yield members[x], members[y]
            for j in free:
                yield members[x], j


def find_candidates(
    facts: list[FindingFacts],
    *,
    min_score: int = SUGGEST_AT,
    focus: uuid.UUID | None = None,
    skip: set[tuple[uuid.UUID, uuid.UUID]] | None = None,
    max_comparisons: int = 300_000,
    keep_top: int | None = None,
) -> CandidateResult:
    """Pairs scoring at least `min_score`, best first.

    With `keep_top`, only that many of the best pairs are kept (memory stays
    bounded however many pairs match); `total` and `strong` still count every
    match.

    Only findings in the same place (host or asset) and at the same endpoint
    (or with no endpoint) that share a weakness key or a title word are
    compared, using an inverted index, so large assessments stay fast. Title
    words used by very many findings in one place are not used for pairing on
    their own. `focus` restricts results to pairs with one finding. `skip`
    holds pairs (ordered ids) analysts marked as not duplicates. Stops after
    `max_comparisons` scored pairs (`capped`)."""
    skip = skip or set()
    prune = min_score > LOCATION_CONFLICT_MAX
    by_place: dict[str, list[FindingFacts]] = {}
    for f in facts:
        by_place.setdefault(f.place(), []).append(f)

    kept: list[tuple] = []  # min-heap of (rank, tiebreak, a, b, score)
    tiebreak = itertools.count()
    compared = total = strong = 0

    def result(capped: bool) -> CandidateResult:
        ordered = sorted(kept, key=lambda t: (t[0], -t[1]), reverse=True)
        return CandidateResult(
            [(a, b, s) for _r, _t, a, b, s in ordered], compared, capped, total, strong
        )

    for group in by_place.values():
        if len(group) < 2:
            continue
        focus_idx = next((i for i, f in enumerate(group) if f.id == focus), None)
        if focus is not None and focus_idx is None:
            continue
        token_limit = max(50, len(group) // 5)
        # class key → endpoint → findings; findings without an endpoint can
        # match any endpoint, so they are kept apart and paired with all.
        located: dict[str, dict[str, list[int]]] = {}
        anywhere: dict[str, list[int]] = {}
        sizes: dict[str, int] = {}
        for i, f in enumerate(group):
            for key in f.class_keys():
                sizes[key] = sizes.get(key, 0) + 1
                if f.path and prune:
                    located.setdefault(key, {}).setdefault(f.path, []).append(i)
                else:
                    anywhere.setdefault(key, []).append(i)

        seen: set[tuple[int, int]] = set()
        for key in sizes:
            if key.startswith("tok:") and sizes[key] > token_limit:
                continue
            for i, j in _pairs(
                anywhere.get(key, []),
                located.get(key, {}),
                focus_idx,
                group[focus_idx].path if focus_idx is not None else None,
            ):
                pair = (min(i, j), max(i, j))
                if pair in seen:
                    continue
                seen.add(pair)
                a, b = group[pair[0]], group[pair[1]]
                if prune and _location_conflict(a, b):
                    continue
                if ordered_pair(a.id, b.id) in skip:
                    continue
                if compared >= max_comparisons:
                    return result(True)
                compared += 1
                s = score_pair(a, b)
                if s is None or s.score < min_score:
                    continue
                total += 1
                strong += s.score >= STRONG_AT
                item = (_rank(a, b, s), next(tiebreak), a, b, s)
                if keep_top is None or len(kept) < keep_top:
                    heapq.heappush(kept, item)
                elif item[0] > kept[0][0]:
                    heapq.heapreplace(kept, item)
    return result(False)


def ordered_pair(a: uuid.UUID, b: uuid.UUID) -> tuple[uuid.UUID, uuid.UUID]:
    return (a, b) if a < b else (b, a)
