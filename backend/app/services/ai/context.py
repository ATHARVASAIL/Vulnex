"""Builds what the model reads, from this assessment's database rows only.

* Every finding is given by its VULNEX reference (VX-0007) and every
  evidence item by a short reference (EV-3); the analysis stores the mapping
  back to ids, and the validator accepts citations of these references only.
* VULNEX's own structured facts (severity, official CVSS, status, asset
  criticality and exposure, validation status of graph steps) are TRUSTED
  context. Free text — titles, descriptions, endpoints, asset names, graph
  labels and explanations, evidence — goes into UNTRUSTED blocks.
* Evidence and every free-text field are masked (`vulniq.redact`, plus
  e-mail addresses) before they leave the server. The client name, the
  assessment name and the names of team members are never put in the
  context. Names that appear *inside* free text (a title, a description, a
  response body) can't be detected and are sent as written.
* The context is bounded (`AI_MAX_INPUT_CHARS`, per-field and per-evidence
  caps); what didn't fit is stated in the context, so the model can list it
  as missing information.
"""

from __future__ import annotations

import hashlib
import uuid
from collections import defaultdict
from dataclasses import dataclass, field

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.errors import ValidationFailed
from app.models import (
    Assessment,
    Asset,
    AttackGraphNode,
    AttackGraphRelationship,
    Evidence,
    RelationshipEvidence,
    Vulnerability,
    VulnerabilitySource,
)
from app.models.enums import (
    ACTIVE_FINDING_STATUSES,
    SEVERITY_ORDER,
    AIAnalysisType,
    FindingStatus,
    human,
)
from app.services.ai.prompts import (
    MAX_EVIDENCE_CHARS,
    PROMPT_VERSION,
    SPECS,
    SYSTEM_PROMPT,
    mask_email,
    mask_text,
    task_text,
    untrusted_block,
)
from app.services.attackgraph.paths import effective_status, find_paths, load_graphs, weakest
from app.services.vulniq.redact import redact

EVIDENCE_PER_FINDING = 3
DEFAULT_SELECTION = {
    AIAnalysisType.CORRELATION: 25,
    AIAnalysisType.PRIORITIZATION: 60,
    AIAnalysisType.RETEST: 25,
}
SUMMARY_FINDINGS = 15
PATHS_EXPLAINED = 3
_SEV_RANK = {s: i for i, s in enumerate(SEVERITY_ORDER)}
STATUS_TEXT = {
    "evidence_confirmed": "evidence-confirmed",
    "analyst_validated": "analyst-validated",
    "ai_suggested": "AI-suggested",
    "unverified": "unverified",
}
ORIGIN_TEXT = {"analyst": "analyst", "rule": "VULNEX rule", "ai": "AI", "importer": "importer"}


@dataclass
class Context:
    analysis_type: AIAnalysisType
    system: str
    user: str
    subject_type: str
    subject_id: uuid.UUID | None
    subject_label: str
    findings: dict[str, uuid.UUID] = field(default_factory=dict)  # VX ref → id
    evidence: dict[str, uuid.UUID] = field(default_factory=dict)  # EV ref → id
    evidence_text: str = ""  # masked evidence as sent, for the fabrication check
    omitted_findings: int = 0
    sha256: str = ""


def _mask(text: str | None) -> str | None:
    return mask_text(text) if text else text


def _field_error(field_name: str, msg: str) -> ValidationFailed:
    return ValidationFailed(msg, details=[{"loc": ["body", field_name], "msg": msg}])


def _sev_key(v: Vulnerability) -> tuple:
    return (_SEV_RANK.get(v.severity, 9), -(v.cvss_score or 0), v.finding_ref)


class _Builder:
    def __init__(self, db: Session, assessment: Assessment, kind: AIAnalysisType) -> None:
        self.db, self.a, self.kind = db, assessment, kind
        self.s = get_settings()
        self.parts: list[str] = []
        self.size = 0
        self.ctx_findings: dict[str, uuid.UUID] = {}
        self.ctx_evidence: dict[str, uuid.UUID] = {}
        self.evidence_texts: list[str] = []
        self.emitted: set[str] = set()  # evidence refs whose content is already in the context
        self.omitted = 0

    # ---------------------------------------------------------------- text
    def add(self, text: str) -> None:
        self.parts.append(text)
        self.size += len(text) + 2

    def fits(self, text: str) -> bool:
        return self.size + len(text) <= self.s.ai_max_input_chars

    def header(self) -> None:
        a = self.a
        self.add(
            "VULNEX CONTEXT (recorded by VULNEX; trusted)\n"
            f"- Assessment type: {human(a.assessment_type)}; environment: "
            f"{human(a.environment) if a.environment else 'not recorded'}; "
            f"status: {human(a.status)}.\n"
            "- Findings are cited as VX-…, evidence items as EV-…. Cite only references "
            "listed below. Official CVSS scores and severities are as recorded and must not "
            "be changed."
        )

    # ------------------------------------------------------------ findings
    def _evidence_for(self, ids: list[uuid.UUID]) -> dict[uuid.UUID, list[Evidence]]:
        out: dict[uuid.UUID, list[Evidence]] = defaultdict(list)
        if not ids or not self.s.ai_include_evidence:
            return out
        # The first few sendable items per finding, picked in the database (it
        # used to load every item of the findings and keep three). Restricted
        # evidence is never sent, and files without text (images, PDFs) have
        # nothing to send.
        ranked = (
            select(
                Evidence.id,
                func.row_number()
                .over(
                    partition_by=Evidence.vulnerability_id,
                    order_by=(Evidence.created_at, Evidence.id),
                )
                .label("n"),
            )
            .where(
                Evidence.assessment_id == self.a.id,
                Evidence.vulnerability_id.in_(ids),
                Evidence.restricted.is_(False),
                Evidence.content_text.is_not(None),
            )
            .subquery()
        )
        rows = self.db.scalars(
            select(Evidence)
            .join(ranked, ranked.c.id == Evidence.id)
            .where(ranked.c.n <= EVIDENCE_PER_FINDING)
            .order_by(Evidence.created_at, Evidence.id)
        )
        for e in rows:
            out[e.vulnerability_id].append(e)  # type: ignore[index]
        return out

    def _evidence_ref(self, e: Evidence) -> str:
        for ref, eid in self.ctx_evidence.items():
            if eid == e.id:
                return ref
        ref = f"EV-{len(self.ctx_evidence) + 1}"
        self.ctx_evidence[ref] = e.id
        return ref

    def _evidence_block(self, e: Evidence, ref: str, owner: str | None) -> str:
        self.emitted.add(ref)
        content = mask_email(redact(e.content_text)[0]) if e.content_text else ""
        if not content:
            content = "(file evidence; content not included)"
        self.evidence_texts.append(content[:MAX_EVIDENCE_CHARS])
        label = f"EVIDENCE {ref} ({human(e.evidence_type)}{f' of {owner}' if owner else ''})"
        return untrusted_block(
            label,
            {"title": mask_text(e.title), "content": content},
            limit=MAX_EVIDENCE_CHARS,
            mask=False,
        )

    def findings(self, vulns: list[Vulnerability], *, with_evidence: bool = True) -> None:
        if not vulns:
            return
        ids = [v.id for v in vulns]
        assets = {
            x.id: x
            for x in self.db.scalars(
                select(Asset).where(Asset.id.in_({v.asset_id for v in vulns if v.asset_id}))
            )
        }
        sources: dict[uuid.UUID, set[str]] = defaultdict(set)
        for vid, scanner in self.db.execute(
            select(VulnerabilitySource.vulnerability_id, VulnerabilitySource.scanner).where(
                VulnerabilitySource.vulnerability_id.in_(ids)
            )
        ):
            sources[vid].add(scanner.value)
        evidence = self._evidence_for(ids) if with_evidence else {}
        for i, v in enumerate(vulns):
            section = self._finding_section(v, assets.get(v.asset_id), sources[v.id], evidence)  # type: ignore[arg-type]
            if self.ctx_findings and not self.fits(section):
                self.omitted = len(vulns) - i
                self.add(
                    f"[{self.omitted} more finding(s) of the selection were not included: "
                    "context size limit.]"
                )
                break
            self.add(section)

    def _finding_section(
        self,
        v: Vulnerability,
        asset: Asset | None,
        sources: set[str],
        evidence: dict[uuid.UUID, list[Evidence]],
    ) -> str:
        self.ctx_findings[v.finding_ref] = v.id
        cvss = (
            f"official CVSS {v.cvss_version or ''} {v.cvss_score}"
            + (f" ({v.cvss_vector})" if v.cvss_vector else "")
            if v.cvss_score is not None
            else "no CVSS recorded"
        )
        meta = [
            f"FINDING {v.finding_ref}",
            f"- severity: {v.severity.value}; {cvss}; "
            f"{v.cwe or 'no CWE'}; {v.owasp_category or 'no OWASP category'}",
            f"- status: {human(v.status)}; reported by: "
            f"{', '.join(sorted(sources)) or v.source.value}; first seen "
            f"{v.first_seen_at:%Y-%m-%d}",
        ]
        if asset is not None:
            meta.append(
                f"- asset: {human(asset.asset_type)}; business criticality "
                f"{human(asset.business_criticality)}; exposure {human(asset.exposure)}"
            )
        else:
            meta.append("- asset: not recorded")
        items = evidence.get(v.id, [])
        refs = [(e, self._evidence_ref(e)) for e in items]
        meta.append(
            "- evidence: "
            + (", ".join(f"{r} ({human(e.evidence_type)})" for e, r in refs) if refs else "none")
        )
        body = untrusted_block(
            f"FINDING {v.finding_ref}",
            {
                "title": v.title,
                "category": v.category,
                "asset": asset.name if asset else None,
                "asset_url": asset.url if asset else None,
                "endpoint": _mask(v.endpoint),
                "http_method": v.http_method,
                "parameter": v.parameter,
                "description": _mask(v.description),
                "reproduction_steps": _mask(v.reproduction_steps),
                "business_impact": _mask(v.business_impact),
                "remediation": _mask(v.remediation),
                "references": "; ".join(v.references or []) or None,
            },
        )
        blocks = [self._evidence_block(e, r, v.finding_ref) for e, r in refs]
        return "\n".join(meta) + "\n" + "\n".join([body, *blocks])

    # --------------------------------------------------------------- paths
    def paths(self, path_relationship_ids: list[uuid.UUID]) -> str:
        R = AttackGraphRelationship
        if path_relationship_ids:
            chains = [self._check_chain(path_relationship_ids)]
        else:
            g = load_graphs(self.db, [self.a.id])[self.a.id]
            res = find_paths([g], keep=PATHS_EXPLAINED)
            chains = [p.relationship_ids for p in res.paths[:PATHS_EXPLAINED]]
            if not chains:
                raise _field_error(
                    "path_relationship_ids",
                    "This assessment's attack graph has no potential attack paths to explain.",
                )
        rel_ids = {rid for chain in chains for rid in chain}
        rels = {r.id: r for r in self.db.scalars(select(R).where(R.id.in_(rel_ids)))}
        node_ids = {r.source_node_id for r in rels.values()} | {
            r.target_node_id for r in rels.values()
        }
        N = AttackGraphNode
        nodes = {n.id: n for n in self.db.scalars(select(N).where(N.id.in_(node_ids)))}
        linked: dict[uuid.UUID, list[Evidence]] = defaultdict(list)
        link_counts: dict[uuid.UUID, int] = defaultdict(int)  # all links: they decide the status
        for rid, e in self.db.execute(
            select(RelationshipEvidence.relationship_id, Evidence)
            .join(Evidence, Evidence.id == RelationshipEvidence.evidence_id)
            .where(RelationshipEvidence.relationship_id.in_(rel_ids))
            .order_by(Evidence.created_at)
        ):
            link_counts[rid] += 1
            # Restricted evidence and files without text are never sent.
            if len(linked[rid]) < 2 and not e.restricted and e.content_text is not None:
                linked[rid].append(e)
        # Findings on the paths first, so steps can cite them.
        finding_ids = [n.vulnerability_id for n in nodes.values() if n.vulnerability_id]
        vulns = sorted(
            self.db.scalars(select(Vulnerability).where(Vulnerability.id.in_(finding_ids))),
            key=_sev_key,
        )
        self.findings(vulns)
        node_ref = {n.id: self._node_finding(n, vulns) for n in nodes.values()}
        labels = []
        for k, chain in enumerate(chains, 1):
            steps = [rels[r] for r in chain if r in rels]
            statuses = [effective_status(s.validation_status, link_counts[s.id]) for s in steps]
            text = [
                f"ATTACK PATH {k} (potential; {len(steps)} step(s); weakest step: "
                f"{STATUS_TEXT[weakest(statuses).value]})"
            ]
            fields: dict[str, object] = {}
            for i, (r, status) in enumerate(zip(steps, statuses, strict=True), 1):
                src, tgt = nodes.get(r.source_node_id), nodes.get(r.target_node_id)
                ev = [(e, self._evidence_ref(e)) for e in linked[r.id]]
                text.append(
                    f"- step {i}: {self._node_desc(src, node_ref)} {human(r.relationship_type)} "
                    f"{self._node_desc(tgt, node_ref)}; validation: {STATUS_TEXT[status.value]}; "
                    f"origin: {ORIGIN_TEXT[r.origin.value]}; confidence: {r.confidence.value}; "
                    "evidence: " + (", ".join(ref for _, ref in ev) or "none")
                )
                fields[f"step {i} source label"] = src.label if src else None
                fields[f"step {i} target label"] = tgt.label if tgt else None
                fields[f"step {i} explanation"] = r.explanation
                for e, ref in ev:
                    if ref not in self.emitted:
                        text.append(self._evidence_block(e, ref, None))
            block = "\n".join(text) + "\n" + untrusted_block(f"ATTACK PATH {k} TEXT", fields)
            self.add(block)
            first, last = (nodes.get(steps[0].source_node_id), nodes.get(steps[-1].target_node_id))
            labels.append(f"{first.label if first else '?'} → {last.label if last else '?'}")
        return "; ".join(labels)[:300]

    def _check_chain(self, ids: list[uuid.UUID]) -> list[uuid.UUID]:
        R = AttackGraphRelationship
        rels = {
            r.id: r
            for r in self.db.scalars(select(R).where(R.id.in_(ids), R.assessment_id == self.a.id))
        }
        if len(rels) != len(set(ids)):
            raise _field_error(
                "path_relationship_ids", "A relationship of this path is not in this assessment."
            )
        for a, b in zip(ids, ids[1:], strict=False):
            if rels[a].target_node_id != rels[b].source_node_id:
                raise _field_error(
                    "path_relationship_ids", "These relationships don't form one connected path."
                )
        return ids

    def _node_finding(self, n: AttackGraphNode, vulns: list[Vulnerability]) -> str | None:
        for v in vulns:
            if v.id == n.vulnerability_id and v.finding_ref in self.ctx_findings:
                return v.finding_ref
        return None

    @staticmethod
    def _node_desc(n: AttackGraphNode | None, refs: dict) -> str:
        if n is None:
            return "(deleted node)"
        tags = [human(n.node_type)]
        for flag, tag in ((n.is_entry_point, "entry point"), (n.is_sensitive_resource,
                          "sensitive resource")):  # fmt: skip
            if flag and tag not in tags:
                tags.append(tag)
        ref = refs.get(n.id)
        return f"[{', '.join(tags)}{f', finding {ref}' if ref else ''}]"

    # ---------------------------------------------------------- assessment
    def totals(self) -> None:
        rows = self.db.execute(
            select(Vulnerability.severity, Vulnerability.status).where(
                Vulnerability.assessment_id == self.a.id, Vulnerability.duplicate_of_id.is_(None)
            )
        ).all()
        active = [s for s, st in rows if st in ACTIVE_FINDING_STATUSES]
        by_sev = {s.value: active.count(s) for s in SEVERITY_ORDER}
        by_status: dict[str, int] = defaultdict(int)
        for _, st in rows:
            by_status[st.value] += 1
        assets = self.db.execute(
            select(Asset.business_criticality, Asset.exposure).where(
                Asset.assessment_id == self.a.id
            )
        ).all()
        g = load_graphs(self.db, [self.a.id])[self.a.id]
        res = find_paths([g], keep=1)
        self.add(
            "ASSESSMENT TOTALS (computed by VULNEX; trusted)\n"
            f"- findings: {len(rows)} (duplicates excluded); active "
            f"(open, confirmed, retest required): {len(active)}\n"
            "- active findings by severity: "
            + ", ".join(f"{k} {v}" for k, v in by_sev.items())
            + "\n- findings by status: "
            + ", ".join(f"{human(FindingStatus(k))} {v}" for k, v in sorted(by_status.items()))
            + f"\n- assets: {len(assets)}; critical: "
            f"{sum(1 for c, _ in assets if c.value == 'critical')}; internet-facing: "
            f"{sum(1 for _, e in assets if e.value == 'internet')}\n"
            f"- potential attack paths in the attack graph: {res.total}"
            + (" or more" if res.capped else "")
            + (
                " ("
                + ", ".join(f"{STATUS_TEXT[k.value]} {v}" for k, v in res.by_status.items() if v)
                + "); none is confirmed as exploited"
                if res.total
                else ""
            )
        )

    def finish(self, subject_type: str, subject_id, subject_label: str) -> Context:
        self.add(task_text(self.kind))
        user = "\n\n".join(self.parts)
        digest = hashlib.sha256(
            "\x00".join(
                [PROMPT_VERSION, self.s.anthropic_model, self.kind.value, SYSTEM_PROMPT, user]
            ).encode()
        ).hexdigest()
        return Context(
            analysis_type=self.kind,
            system=SYSTEM_PROMPT,
            user=user,
            subject_type=subject_type,
            subject_id=subject_id,
            subject_label=subject_label,
            findings=dict(self.ctx_findings),
            evidence=dict(self.ctx_evidence),
            evidence_text="\n".join(self.evidence_texts),
            omitted_findings=self.omitted,
            sha256=digest,
        )


def _selected(db: Session, assessment_id: uuid.UUID, ids: list[uuid.UUID]) -> list[Vulnerability]:
    unique = list(dict.fromkeys(ids))
    rows = {
        v.id: v
        for v in db.scalars(
            select(Vulnerability).where(
                Vulnerability.id.in_(unique), Vulnerability.assessment_id == assessment_id
            )
        )
    }
    missing = [i for i in unique if i not in rows]
    if missing:
        raise _field_error("finding_ids", "A selected finding is not in this assessment.")
    merged = [rows[i].finding_ref for i in unique if rows[i].duplicate_of_id is not None]
    if merged:
        raise _field_error(
            "finding_ids",
            f"{', '.join(merged)} is merged into another finding; select the finding kept.",
        )
    return sorted((rows[i] for i in unique), key=_sev_key)


def _default_selection(db: Session, a: Assessment, kind: AIAnalysisType) -> list[Vulnerability]:
    statuses = (
        (FindingStatus.FIXED, FindingStatus.RETEST_REQUIRED)
        if kind == AIAnalysisType.RETEST
        else ACTIVE_FINDING_STATUSES
    )
    rows = db.scalars(
        select(Vulnerability).where(
            Vulnerability.assessment_id == a.id,
            Vulnerability.duplicate_of_id.is_(None),
            Vulnerability.status.in_(statuses),
        )
    ).all()
    return sorted(rows, key=_sev_key)[: DEFAULT_SELECTION[kind]]


def build(
    db: Session,
    assessment: Assessment,
    kind: AIAnalysisType,
    finding_ids: list[uuid.UUID],
    path_relationship_ids: list[uuid.UUID],
) -> Context:
    spec = SPECS[kind]
    b = _Builder(db, assessment, kind)
    b.header()
    if spec.subject == "path":
        if finding_ids:
            raise _field_error("finding_ids", "An attack path analysis takes a path, not findings.")
        label = b.paths(path_relationship_ids)
        return b.finish("attack_path", path_relationship_ids[0] if path_relationship_ids else None,
                        label)  # fmt: skip
    if path_relationship_ids:
        raise _field_error("path_relationship_ids", "Only attack path analyses take a path.")
    if spec.subject == "assessment":
        if finding_ids:
            raise _field_error("finding_ids", f"{spec.label} covers the whole assessment.")
        b.totals()
        top = _default_selection(db, assessment, AIAnalysisType.PRIORITIZATION)[:SUMMARY_FINDINGS]
        b.add(f"MOST SEVERE ACTIVE FINDINGS (up to {SUMMARY_FINDINGS}; evidence not included)")
        b.findings(top, with_evidence=False)
        return b.finish("assessment", assessment.id, "Whole assessment")
    if finding_ids:
        vulns = _selected(db, assessment.id, finding_ids)
    elif kind in DEFAULT_SELECTION:
        vulns = _default_selection(db, assessment, kind)
    else:
        vulns = []
    if not spec.min_findings <= len(vulns) <= spec.max_findings:
        need = (
            f"exactly {spec.min_findings}"
            if spec.min_findings == spec.max_findings
            else f"{spec.min_findings} to {spec.max_findings}"
        )
        raise _field_error(
            "finding_ids",
            f"{spec.label} needs {need} finding(s); {len(vulns)} "
            + ("selected." if finding_ids else "match in this assessment."),
        )
    if kind in (AIAnalysisType.PRIORITIZATION, AIAnalysisType.CORRELATION):
        b.totals()
    b.findings(vulns)
    if len(vulns) == 1:
        v = vulns[0]
        return b.finish("finding", v.id, f"{v.finding_ref} {v.title}"[:300])
    label = ", ".join(v.finding_ref for v in vulns[:8]) + (
        f" and {len(vulns) - 8} more" if len(vulns) > 8 else ""
    )
    return b.finish("findings", None, label)
