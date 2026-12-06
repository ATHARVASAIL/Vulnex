"""Integrations (Phase 11): the tools VULNEX takes results from, and how.

Every integration today is a **file import**: someone exports a file from the
tool and uploads it. VULNEX never connects to a scanner, a scanner's API or a
target, and the API, the page and the docs say so (`live` is always False).

Architecture for later integrations
-----------------------------------
* `INTEGRATIONS` lists tools; each groups one or more importers from
  `services/vulniq/importers` (the parsers) and has a `mode`.
* A future live connector would be a new `IntegrationSpec` with
  `mode=IntegrationMode.API` and a connector object implementing
  `fetch(settings) -> bytes` that hands a file-equivalent payload to the same
  importer, so normalisation, matching, masking and undo stay in one place.
  Its credentials would live in `integrations.settings` (encrypted) — nothing of
  that exists yet, and nothing here pretends it does.
* Administrators can turn a tool's imports off for their workspace
  (`integrations.enabled`, one row per importer; no row = on). The import
  endpoint refuses a turned-off format.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.errors import NotFoundError
from app.models import Assessment, ImportJob, Integration, Organization
from app.models.enums import ImporterKind, ImportStatus, IntegrationMode
from app.schemas.collaboration import (
    IntegrationFormat,
    IntegrationList,
    IntegrationOut,
    IntegrationStats,
)
from app.services import audit
from app.services.access import Principal, get_readable_org, require, visible_assessment_ids
from app.services.auth import as_utc
from app.services.vulniq.importers import IMPORTERS


@dataclass(frozen=True)
class IntegrationSpec:
    key: str
    name: str
    vendor: str
    summary: str
    importers: tuple[ImporterKind, ...]
    mode: IntegrationMode = IntegrationMode.FILE_IMPORT


INTEGRATIONS: tuple[IntegrationSpec, ...] = (
    IntegrationSpec(
        "burp",
        "Burp Suite",
        "PortSwigger",
        "Scanner issues with their requests and responses, exported from Burp Suite.",
        (ImporterKind.BURP_XML, ImporterKind.BURP_JSON),
    ),
    IntegrationSpec(
        "nmap",
        "Nmap",
        "Nmap project",
        "Hosts, open services and NSE script results from an Nmap XML file.",
        (ImporterKind.NMAP_XML,),
    ),
    IntegrationSpec(
        "nuclei",
        "Nuclei",
        "ProjectDiscovery",
        "Template matches with requests, responses and classifications.",
        (ImporterKind.NUCLEI_JSON,),
    ),
    IntegrationSpec(
        "openapi",
        "OpenAPI / Swagger",
        "OpenAPI Initiative",
        "An API inventory: the API and one asset per endpoint (no findings).",
        (ImporterKind.OPENAPI,),
    ),
    IntegrationSpec(
        "csv",
        "CSV",
        "Any tool or spreadsheet",
        "Findings from any source, one row each, using the VULNEX template.",
        (ImporterKind.CSV,),
    ),
)
BY_KEY = {s.key: s for s in INTEGRATIONS}
BY_IMPORTER = {k: s for s in INTEGRATIONS for k in s.importers}


def disabled_importers(db: Session, organization_id: uuid.UUID) -> set[ImporterKind]:
    return set(
        db.scalars(
            select(Integration.kind).where(
                Integration.organization_id == organization_id, Integration.enabled.is_(False)
            )
        )
    )


def importer_enabled(db: Session, organization_id: uuid.UUID, kind: ImporterKind) -> bool:
    return kind not in disabled_importers(db, organization_id)


def _stats(db: Session, p: Principal, org: Organization) -> dict[ImporterKind, IntegrationStats]:
    cond = [Assessment.organization_id == org.id]
    visible = visible_assessment_ids(db, p, org)
    if visible is not None:  # restricted roles count only what they can see
        cond.append(Assessment.id.in_(visible or {uuid.UUID(int=0)}))
    ok = (ImportStatus.SUCCEEDED, ImportStatus.PARTIAL)
    rows = db.execute(
        select(
            ImportJob.importer,
            ImportJob.status,
            func.count(),
            func.max(ImportJob.created_at),
            func.sum(func.coalesce(ImportJob.stats["findings_created"].as_integer(), 0)),
        )
        .join(Assessment, Assessment.id == ImportJob.assessment_id)
        .where(*cond)
        .group_by(ImportJob.importer, ImportJob.status)
    ).all()
    out: dict[ImporterKind, dict] = {}
    for kind, status, n, last, created in rows:
        s = out.setdefault(
            kind, {"imports": 0, "failed": 0, "last_import_at": None, "findings_created": 0}
        )
        if status in ok:
            s["imports"] += n
            s["findings_created"] += int(created or 0)
        elif status == ImportStatus.FAILED:
            s["failed"] += n
        if last is not None and (s["last_import_at"] is None or last > s["last_import_at"]):
            s["last_import_at"] = last
    return {
        k: IntegrationStats(**{**v, "last_import_at": as_utc(v["last_import_at"])})
        for k, v in out.items()
    }


def _out(spec: IntegrationSpec, disabled: set, stats: dict) -> IntegrationOut:
    formats = [IMPORTERS[k] for k in spec.importers]
    agg = IntegrationStats(imports=0, failed=0, last_import_at=None, findings_created=0)
    for k in spec.importers:
        s = stats.get(k)
        if s is None:
            continue
        agg.imports += s.imports
        agg.failed += s.failed
        agg.findings_created += s.findings_created
        if s.last_import_at and (
            agg.last_import_at is None or s.last_import_at > agg.last_import_at
        ):
            agg.last_import_at = s.last_import_at
    return IntegrationOut(
        key=spec.key,
        name=spec.name,
        vendor=spec.vendor,
        summary=spec.summary,
        mode=spec.mode,
        enabled=not any(k in disabled for k in spec.importers),
        formats=[
            IntegrationFormat(
                importer=f.kind,
                label=f.label,
                extensions=list(f.extensions),
                steps=list(f.instructions),
                notes=[f"Creates: {f.creates}."],
            )
            for f in formats
        ],
        stats=agg,
    )


def list_integrations(db: Session, p: Principal, workspace_id: uuid.UUID) -> IntegrationList:
    org = get_readable_org(db, p, workspace_id)
    disabled = disabled_importers(db, org.id)
    stats = _stats(db, p, org)
    return IntegrationList(
        items=[_out(s, disabled, stats) for s in INTEGRATIONS],
        can_manage=p.is_admin and org.id == p.org_id and not org.is_demo,
        workspace_id=org.id,
    )


def set_enabled(db: Session, p: Principal, key: str, enabled: bool) -> IntegrationOut:
    spec = BY_KEY.get(key)
    if spec is None:
        raise NotFoundError("Integration not found.")
    require(p.is_admin, "Only administrators can turn integrations on or off.")
    org = db.get(Organization, p.org_id)
    require(not org.is_demo, "The demo workspace is read-only.")
    # Serialise switches per workspace, so two first-time switches can't both
    # insert the same row.
    db.execute(
        select(Organization.id).where(Organization.id == org.id).with_for_update(key_share=True)
    )
    rows = {
        r.kind: r
        for r in db.scalars(
            select(Integration).where(
                Integration.organization_id == org.id, Integration.kind.in_(spec.importers)
            )
        )
    }
    changed = False
    for kind in spec.importers:
        row = rows.get(kind)
        if row is None:
            row = Integration(
                organization_id=org.id,
                kind=kind,
                display_name=IMPORTERS[kind].label,
                mode=IntegrationMode.FILE_IMPORT,
                enabled=True,
                settings={},
            )
            db.add(row)
        if row.enabled != enabled:
            row.enabled = enabled
            changed = True
    if changed:
        audit.record(
            db,
            organization_id=org.id,
            actor=p.user,
            action="integration.updated",
            entity_type="integration",
            entity_id=None,
            summary=f"Turned {'on' if enabled else 'off'} {spec.name} imports",
            details={"integration": spec.key, "enabled": enabled},
            ip_address=p.ip,
        )
    db.flush()
    disabled = disabled_importers(db, org.id)
    return _out(spec, disabled, _stats(db, p, org))
