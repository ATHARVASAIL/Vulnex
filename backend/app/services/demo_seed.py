"""Demo workspace seeding.

Sample data is only ever written into an organization flagged `is_demo`.
`seed_demo_workspace` refuses any other target, and every seeded finding
carries `source = demo`, so sample rows can never be mistaken for real
assessment results. Generation is deterministic (fixed RNG seed) and dates are
relative to `now`, so date-range filters always have something to show.
"""

from __future__ import annotations

import random
import uuid
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core.errors import ValidationFailed
from app.models import (
    AIAnalysis,
    Assessment,
    AssessmentMember,
    Asset,
    AssetRelationship,
    AttackGraphNode,
    AttackGraphRelationship,
    AuditLog,
    Evidence,
    FindingRiskContext,
    Organization,
    RelationshipEvidence,
    RiskAcceptance,
    User,
    Vulnerability,
)
from app.models.enums import (
    AIAnalysisStatus,
    AIAnalysisType,
    AssessmentStatus,
    AssessmentType,
    AssetRelationshipType,
    AssetType,
    BusinessImpact,
    Confidence,
    Criticality,
    DataSensitivity,
    Environment,
    EvidenceType,
    ExploitMaturity,
    Exposure,
    FindingSource,
    FindingStatus,
    GraphNodeType,
    GraphRelationshipType,
    MemberRole,
    RelationshipOrigin,
    ReportStatus,
    ReportType,
    Severity,
    UserRole,
    ValidationStatus,
)

DEMO_SLUG = "demo"
DEMO_NAME = "Demo Workspace (sample data)"


@dataclass(frozen=True)
class _Tpl:
    title: str
    category: str
    cwe: str
    owasp: str
    severity: Severity
    cvss: float | None
    method: str | None
    endpoint: str | None
    parameter: str | None
    remediation: str


TEMPLATES: list[_Tpl] = [
    _Tpl(
        "SQL injection in report export",
        "Injection",
        "CWE-89",
        "A03:2021 Injection",
        Severity.CRITICAL,
        9.8,
        "GET",
        "/reports/export",
        "from_date",
        "Use parameterized queries; validate date input server-side.",
    ),
    _Tpl(
        "Broken object level authorization on document API",
        "Broken Access Control",
        "CWE-639",
        "API1:2023 BOLA",
        Severity.HIGH,
        8.1,
        "GET",
        "/api/v2/documents/{id}",
        "id",
        "Enforce per-object ownership checks on every document lookup.",
    ),
    _Tpl(
        "Stored cross-site scripting in profile name",
        "Cross-Site Scripting",
        "CWE-79",
        "A03:2021 Injection",
        Severity.HIGH,
        7.6,
        "POST",
        "/admin/users/profile",
        "display_name",
        "Context-aware output encoding; enforce a strict Content-Security-Policy.",
    ),
    _Tpl(
        "Missing rate limiting on login",
        "Authentication",
        "CWE-307",
        "A07:2021 Identification and Authentication Failures",
        Severity.MEDIUM,
        5.3,
        "POST",
        "/auth/login",
        "password",
        "Add progressive throttling and account lockout alerts.",
    ),
    _Tpl(
        "Server-side request forgery in webhook test",
        "Server-Side Request Forgery",
        "CWE-918",
        "A10:2021 SSRF",
        Severity.HIGH,
        8.6,
        "POST",
        "/integrations/webhook/test",
        "url",
        "Allowlist outbound destinations; block link-local and metadata ranges.",
    ),
    _Tpl(
        "Outdated TLS configuration (TLS 1.0 enabled)",
        "Cryptographic Failures",
        "CWE-326",
        "A02:2021 Cryptographic Failures",
        Severity.MEDIUM,
        5.9,
        None,
        None,
        None,
        "Disable TLS 1.0/1.1; prefer TLS 1.2+ with AEAD ciphers.",
    ),
    _Tpl(
        "Verbose stack traces in error responses",
        "Security Misconfiguration",
        "CWE-209",
        "A05:2021 Security Misconfiguration",
        Severity.LOW,
        3.7,
        "GET",
        "/api/v2/orders",
        None,
        "Return generic errors; log details server-side only.",
    ),
    _Tpl(
        "Missing security headers",
        "Security Misconfiguration",
        "CWE-693",
        "A05:2021 Security Misconfiguration",
        Severity.LOW,
        3.1,
        "GET",
        "/",
        None,
        "Add HSTS, CSP, X-Content-Type-Options and frame-ancestors.",
    ),
    _Tpl(
        "JWT accepted with 'none' algorithm",
        "Authentication",
        "CWE-347",
        "API2:2023 Broken Authentication",
        Severity.CRITICAL,
        9.1,
        "GET",
        "/api/v2/me",
        "Authorization",
        "Pin accepted algorithms; reject unsigned tokens.",
    ),
    _Tpl(
        "Excessive data exposure in account endpoint",
        "Broken Access Control",
        "CWE-213",
        "API3:2023 BOPLA",
        Severity.MEDIUM,
        6.5,
        "GET",
        "/api/v2/accounts/{id}",
        None,
        "Return an explicit allowlist of fields per role.",
    ),
    _Tpl(
        "Insecure direct object reference in statements",
        "Broken Access Control",
        "CWE-639",
        "A01:2021 Broken Access Control",
        Severity.HIGH,
        7.7,
        "GET",
        "/statements/download",
        "statement_id",
        "Bind statement lookups to the authenticated customer.",
    ),
    _Tpl(
        "Open SSH service with password authentication",
        "Network Exposure",
        "CWE-1188",
        "A05:2021 Security Misconfiguration",
        Severity.MEDIUM,
        5.0,
        None,
        None,
        None,
        "Disable password auth; restrict SSH to the management network.",
    ),
    _Tpl(
        "Exposed administrative interface",
        "Network Exposure",
        "CWE-284",
        "A01:2021 Broken Access Control",
        Severity.HIGH,
        7.5,
        "GET",
        "/manager/html",
        None,
        "Remove from internet exposure or place behind VPN + MFA.",
    ),
    _Tpl(
        "Clickjacking on funds transfer page",
        "Security Misconfiguration",
        "CWE-1021",
        "A05:2021 Security Misconfiguration",
        Severity.LOW,
        4.3,
        "GET",
        "/transfer",
        None,
        "Set frame-ancestors 'none' / X-Frame-Options DENY.",
    ),
    _Tpl(
        "Server banner discloses version",
        "Information Disclosure",
        "CWE-200",
        "A05:2021 Security Misconfiguration",
        Severity.INFO,
        None,
        None,
        None,
        None,
        "Suppress version information in server banners.",
    ),
    _Tpl(
        "Mass assignment on user update",
        "Broken Access Control",
        "CWE-915",
        "API3:2023 BOPLA",
        Severity.HIGH,
        8.0,
        "PATCH",
        "/api/v2/users/{id}",
        "role",
        "Bind request bodies to explicit DTOs; ignore privileged fields.",
    ),
    _Tpl(
        "Weak password policy",
        "Authentication",
        "CWE-521",
        "A07:2021 Identification and Authentication Failures",
        Severity.MEDIUM,
        4.8,
        "POST",
        "/auth/register",
        "password",
        "Enforce length-based policy and breached-password checks.",
    ),
    _Tpl(
        "Hardcoded API key in mobile bundle",
        "Sensitive Data Exposure",
        "CWE-798",
        "M1:2024 Improper Credential Usage",
        Severity.HIGH,
        7.4,
        None,
        None,
        None,
        "Remove secrets from the client; use per-user short-lived tokens.",
    ),
    _Tpl(
        "Cookie without Secure flag",
        "Session Management",
        "CWE-614",
        "A05:2021 Security Misconfiguration",
        Severity.LOW,
        3.5,
        None,
        None,
        "session",
        "Set Secure, HttpOnly and SameSite on session cookies.",
    ),
    _Tpl(
        "Directory listing enabled",
        "Information Disclosure",
        "CWE-548",
        "A05:2021 Security Misconfiguration",
        Severity.INFO,
        None,
        "GET",
        "/static/",
        None,
        "Disable autoindex on static paths.",
    ),
]

ASSESSMENTS = [
    (
        "Retail Banking Portal — Web VAPT",
        "Northwind Bank (demo)",
        "Retail Banking Portal",
        AssessmentType.WEB_APPLICATION,
        AssessmentStatus.IN_PROGRESS,
        75,
        None,
    ),
    (
        "Open Banking API — Security Assessment",
        "Northwind Bank (demo)",
        "Open Banking API",
        AssessmentType.API,
        AssessmentStatus.REPORTING,
        110,
        20,
    ),
    (
        "External Perimeter — Network VAPT",
        "Northwind Bank (demo)",
        "Perimeter",
        AssessmentType.EXTERNAL,
        AssessmentStatus.COMPLETED,
        150,
        95,
    ),
]

ASSETS = {
    0: [
        (
            "portal.northwind-demo.test",
            AssetType.WEB_APPLICATION,
            Criticality.CRITICAL,
            Exposure.INTERNET,
            "https://portal.northwind-demo.test",
            ["React", "Spring Boot"],
        ),
        (
            "admin.northwind-demo.test",
            AssetType.WEB_APPLICATION,
            Criticality.HIGH,
            Exposure.INTERNET,
            "https://admin.northwind-demo.test",
            ["Angular", ".NET"],
        ),
        ("10.20.0.15", AssetType.HOST, Criticality.HIGH, Exposure.INTERNAL, None, ["Ubuntu"]),
        ("northwind-demo.test", AssetType.DOMAIN, Criticality.MEDIUM, Exposure.INTERNET, None, []),
    ],
    1: [
        (
            "api.northwind-demo.test",
            AssetType.API,
            Criticality.CRITICAL,
            Exposure.INTERNET,
            "https://api.northwind-demo.test/v2",
            ["Node.js", "Express"],
        ),
        (
            "Northwind Mobile (Android)",
            AssetType.MOBILE_APPLICATION,
            Criticality.HIGH,
            Exposure.INTERNET,
            None,
            ["Kotlin"],
        ),
        (
            "docs-store (S3 bucket)",
            AssetType.CLOUD_RESOURCE,
            Criticality.CRITICAL,
            Exposure.INTERNAL,
            None,
            ["AWS S3"],
        ),
    ],
    2: [
        ("203.0.113.10", AssetType.IP_ADDRESS, Criticality.MEDIUM, Exposure.INTERNET, None, []),
        ("203.0.113.22", AssetType.IP_ADDRESS, Criticality.HIGH, Exposure.INTERNET, None, []),
        (
            "vpn.northwind-demo.test",
            AssetType.SUBDOMAIN,
            Criticality.HIGH,
            Exposure.INTERNET,
            None,
            ["OpenVPN"],
        ),
        (
            "mail.northwind-demo.test",
            AssetType.SUBDOMAIN,
            Criticality.MEDIUM,
            Exposure.INTERNET,
            None,
            ["Postfix"],
        ),
    ],
}

STATUS_WEIGHTS = [
    (FindingStatus.OPEN, 40),
    (FindingStatus.CONFIRMED, 25),
    (FindingStatus.RETEST_REQUIRED, 8),
    (FindingStatus.FIXED, 12),
    (FindingStatus.ACCEPTED_RISK, 5),
    (FindingStatus.FALSE_POSITIVE, 5),
    (FindingStatus.CLOSED, 5),
]


def _get_or_create_demo_org(db: Session) -> Organization:
    org = db.scalar(select(Organization).where(Organization.slug == DEMO_SLUG))
    if org is None:
        org = Organization(name=DEMO_NAME, slug=DEMO_SLUG, is_demo=True)
        db.add(org)
        db.flush()
    if not org.is_demo:
        raise ValidationFailed(
            f"Organization '{org.slug}' is not a demo workspace; refusing to seed sample data."
        )
    return org


def clear_workspace_data(db: Session, org: Organization) -> None:
    if not org.is_demo:
        raise ValidationFailed("Refusing to clear a non-demo workspace.")
    db.execute(delete(AuditLog).where(AuditLog.organization_id == org.id))
    db.execute(delete(Assessment).where(Assessment.organization_id == org.id))
    db.execute(delete(User).where(User.organization_id == org.id))
    db.flush()


def seed_demo_workspace(
    db: Session,
    *,
    now: datetime | None = None,
    rng_seed: int = 7,
    target: Organization | None = None,
    return_old_files: bool = False,
):
    """Create (or rebuild) the demo workspace. Returns the demo organization
    (with `return_old_files`, also the stored evidence and report files the
    rebuild replaced, for the caller to remove after committing)."""
    now = now or datetime.now(UTC)
    rng = random.Random(rng_seed)

    org = target if target is not None else _get_or_create_demo_org(db)
    if not org.is_demo:
        raise ValidationFailed("Sample data may only be written to a demo workspace.")
    from app.services.assessments import StoredFiles
    from app.services.evidence.library import storage_keys_of_assessment
    from app.services.reportforge.artifacts import keys_of_assessment

    old_ids = list(db.scalars(select(Assessment.id).where(Assessment.organization_id == org.id)))
    old_files = StoredFiles(
        [k for aid in old_ids for k in storage_keys_of_assessment(db, aid)],
        [k for aid in old_ids for k in keys_of_assessment(db, aid)],
    )
    clear_workspace_data(db, org)

    users = [
        User(organization_id=org.id, email=f"{n}@demo.vulnex.invalid", full_name=f, role=r)
        for n, f, r in [
            ("ana", "Ana Kapoor (demo)", UserRole.SECURITY_MANAGER),
            ("ravi", "Ravi Menon (demo)", UserRole.SECURITY_ANALYST),
            ("lee", "Lee Park (demo)", UserRole.SECURITY_ANALYST),
        ]
    ]
    db.add_all(users)
    db.flush()

    logs: list[AuditLog] = []

    def log(
        at: datetime,
        actor: User,
        action: str,
        summary: str,
        a: Assessment | None,
        entity_type: str,
        entity_id: uuid.UUID | None,
    ) -> None:
        logs.append(
            AuditLog(
                organization_id=org.id,
                assessment_id=a.id if a else None,
                actor_id=actor.id,
                action=action,
                entity_type=entity_type,
                entity_id=entity_id,
                summary=summary,
                created_at=at,
            )
        )

    today = now.date()
    for idx, (name, client, app, atype, status, started_ago, ended_ago) in enumerate(ASSESSMENTS):
        start = today - timedelta(days=started_ago)
        end: date | None = (
            today - timedelta(days=ended_ago) if ended_ago else today + timedelta(days=10)
        )
        a = Assessment(
            organization_id=org.id,
            name=name,
            client_name=client,
            application_name=app,
            assessment_type=atype,
            environment=Environment.PRODUCTION if idx != 1 else Environment.UAT,
            scope="Sample scope for demonstration only.",
            start_date=start,
            end_date=end,
            status=status,
            description="Demo assessment — sample data, not real findings.",
            created_by_id=users[0].id,
        )
        db.add(a)
        db.flush()
        for u, role in zip(
            users, (MemberRole.LEAD, MemberRole.TESTER, MemberRole.TESTER), strict=True
        ):
            db.add(AssessmentMember(assessment_id=a.id, user_id=u.id, role=role))
        created_at = datetime.combine(start, datetime.min.time(), tzinfo=UTC) + timedelta(hours=9)
        log(
            min(created_at, now),
            users[0],
            "assessment.created",
            f"Created assessment “{name}”",
            a,
            "assessment",
            a.id,
        )

        assets: list[Asset] = []
        for aname, atype_, crit, expo, url, tech in ASSETS[idx]:
            asset = Asset(
                assessment_id=a.id,
                name=aname,
                asset_type=atype_,
                business_criticality=crit,
                exposure=expo,
                url=url,
                technology=tech,
                natural_key=aname.lower(),
                ip_address=aname if atype_ in (AssetType.IP_ADDRESS, AssetType.HOST) else None,
                source=FindingSource.DEMO,
                environment=Environment.PRODUCTION,
            )
            db.add(asset)
            assets.append(asset)
        db.flush()
        for src, tgt in zip(assets, assets[1:], strict=False):
            db.add(
                AssetRelationship(
                    assessment_id=a.id,
                    source_asset_id=src.id,
                    target_asset_id=tgt.id,
                    relationship_type=AssetRelationshipType.DEPENDS_ON,
                )
            )

        span = max((min(today, end) - start).days, 1)
        count = (16, 14, 10)[idx]
        statuses, weights = zip(*STATUS_WEIGHTS, strict=True)
        for n in range(count):
            tpl = TEMPLATES[(n * 3 + idx * 5) % len(TEMPLATES)]
            asset = assets[n % len(assets)]
            # Never in the future: a "first seen" after now would be nonsense.
            seen = min(
                created_at + timedelta(days=rng.randint(0, span), hours=rng.randint(0, 8)),
                now - timedelta(minutes=5 * (count - n)),
            )
            status_ = rng.choices(statuses, weights=weights)[0]
            v = Vulnerability(
                assessment_id=a.id,
                asset_id=asset.id,
                finding_ref=f"VX-{n + 1:04d}",
                title=tpl.title,
                category=tpl.category,
                cwe=tpl.cwe,
                owasp_category=tpl.owasp,
                severity=tpl.severity,
                cvss_score=tpl.cvss,
                cvss_version="3.1" if tpl.cvss is not None else None,
                http_method=tpl.method,
                endpoint=tpl.endpoint,
                parameter=tpl.parameter,
                description=f"[Demo] {tpl.title} observed on {asset.name}.",
                remediation=tpl.remediation,
                references=[],
                source=FindingSource.DEMO,
                status=status_,
                first_seen_at=seen,
                last_seen_at=seen,
                created_at=seen,
                updated_at=seen,
                owner_id=users[1 + n % 2].id,
            )
            db.add(v)
            db.flush()
            log(
                seen,
                users[1 + n % 2],
                "vulnerability.created",
                f"Logged {v.finding_ref} “{v.title}” ({v.severity.value})",
                a,
                "vulnerability",
                v.id,
            )

        _seed_risk(db, a, users, now)
        _seed_remediation(db, a, users, now, comments=idx == 0)
        if idx == 0:
            _seed_evidence(db, a, users, now)
            _seed_report(db, a, org.name, users, now)
        if idx == 1:
            _seed_attack_graph(db, a, assets, users, now)
            log(
                min(created_at + timedelta(days=12), now),
                users[0],
                "attack_graph.updated",
                "Mapped potential attack paths for the document API",
                a,
                "assessment",
                a.id,
            )

    db.add_all(logs)
    db.flush()
    # Saved contextual scores, as a recalculation would write them.
    from app.services.risk.engine import snapshot

    for a in db.scalars(select(Assessment).where(Assessment.organization_id == org.id)):
        snapshot(db, a.id, now)
    db.flush()
    return (org, old_files) if return_old_files else org


# Sample remediation plan (Phase 11): due dates by severity from first seen,
# deterministic (no draws from the seed's random sequence).
_DUE_DAYS = {"critical": 14, "high": 30, "medium": 60, "low": 90}
_DEMO_COMMENTS = (
    (
        1,
        "Reproduced on staging with a second test account; the fix belongs in the shared "
        "ownership check, not per route.",
    ),  # fmt: skip
    (2, "Agreed. I'll take it and pair with the API team; retest once the patch is on staging."),
)


def _seed_remediation(
    db: Session, a: Assessment, users: list[User], now: datetime, *, comments: bool
) -> None:
    from app.models import Comment
    from app.services.vulnerabilities import OPEN_STATUSES

    findings = db.scalars(
        select(Vulnerability)
        .where(Vulnerability.assessment_id == a.id)
        .order_by(Vulnerability.finding_ref)
    ).all()
    for v in findings:
        days = _DUE_DAYS.get(v.severity.value)
        if days and v.status in OPEN_STATUSES:
            v.remediation_due_date = (_utc(v.first_seen_at) + timedelta(days=days)).date()
    if comments and findings:
        target = findings[0]
        for i, (who, body) in enumerate(_DEMO_COMMENTS):
            at = min(_utc(target.first_seen_at) + timedelta(days=1 + i), now)
            db.add(
                Comment(
                    assessment_id=a.id,
                    entity_type="vulnerability",
                    entity_id=target.id,
                    author_id=users[who].id,
                    body=body,
                    created_at=at,
                    updated_at=at,
                )
            )
    db.flush()


# Sample risk context (deterministic: no draws from the seed's random sequence).
_RISK_CONTEXT = (
    (DataSensitivity.REGULATED, ExploitMaturity.FUNCTIONAL, BusinessImpact.CRITICAL),
    (DataSensitivity.CONFIDENTIAL, ExploitMaturity.PROOF_OF_CONCEPT, BusinessImpact.HIGH),
    (DataSensitivity.INTERNAL, None, BusinessImpact.MEDIUM),
    (None, ExploitMaturity.NONE, BusinessImpact.LOW),
)
_ACCEPT_REASONS = (
    "Compensating control: WAF rule blocks the pattern; fix scheduled with the next release.",
    "Legacy endpoint retired next quarter; access restricted to the partner VPN until then.",
    "Business accepted the risk for the pilot; data on this host is synthetic.",
)


def _utc(d: datetime) -> datetime:
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def _seed_risk(db: Session, a: Assessment, users: list[User], now: datetime) -> None:
    vulns = db.scalars(
        select(Vulnerability)
        .where(Vulnerability.assessment_id == a.id)
        .order_by(Vulnerability.finding_ref)
    ).all()
    live = [
        v
        for v in vulns
        if v.status not in (FindingStatus.FALSE_POSITIVE, FindingStatus.FIXED, FindingStatus.CLOSED)
    ]
    for v, (sens, maturity, impact) in zip(live[::2], _RISK_CONTEXT, strict=False):
        db.add(
            FindingRiskContext(
                assessment_id=a.id,
                vulnerability_id=v.id,
                data_sensitivity=sens,
                exploit_maturity=maturity,
                business_impact=impact,
                note="Sample risk context (demo workspace).",
                updated_by_id=users[0].id,
                updated_at=min(_utc(v.first_seen_at) + timedelta(days=1), now),
            )
        )
    # Expired, soon to expire, then open for months: every state is visible.
    expiries = (timedelta(days=-3), timedelta(days=12), timedelta(days=120))
    accepted = [v for v in vulns if v.status == FindingStatus.ACCEPTED_RISK]
    for n, v in enumerate(accepted):
        db.add(
            RiskAcceptance(
                assessment_id=a.id,
                vulnerability_id=v.id,
                justification=_ACCEPT_REASONS[n % len(_ACCEPT_REASONS)],
                accepted_by_id=users[0].id,
                accepted_at=min(_utc(v.first_seen_at) + timedelta(days=2), now - timedelta(days=4)),
                expires_at=(now + expiries[n % len(expiries)]).replace(microsecond=0),
            )
        )
    db.flush()


def _sample_png(width: int = 480, height: int = 270) -> bytes:
    """A synthetic gradient image (no real screenshot), as PNG."""
    import struct
    import zlib

    rows = b"".join(
        b"\x00"
        + bytes(
            v
            for x in range(width)
            for v in (
                12 + x * 40 // width,
                30 + y * 60 // height,
                60 + (x + y) * 120 // (width + height),
            )
        )
        for y in range(height)
    )

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))

    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", zlib.compress(rows, 9))
        + chunk(b"IEND", b"")
    )


def _seed_evidence(db: Session, a: Assessment, users: list[User], now: datetime) -> None:
    """Sample uploads for the Evidence Library: a note with an earlier version
    and a comment, a synthetic screenshot, and a restricted log."""
    import hashlib

    from app.models import Comment, EvidenceRevision
    from app.services.evidence.storage import get_storage

    vulns = db.scalars(
        select(Vulnerability)
        .where(Vulnerability.assessment_id == a.id)
        .order_by(Vulnerability.finding_ref)
    ).all()
    if len(vulns) < 3:
        return
    at = now - timedelta(days=2)
    note_v1 = "[Demo] Reproduced once from the tester's laptop; needs a second run."
    note = Evidence(
        assessment_id=a.id,
        vulnerability_id=vulns[0].id,
        evidence_type=EvidenceType.NOTE,
        title="Tester's reproduction note (demo)",
        content_text=(
            "[Demo] Reproduced twice from the tester's laptop on the staging copy.\n"
            "1. Sign in as a standard user.\n2. Replay the saved request.\n"
            "3. The response lists another customer's orders."
        ),
        mime_type="text/plain",
        size_bytes=180,
        version=2,
        created_by_id=users[1].id,
        updated_by_id=users[1].id,
        created_at=at,
        updated_at=at + timedelta(hours=3),
        captured_at=at - timedelta(hours=1),
    )
    db.add(note)
    db.flush()
    db.add(
        EvidenceRevision(
            assessment_id=a.id, evidence_id=note.id, version=1, content_text=note_v1,
            change_note="Second reproduction added", changed_by_id=users[1].id,
            changed_at=at + timedelta(hours=3), title=note.title, evidence_type=EvidenceType.NOTE,
            vulnerability_id=vulns[0].id, mime_type="text/plain", size_bytes=len(note_v1),
            is_sensitive=False, restricted=False,
        )
    )  # fmt: skip
    db.add(
        Comment(
            assessment_id=a.id, entity_type="evidence", entity_id=note.id, author_id=users[0].id,
            body="[Demo] Please attach the response body to the finding as well.",
            created_at=at + timedelta(hours=5), updated_at=at + timedelta(hours=5),
        )
    )  # fmt: skip
    png = _sample_png()
    db.add(
        Evidence(
            assessment_id=a.id, vulnerability_id=vulns[1].id, evidence_type=EvidenceType.SCREENSHOT,
            title="Screenshot placeholder (synthetic image, demo)",
            description="A generated gradient, not a real screenshot.",
            storage_key=get_storage().put(png), original_filename="demo-screenshot.png",
            mime_type="image/png", size_bytes=len(png), sha256=hashlib.sha256(png).hexdigest(),
            created_by_id=users[2].id, updated_by_id=users[2].id, created_at=at, updated_at=at,
        )
    )  # fmt: skip
    log = (
        "2026-01-01T10:00:00Z [demo] POST /api/v2/login 200 user=demo-user\n"
        "2026-01-01T10:00:01Z [demo] Set-Cookie: session=demo-not-a-real-session-0001\n"
        "2026-01-01T10:00:02Z [demo] GET /api/v2/orders?customer=1002 200\n"
    )
    db.add(
        Evidence(
            assessment_id=a.id, vulnerability_id=vulns[2].id, evidence_type=EvidenceType.LOG,
            title="Application log excerpt (restricted, demo)", content_text=log,
            mime_type="text/plain", size_bytes=len(log), is_sensitive=True, restricted=True,
            created_by_id=users[1].id, updated_by_id=users[1].id, created_at=at, updated_at=at,
        )
    )  # fmt: skip
    db.flush()


def _seed_report(
    db: Session, a: Assessment, org_name: str, users: list[User], now: datetime
) -> None:
    """A sample Technical VAPT report in review: the type's own findings and
    evidence, and an executive summary written by the (sample) team."""
    from app.services.reportforge.service import build_report

    r, _findings, _ev = build_report(
        db,
        a,
        org_name,
        ReportType.TECHNICAL_VAPT,
        by_id=users[1].id,
        title=f"{a.name} — technical report (sample)",
        today=now.date(),
    )
    sections = [dict(x) for x in r.content["sections"]]
    for s in sections:
        if s["key"] == "executive_summary":
            s["body"] = (
                "Sample text for the demo workspace. The assessment found weaknesses in access "
                "control and input handling that should be fixed before the next release; the "
                "remediation section lists them in order of priority.\n\n"
                "Potential attack paths are described with their validation status. None of "
                "them states that an attack was carried out."
            )
            s["source"] = "analyst"
    r.content = {**r.content, "sections": sections}  # a new object: JSON isn't change-tracked
    r.status = ReportStatus.IN_REVIEW
    r.version = 2
    r.created_at = r.updated_at = now
    db.flush()


def _seed_attack_graph(
    db: Session, a: Assessment, assets: list[Asset], users: list[User], now: datetime
) -> None:
    """Mirrors the master prompt's example chain, with mixed validation states."""

    def node(t: GraphNodeType, label: str, **kw) -> AttackGraphNode:
        n = AttackGraphNode(assessment_id=a.id, node_type=t, label=label, **kw)
        db.add(n)
        return n

    login = node(
        GraphNodeType.ENTRY_POINT, "Application login", is_entry_point=True, asset_id=assets[0].id
    )
    mobile = node(
        GraphNodeType.ENTRY_POINT, "Mobile app bundle", is_entry_point=True, asset_id=assets[1].id
    )
    user = node(GraphNodeType.USER_ROLE, "Authenticated customer")
    # Link the vulnerability nodes to this assessment's live demo findings of
    # the same kind, when there is one (one node per finding).
    live = {
        v.title: v.id
        for v in db.scalars(select(Vulnerability).where(Vulnerability.assessment_id == a.id))
        if v.status not in (FindingStatus.FALSE_POSITIVE, FindingStatus.FIXED, FindingStatus.CLOSED)
    }

    def finding(prefix: str) -> uuid.UUID | None:
        return next((vid for t, vid in sorted(live.items()) if t.startswith(prefix)), None)

    bola = node(
        GraphNodeType.VULNERABILITY,
        "Broken object level authorization",
        vulnerability_id=finding("Broken object level authorization"),
    )
    key = node(
        GraphNodeType.VULNERABILITY,
        "Hardcoded API key",
        vulnerability_id=finding("Hardcoded API key"),
    )
    throttle = node(
        GraphNodeType.VULNERABILITY,
        "Missing rate limiting on login",
        vulnerability_id=finding("Missing rate limiting on login"),
    )
    docs = node(GraphNodeType.API, "Sensitive document API")
    exposure = node(
        GraphNodeType.SENSITIVE_RESOURCE,
        "Potential unauthorized data exposure",
        is_sensitive_resource=True,
        asset_id=assets[2].id,
    )
    db.flush()

    def rel(s, t, rt, expl, status, origin, conf=Confidence.MEDIUM):
        validated = status in (
            ValidationStatus.ANALYST_VALIDATED,
            ValidationStatus.EVIDENCE_CONFIRMED,
        )
        r = AttackGraphRelationship(
            assessment_id=a.id,
            source_node_id=s.id,
            target_node_id=t.id,
            relationship_type=rt,
            explanation=expl,
            validation_status=status,
            origin=origin,
            confidence=conf,
            created_by_id=None if origin == RelationshipOrigin.AI else users[1].id,
            validated_by_id=users[0].id if validated else None,
            validated_at=now if validated else None,
        )
        db.add(r)
        if status == ValidationStatus.EVIDENCE_CONFIRMED:
            # Evidence-confirmed always has linked evidence (sample text here).
            e = Evidence(
                assessment_id=a.id,
                evidence_type=EvidenceType.NOTE,
                title=f"Sample evidence: {expl[:80]}",
                content_text=(
                    "Sample data for the demo workspace.\n\n"
                    f"Observation recorded by the tester: {expl}"
                ),
                created_by_id=users[1].id,
            )
            db.add(e)
            db.flush()
            db.add(
                RelationshipEvidence(
                    assessment_id=a.id,
                    relationship_id=r.id,
                    evidence_id=e.id,
                    linked_by_id=users[0].id,
                    linked_at=now,
                )
            )
        return r

    rel(
        login,
        user,
        GraphRelationshipType.AUTHENTICATES_AS,
        "Self-registration yields a standard customer session.",
        ValidationStatus.EVIDENCE_CONFIRMED,
        RelationshipOrigin.ANALYST,
        Confidence.HIGH,
    )
    rel(
        user,
        bola,
        GraphRelationshipType.EXPLOITS,
        "Customer session can call /api/v2/documents/{id} with another customer's id.",
        ValidationStatus.ANALYST_VALIDATED,
        RelationshipOrigin.ANALYST,
        Confidence.HIGH,
    )
    rel(
        bola,
        docs,
        GraphRelationshipType.GRANTS_ACCESS_TO,
        "Object lookups are not bound to the session owner.",
        ValidationStatus.ANALYST_VALIDATED,
        RelationshipOrigin.ANALYST,
    )
    rel(
        docs,
        exposure,
        GraphRelationshipType.LEADS_TO,
        "Documents include statements with personal data.",
        ValidationStatus.ANALYST_VALIDATED,
        RelationshipOrigin.ANALYST,
    )
    rel(
        login,
        throttle,
        GraphRelationshipType.EXPLOITS,
        "Login has no throttling; credential stuffing is plausible but was not attempted.",
        ValidationStatus.UNVERIFIED,
        RelationshipOrigin.ANALYST,
        Confidence.LOW,
    )
    rel(
        throttle,
        user,
        GraphRelationshipType.AUTHENTICATES_AS,
        "Successful stuffing would yield other customers' sessions.",
        ValidationStatus.UNVERIFIED,
        RelationshipOrigin.ANALYST,
        Confidence.LOW,
    )
    rel(
        mobile,
        key,
        GraphRelationshipType.EXPOSES,
        "Static analysis of the APK revealed an embedded key.",
        ValidationStatus.EVIDENCE_CONFIRMED,
        RelationshipOrigin.ANALYST,
        Confidence.HIGH,
    )
    ai_rel = rel(
        key,
        docs,
        GraphRelationshipType.GRANTS_ACCESS_TO,
        "Hypothesis: the embedded key may be accepted by the document API. Not tested.",
        ValidationStatus.AI_SUGGESTED,
        RelationshipOrigin.AI,
        Confidence.LOW,
    )
    db.flush()
    sample = _sample_ai_analysis(db, a, users, now, key.vulnerability_id, bola.vulnerability_id)
    if sample is not None:
        ai_rel.ai_analysis_id = sample.id
        db.flush()


def _sample_ai_analysis(
    db: Session,
    a: Assessment,
    users: list[User],
    now: datetime,
    key_id: uuid.UUID | None,
    bola_id: uuid.UUID | None,
) -> AIAnalysis | None:
    """A stored analysis for the demo workspace, labelled as sample text: it
    was written for the demo, not produced by an AI model."""
    refs = dict(
        db.execute(
            select(Vulnerability.finding_ref, Vulnerability.id).where(
                Vulnerability.id.in_([i for i in (key_id, bola_id) if i])
            )
        ).all()
    )
    by_id = {v: k for k, v in refs.items()}
    key_ref, bola_ref = by_id.get(key_id), by_id.get(bola_id)  # type: ignore[arg-type]
    if not key_ref or not bola_ref:
        return None
    analysis = {
        "summary": (
            "Sample analysis for the demo workspace; it was written for the demo, not produced "
            "by an AI model. The path from the mobile app bundle to the document API rests on "
            "an untested step: whether the document API accepts the key found in the app."
        ),
        "facts": [
            {
                "statement": "A hardcoded API key was reported in the mobile application.",
                "finding_refs": [key_ref],
                "evidence_refs": [],
            },
            {
                "statement": "Broken object level authorization was reported on the API.",
                "finding_refs": [bola_ref],
                "evidence_refs": [],
            },
        ],
        "hypotheses": [
            {
                "statement": "The embedded key may be accepted by the sensitive document API.",
                "reasoning": (
                    "Keys shipped in mobile apps are often valid for the APIs the app calls; "
                    "nothing recorded shows which API accepts this one."
                ),
                "confidence": "low",
                "finding_refs": [key_ref],
                "evidence_refs": [],
            }
        ],
        "missing_information": [
            "Whether the document API accepts the embedded key.",
            "Which permissions the key grants.",
        ],
        "recommendations": [],
        "relationships": [],
        "priorities": [],
    }
    row = AIAnalysis(
        assessment_id=a.id,
        analysis_type=AIAnalysisType.ATTACK_PATH,
        subject_type="attack_path",
        model="sample (demo workspace)",
        prompt_version="demo-sample",
        input_finding_ids=[str(refs[key_ref]), str(refs[bola_ref])],
        input_evidence_ids=[],
        output={
            "analysis": analysis,
            "refs": {
                "findings": {key_ref: str(refs[key_ref]), bola_ref: str(refs[bola_ref])},
                "evidence": {},
            },
            "subject_label": "Mobile app bundle → Potential unauthorized data exposure",
            "omitted_findings": 0,
            "masked": False,
        },
        status=AIAnalysisStatus.SUCCEEDED,
        input_tokens=0,
        output_tokens=0,
        created_by_id=users[0].id,
        created_at=now,
    )
    db.add(row)
    db.flush()
    return row
