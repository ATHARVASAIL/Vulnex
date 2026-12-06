"""Import every model so `Base.metadata` is complete (Alembic, tests)."""

from app.models.ai import AIAnalysis
from app.models.assessment import Assessment, AssessmentMember
from app.models.asset import Asset, AssetRelationship
from app.models.attack_graph import (
    AttackGraphNode,
    AttackGraphRelationship,
    GraphSuppression,
    RelationshipEvidence,
)
from app.models.collaboration import AuditLog, Comment, Integration, Notification
from app.models.evidence import Evidence, EvidenceRevision
from app.models.identity import Organization, User, UserSession
from app.models.report import Report, ReportArtifact, ReportEvidence, ReportFinding
from app.models.risk import FindingRiskContext
from app.models.security import LoginChallenge, MfaRecoveryCode, RateCounter  # noqa: E402
from app.models.vulnerability import (
    DuplicateDismissal,
    ImportJob,
    RiskAcceptance,
    Vulnerability,
    VulnerabilitySource,
)

__all__ = [
    "FindingRiskContext",
    "AIAnalysis",
    "Assessment",
    "AssessmentMember",
    "Asset",
    "AssetRelationship",
    "AttackGraphNode",
    "AttackGraphRelationship",
    "AuditLog",
    "Comment",
    "DuplicateDismissal",
    "Evidence",
    "EvidenceRevision",
    "GraphSuppression",
    "ImportJob",
    "Integration",
    "Notification",
    "Organization",
    "RelationshipEvidence",
    "Report",
    "ReportArtifact",
    "ReportEvidence",
    "ReportFinding",
    "RiskAcceptance",
    "RateCounter",
    "MfaRecoveryCode",
    "LoginChallenge",
    "User",
    "UserSession",
    "Vulnerability",
    "VulnerabilitySource",
]
