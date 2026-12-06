"""ReportForge storage: reports, selected findings and evidence, issued files."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    Index,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base
from app.models._base import (
    JsonType,
    Timestamps,
    UUIDPk,
    assessment_fk,
    enum_col,
    same_assessment_fk,
    scoped_unique,
    user_fk,
    utcnow,
)
from app.models.enums import ReportFormat, ReportStatus, ReportType


class Report(UUIDPk, Timestamps, Base):
    __tablename__ = "reports"
    __table_args__ = (
        scoped_unique("reports"),
        Index("ix_reports_assessment_updated", "assessment_id", "updated_at"),
    )

    assessment_id: Mapped[uuid.UUID] = assessment_fk()
    report_type: Mapped[ReportType] = mapped_column(
        enum_col(ReportType, "report_type"), nullable=False
    )
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    status: Mapped[ReportStatus] = mapped_column(
        enum_col(ReportStatus, "report_status"), nullable=False, default=ReportStatus.DRAFT
    )
    # {"settings": {...}, "sections": [...]}: the editable section tree (see
    # services/reportforge/sections.py). AI drafts land here and analysts edit
    # and confirm them before the report can be final.
    content: Mapped[dict] = mapped_column(JsonType, nullable=False, default=dict)
    # Bumped by every change, so an edit based on an older version is refused
    # instead of overwriting someone else's work; issued files record it.
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_by_id: Mapped[uuid.UUID | None] = user_fk()
    updated_by_id: Mapped[uuid.UUID | None] = user_fk()
    finalized_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finalized_by_id: Mapped[uuid.UUID | None] = user_fk()


class ReportFinding(UUIDPk, Base):
    """Only findings listed here appear in the report."""

    __tablename__ = "report_findings"
    __table_args__ = (
        UniqueConstraint("report_id", "vulnerability_id"),
        same_assessment_fk("report_id", "reports", "fk_rptfind_report", ondelete="CASCADE"),
        same_assessment_fk(
            "vulnerability_id", "vulnerabilities", "fk_rptfind_vuln", ondelete="CASCADE"
        ),
    )

    assessment_id: Mapped[uuid.UUID] = assessment_fk()
    report_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    position: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # Report-only wording for this finding (description, reproduction steps,
    # business impact, remediation): {"field": {"text", "source", "ai_analysis_id",
    # "reviewed"}}. The finding itself is never changed by a report.
    overrides: Mapped[dict] = mapped_column(JsonType, nullable=False, default=dict)


class ReportEvidence(UUIDPk, Base):
    """Evidence chosen for the report (masked when rendered)."""

    __tablename__ = "report_evidence"
    __table_args__ = (
        UniqueConstraint("report_id", "evidence_id", name="uq_report_evidence"),
        same_assessment_fk("report_id", "reports", "fk_rptev_report", ondelete="CASCADE"),
        same_assessment_fk("evidence_id", "evidence", "fk_rptev_evidence", ondelete="CASCADE"),
    )

    assessment_id: Mapped[uuid.UUID] = assessment_fk()
    report_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    evidence_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    position: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class ReportArtifact(UUIDPk, Base):
    """An issued file: an immutable snapshot of the report at one version."""

    __tablename__ = "report_artifacts"
    __table_args__ = (
        same_assessment_fk("report_id", "reports", "fk_rptart_report", ondelete="CASCADE"),
        Index("ix_report_artifacts_report_generated", "report_id", "generated_at"),
    )

    assessment_id: Mapped[uuid.UUID] = assessment_fk()
    report_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    format: Mapped[ReportFormat] = mapped_column(
        enum_col(ReportFormat, "report_format"), nullable=False
    )
    storage_key: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    filename: Mapped[str] = mapped_column(String(255), nullable=False, default="report")
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    report_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    report_status: Mapped[ReportStatus] = mapped_column(
        enum_col(ReportStatus, "report_artifact_status"),
        nullable=False,
        default=ReportStatus.DRAFT,
    )
    findings_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # Holds restricted evidence (masked): downloading it needs the reveal right.
    contains_restricted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    generated_by_id: Mapped[uuid.UUID | None] = user_fk()
    generated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
