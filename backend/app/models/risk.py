"""Risk intelligence (Phase 8): what an analyst knows about a finding that
VULNEX cannot derive from the data. Every field is optional; an unrecorded
field adds nothing to the score and is listed as "not recorded"."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, String, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base
from app.models._base import (
    UUIDPk,
    assessment_fk,
    enum_col,
    same_assessment_fk,
    user_fk,
    utcnow,
)
from app.models.enums import AuthRequirement, BusinessImpact, DataSensitivity, ExploitMaturity


class FindingRiskContext(UUIDPk, Base):
    __tablename__ = "finding_risk_context"
    __table_args__ = (
        UniqueConstraint("vulnerability_id", name="uq_risk_context_finding"),
        same_assessment_fk(
            "vulnerability_id", "vulnerabilities", "fk_riskctx_vuln_scoped", ondelete="CASCADE"
        ),
    )

    assessment_id: Mapped[uuid.UUID] = assessment_fk()
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    data_sensitivity: Mapped[DataSensitivity | None] = mapped_column(
        enum_col(DataSensitivity, "risk_data_sensitivity")
    )
    exploit_maturity: Mapped[ExploitMaturity | None] = mapped_column(
        enum_col(ExploitMaturity, "risk_exploit_maturity")
    )
    business_impact: Mapped[BusinessImpact | None] = mapped_column(
        enum_col(BusinessImpact, "risk_business_impact")
    )
    # Overrides what the CVSS vector says (or fills in when there is none).
    authentication: Mapped[AuthRequirement | None] = mapped_column(
        enum_col(AuthRequirement, "risk_authentication")
    )
    note: Mapped[str | None] = mapped_column(String(500))
    updated_by_id: Mapped[uuid.UUID | None] = user_fk()
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )
