"""Stored AI analyses — every output is kept with the exact inputs it cited."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, Index, Integer, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base
from app.models._base import (
    JsonType,
    UUIDPk,
    assessment_fk,
    enum_col,
    scoped_unique,
    user_fk,
    utcnow,
)
from app.models.enums import AIAnalysisStatus, AIAnalysisType


class AIAnalysis(UUIDPk, Base):
    __tablename__ = "ai_analyses"
    __table_args__ = (
        scoped_unique("ai_analyses"),
        # Reuse of identical analyses, history listing and the daily budget.
        Index("ix_ai_analyses_reuse", "assessment_id", "analysis_type", "context_sha256"),
        Index("ix_ai_analyses_assessment_created", "assessment_id", "created_at"),
        Index("ix_ai_analyses_created_at", "created_at"),
        Index("ix_ai_analyses_creator_created", "created_by_id", "created_at"),
    )

    assessment_id: Mapped[uuid.UUID] = assessment_fk()
    analysis_type: Mapped[AIAnalysisType] = mapped_column(
        enum_col(AIAnalysisType, "ai_analysis_type"), nullable=False
    )
    subject_type: Mapped[str] = mapped_column(String(40), nullable=False)
    subject_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    model: Mapped[str] = mapped_column(String(100), nullable=False)
    prompt_version: Mapped[str] = mapped_column(String(40), nullable=False)
    input_finding_ids: Mapped[list[str]] = mapped_column(JsonType, nullable=False, default=list)
    input_evidence_ids: Mapped[list[str]] = mapped_column(JsonType, nullable=False, default=list)
    output: Mapped[dict] = mapped_column(JsonType, nullable=False, default=dict)
    analyst_edited_output: Mapped[dict | None] = mapped_column(JsonType)
    status: Mapped[AIAnalysisStatus] = mapped_column(
        enum_col(AIAnalysisStatus, "ai_analysis_status"), nullable=False
    )
    failure_reason: Mapped[str | None] = mapped_column(Text)
    input_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    output_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # SHA-256 of the prompt, model and type: the same inputs give the same hash (0008).
    context_sha256: Mapped[str | None] = mapped_column(String(64))
    created_by_id: Mapped[uuid.UUID | None] = user_fk()
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
