from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ArtifactFile(Base):
    __tablename__ = "artifact_files"
    __table_args__ = (UniqueConstraint("sha256", "source_path", name="uq_artifact_hash_path"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_path: Mapped[str] = mapped_column(Text, index=True)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    host: Mapped[str] = mapped_column(String(255), default="unknown-host")
    user: Mapped[str] = mapped_column(String(255), default="unknown-user")
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    modified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    parser_name: Mapped[str] = mapped_column(String(64), default="unknown")
    status: Mapped[str] = mapped_column(String(32), default="pending")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    events: Mapped[list["NormalizedEvent"]] = relationship(back_populates="artifact", cascade="all, delete-orphan")


class NormalizedEvent(Base):
    __tablename__ = "normalized_events"

    event_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    artifact_id: Mapped[int | None] = mapped_column(ForeignKey("artifact_files.id"), nullable=True, index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    artifact_type: Mapped[str] = mapped_column(String(64), index=True)
    source_path: Mapped[str] = mapped_column(Text)
    host: Mapped[str] = mapped_column(String(255), index=True)
    user: Mapped[str] = mapped_column(String(255), index=True)
    process: Mapped[str] = mapped_column(Text)
    action: Mapped[str] = mapped_column(Text)
    target: Mapped[str] = mapped_column(Text)
    value: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(16), default="low", index=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.5)
    raw_json: Mapped[str] = mapped_column(Text, default="{}")
    evidence_hash: Mapped[str] = mapped_column(String(64), index=True)
    parser_name: Mapped[str] = mapped_column(String(64), index=True)
    heuristic_score: Mapped[float] = mapped_column(Float, default=0.0, index=True)
    score: Mapped[float] = mapped_column(Float, default=0.0, index=True)
    score_reasons: Mapped[str] = mapped_column(Text, default="[]")
    score_features: Mapped[str] = mapped_column(Text, default="{}")
    feature_contributions: Mapped[str] = mapped_column(Text, default="[]")
    ml_probability: Mapped[float | None] = mapped_column(Float, nullable=True, default=None, index=True)
    ml_score: Mapped[float] = mapped_column(Float, default=0.0)
    ml_explanation: Mapped[str] = mapped_column(Text, default="[]")
    cluster_id: Mapped[int | None] = mapped_column(ForeignKey("incident_clusters.cluster_id"), nullable=True, index=True)
    duplicate_of: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)

    artifact: Mapped[ArtifactFile | None] = relationship(back_populates="events")
    cluster: Mapped["IncidentCluster | None"] = relationship(back_populates="events")


class IncidentCluster(Base):
    __tablename__ = "incident_clusters"

    cluster_id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    label: Mapped[str] = mapped_column(Text)
    event_count: Mapped[int] = mapped_column(Integer, default=0)
    score: Mapped[float] = mapped_column(Float, default=0.0)
    summary: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    events: Mapped[list[NormalizedEvent]] = relationship(back_populates="cluster")


class InvestigationReport(Base):
    __tablename__ = "investigation_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    title: Mapped[str] = mapped_column(Text)
    content_markdown: Mapped[str] = mapped_column(Text)
    generated_by: Mapped[str] = mapped_column(String(32), default="fallback")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class MLModelState(Base):
    __tablename__ = "ml_model_state"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    algorithm: Mapped[str] = mapped_column(String(64), default="logistic_regression")
    status: Mapped[str] = mapped_column(String(32), default="not_trained", index=True)
    model_path: Mapped[str] = mapped_column(Text, default="")
    dataset_path: Mapped[str] = mapped_column(Text, default="")
    metrics_json: Mapped[str] = mapped_column(Text, default="{}")
    feature_names_json: Mapped[str] = mapped_column(Text, default="[]")
    coefficient_json: Mapped[str] = mapped_column(Text, default="[]")
    sample_count: Mapped[int] = mapped_column(Integer, default=0)
    positive_samples: Mapped[int] = mapped_column(Integer, default=0)
    negative_samples: Mapped[int] = mapped_column(Integer, default=0)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    trained_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
