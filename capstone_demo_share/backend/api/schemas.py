from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class PathIngestRequest(BaseModel):
    path: str


class MLDatasetGenerateRequest(BaseModel):
    seed: int = 1337
    suspicious_chains: int = 120
    normal_chains: int = 180
    target_size_mb: int | None = None


class MLTrainRequest(BaseModel):
    dataset_path: str | None = None
    seed: int = 1337
    suspicious_chains: int = 120
    normal_chains: int = 180
    target_size_mb: int | None = None


class MLPredictRequest(BaseModel):
    event_ids: list[str] | None = None
    limit: int = 25


class TimelineQuery(BaseModel):
    page: int = 1
    page_size: int = 100
    start_time: str | None = None
    end_time: str | None = None
    artifact_type: str | None = None
    user: str | None = None
    host: str | None = None
    min_score: float | None = None
    severity: str | None = None
    query: str | None = None


class EventResponse(BaseModel):
    event_id: str
    timestamp: str
    artifact_type: str
    source_path: str
    host: str
    user: str
    process: str
    action: str
    target: str
    value: str
    severity: str
    confidence: float
    raw_json: dict[str, Any] = Field(default_factory=dict)
    evidence_hash: str
    parser_name: str
    heuristic_score: float
    score: float
    score_reasons: list[str]
    score_features: dict[str, Any] = Field(default_factory=dict)
    feature_contributions: list[dict[str, Any]] = Field(default_factory=list)
    ml_probability: float | None = None
    ml_score: float = 0.0
    ml_explanation: list[dict[str, Any]] = Field(default_factory=list)
    cluster_id: int | None = None
    duplicate_of: str | None = None
    ingested_at: str
