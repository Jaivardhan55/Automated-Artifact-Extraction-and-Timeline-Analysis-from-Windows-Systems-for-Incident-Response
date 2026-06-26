from __future__ import annotations

import csv
import io
import json
from datetime import timezone
from typing import Any

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from backend.models import NormalizedEvent
from backend.normalization.service import normalize_timestamp
from backend.timeline.merger import kway_merge_event_streams


def build_timeline_page(
    db: Session,
    page: int = 1,
    page_size: int = 100,
    start_time: str | None = None,
    end_time: str | None = None,
    artifact_type: str | None = None,
    user: str | None = None,
    host: str | None = None,
    min_score: float | None = None,
    severity: str | None = None,
    query: str | None = None,
) -> dict[str, Any]:
    events = _load_filtered_events(db, start_time, end_time, artifact_type, user, host, min_score, severity, query)
    streams_by_parser: dict[str, list[NormalizedEvent]] = {}
    for event in events:
        streams_by_parser.setdefault(event.parser_name, []).append(event)

    merged = kway_merge_event_streams(
        [sorted(stream, key=lambda row: (row.timestamp, row.artifact_type, row.event_id)) for stream in streams_by_parser.values()]
    )
    safe_page = max(page, 1)
    safe_size = max(min(page_size, 500), 1)
    start = (safe_page - 1) * safe_size
    page_events = merged[start : start + safe_size]
    return {"total": len(merged), "page": safe_page, "page_size": safe_size, "items": [event_to_dict(event) for event in page_events]}


def export_timeline_csv(db: Session, **filters: Any) -> str:
    page = build_timeline_page(db, page=1, page_size=50000, **filters)
    buffer = io.StringIO()
    writer = csv.DictWriter(
        buffer,
        fieldnames=[
            "event_id",
            "timestamp",
            "artifact_type",
            "source_path",
            "host",
            "user",
            "process",
            "action",
            "target",
            "value",
            "severity",
            "confidence",
            "score",
            "score_reasons",
            "cluster_id",
            "evidence_hash",
            "parser_name",
        ],
    )
    writer.writeheader()
    writer.writerows(page["items"])
    return buffer.getvalue()


def event_to_dict(event: NormalizedEvent) -> dict[str, Any]:
    try:
        raw_json = json.loads(event.raw_json or "{}")
    except json.JSONDecodeError:
        raw_json = {}
    try:
        score_reasons = json.loads(event.score_reasons or "[]")
    except json.JSONDecodeError:
        score_reasons = [event.score_reasons]
    timestamp = event.timestamp if event.timestamp.tzinfo else event.timestamp.replace(tzinfo=timezone.utc)
    ingested_at = event.ingested_at if event.ingested_at.tzinfo else event.ingested_at.replace(tzinfo=timezone.utc)
    return {
        "event_id": event.event_id,
        "timestamp": timestamp.astimezone(timezone.utc).isoformat(),
        "artifact_type": event.artifact_type,
        "source_path": event.source_path,
        "host": event.host,
        "user": event.user,
        "process": event.process,
        "action": event.action,
        "target": event.target,
        "value": event.value,
        "severity": event.severity,
        "confidence": event.confidence,
        "raw_json": raw_json,
        "evidence_hash": event.evidence_hash,
        "parser_name": event.parser_name,
        "heuristic_score": event.heuristic_score,
        "score": event.score,
        "score_reasons": score_reasons,
        "score_features": _safe_json(event.score_features, default={}),
        "feature_contributions": _safe_json(event.feature_contributions, default=[]),
        "ml_probability": event.ml_probability,
        "ml_score": event.ml_score,
        "ml_explanation": _safe_json(event.ml_explanation, default=[]),
        "cluster_id": event.cluster_id,
        "duplicate_of": event.duplicate_of,
        "ingested_at": ingested_at.astimezone(timezone.utc).isoformat(),
    }


def _load_filtered_events(
    db: Session,
    start_time: str | None,
    end_time: str | None,
    artifact_type: str | None,
    user: str | None,
    host: str | None,
    min_score: float | None,
    severity: str | None,
    query: str | None,
) -> list[NormalizedEvent]:
    conditions = [NormalizedEvent.duplicate_of.is_(None)]
    if start_time:
        conditions.append(NormalizedEvent.timestamp >= normalize_timestamp(start_time))
    if end_time:
        conditions.append(NormalizedEvent.timestamp <= normalize_timestamp(end_time))
    if artifact_type:
        conditions.append(NormalizedEvent.artifact_type == artifact_type)
    if user:
        conditions.append(NormalizedEvent.user == user)
    if host:
        conditions.append(NormalizedEvent.host == host)
    if min_score is not None:
        conditions.append(NormalizedEvent.score >= min_score)
    if severity:
        conditions.append(NormalizedEvent.severity == severity)
    if query:
        pattern = f"%{query}%"
        conditions.append(
            or_(
                NormalizedEvent.process.ilike(pattern),
                NormalizedEvent.action.ilike(pattern),
                NormalizedEvent.target.ilike(pattern),
                NormalizedEvent.value.ilike(pattern),
            )
        )

    statement = (
        select(NormalizedEvent)
        .where(and_(*conditions))
        .order_by(NormalizedEvent.timestamp.asc(), NormalizedEvent.artifact_type.asc(), NormalizedEvent.event_id.asc())
    )
    return list(db.execute(statement).scalars().all())


def _safe_json(payload: str | None, default: Any) -> Any:
    try:
        return json.loads(payload or json.dumps(default))
    except json.JSONDecodeError:
        return default
