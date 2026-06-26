from __future__ import annotations

from collections import Counter
from datetime import timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.models import IncidentCluster, NormalizedEvent
from backend.normalization.service import normalize_timestamp


def build_analytics_summary(
    db: Session,
    start_time: str | None = None,
    end_time: str | None = None,
    artifact_type: str | None = None,
    user: str | None = None,
    host: str | None = None,
    min_score: float | None = None,
    severity: str | None = None,
    query: str | None = None,
) -> dict[str, Any]:
    events = list(
        db.execute(
            select(NormalizedEvent)
            .where(NormalizedEvent.duplicate_of.is_(None))
            .order_by(NormalizedEvent.timestamp.asc(), NormalizedEvent.artifact_type.asc(), NormalizedEvent.event_id.asc())
        )
        .scalars()
        .all()
    )
    filtered_events = _filter_events(
        events,
        start_time=start_time,
        end_time=end_time,
        artifact_type=artifact_type,
        user=user,
        host=host,
        min_score=min_score,
        severity=severity,
        query=query,
    )
    clusters = _filter_clusters(db, filtered_events)

    severity_counts = Counter(event.severity for event in filtered_events)
    artifact_counts = Counter(event.artifact_type for event in filtered_events)
    process_counts = Counter(event.process for event in filtered_events if event.process)
    host_counts = Counter(event.host for event in filtered_events if event.host)
    user_counts = Counter(event.user for event in filtered_events if event.user)
    score_bands = Counter(_score_band(event.score) for event in filtered_events)

    timeline_buckets = Counter(
        event.timestamp.astimezone(timezone.utc).strftime("%Y-%m-%d %H:00")
        for event in filtered_events
    )

    return {
        "total_events": len(filtered_events),
        "suspicious_events": sum(1 for event in filtered_events if event.score >= 50),
        "cluster_count": len(clusters),
        "unique_hosts": len(host_counts),
        "unique_users": len(user_counts),
        "severity_counts": dict(sorted(severity_counts.items())),
        "artifact_counts": dict(sorted(artifact_counts.items())),
        "score_bands": {band: score_bands.get(band, 0) for band in ["0-24", "25-49", "50-74", "75-100"]},
        "top_processes": _top_counter(process_counts, 10),
        "top_hosts": _top_counter(host_counts, 8),
        "top_users": _top_counter(user_counts, 8),
        "timeline_activity": [
            {"bucket": bucket, "count": count}
            for bucket, count in sorted(timeline_buckets.items())[-24:]
        ],
        "clusters": [
            {
                "cluster_id": cluster.cluster_id,
                "label": cluster.label,
                "score": cluster.score,
                "event_count": cluster.event_count,
                "summary": cluster.summary,
            }
            for cluster in clusters[:10]
        ],
    }


def _filter_events(
    events: list[NormalizedEvent],
    *,
    start_time: str | None,
    end_time: str | None,
    artifact_type: str | None,
    user: str | None,
    host: str | None,
    min_score: float | None,
    severity: str | None,
    query: str | None,
) -> list[NormalizedEvent]:
    start = normalize_timestamp(start_time) if start_time else None
    end = normalize_timestamp(end_time) if end_time else None
    lowered_query = (query or "").strip().lower()

    filtered: list[NormalizedEvent] = []
    for event in events:
        if start and event.timestamp < start:
            continue
        if end and event.timestamp > end:
            continue
        if artifact_type and event.artifact_type != artifact_type:
            continue
        if user and event.user != user:
            continue
        if host and event.host != host:
            continue
        if severity and event.severity != severity:
            continue
        if min_score is not None and event.score < min_score:
            continue
        if lowered_query and lowered_query not in " ".join(
            [
                event.process or "",
                event.action or "",
                event.target or "",
                event.value or "",
            ]
        ).lower():
            continue
        filtered.append(event)
    return filtered


def _filter_clusters(db: Session, events: list[NormalizedEvent]) -> list[IncidentCluster]:
    cluster_ids = sorted({event.cluster_id for event in events if event.cluster_id is not None})
    if not cluster_ids:
        return []
    return list(
        db.execute(select(IncidentCluster).where(IncidentCluster.cluster_id.in_(cluster_ids)).order_by(IncidentCluster.score.desc()))
        .scalars()
        .all()
    )


def _top_counter(counter: Counter[str], limit: int) -> list[dict[str, Any]]:
    return [{"label": label, "count": count} for label, count in counter.most_common(limit)]


def _score_band(score: float) -> str:
    if score >= 75:
        return "75-100"
    if score >= 50:
        return "50-74"
    if score >= 25:
        return "25-49"
    return "0-24"
