from __future__ import annotations

from collections import Counter, defaultdict, deque
from datetime import timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from backend.clustering.vector_store import LocalVectorStore
from backend.models import IncidentCluster, NormalizedEvent, utcnow
from backend.timeline.service import event_to_dict


def rebuild_clusters(db: Session) -> list[dict]:
    events = list(
        db.execute(
            select(NormalizedEvent).where(NormalizedEvent.duplicate_of.is_(None)).order_by(NormalizedEvent.timestamp.asc())
        )
        .scalars()
        .all()
    )
    db.execute(delete(IncidentCluster))
    for event in events:
        event.cluster_id = None

    if not events:
        db.flush()
        return []

    vector_store = LocalVectorStore()
    payloads = [event_to_dict(event) for event in events]
    vector_store.fit(payloads)

    by_id = {event.event_id: event for event in events}
    adjacency: dict[str, set[str]] = defaultdict(set)
    for event, payload in zip(events, payloads):
        for peer_id, similarity in vector_store.search(payload, top_k=10):
            if peer_id == event.event_id or similarity < 0.2:
                continue
            peer = by_id[peer_id]
            if event.host != peer.host or event.user != peer.user:
                continue
            if abs(event.timestamp - peer.timestamp) > timedelta(hours=6):
                continue
            shared_entity = bool(set(_tokens(event.process, event.target, event.value)) & set(_tokens(peer.process, peer.target, peer.value)))
            if shared_entity or similarity >= 0.35:
                adjacency[event.event_id].add(peer_id)
                adjacency[peer_id].add(event.event_id)

    visited: set[str] = set()
    for event in events:
        if event.event_id in visited:
            continue
        component = _collect_component(event.event_id, adjacency, visited)
        members = sorted((by_id[event_id] for event_id in component), key=lambda row: (row.timestamp, row.artifact_type, row.event_id))
        cluster = IncidentCluster(
            label=_cluster_label(members),
            event_count=len(members),
            score=round(sum(member.score for member in members) / max(len(members), 1), 2),
            summary=_cluster_summary(members),
            updated_at=utcnow(),
        )
        db.add(cluster)
        db.flush()
        for member in members:
            member.cluster_id = cluster.cluster_id

    db.flush()
    return list_clusters(db)


def list_clusters(db: Session) -> list[dict]:
    clusters = list(db.execute(select(IncidentCluster).order_by(IncidentCluster.score.desc())).scalars().all())
    return [
        {
            "cluster_id": cluster.cluster_id,
            "label": cluster.label,
            "event_count": cluster.event_count,
            "score": cluster.score,
            "summary": cluster.summary,
            "events": [
                event_to_dict(event)
                for event in sorted(cluster.events, key=lambda row: (row.timestamp, row.artifact_type, row.event_id))
            ],
        }
        for cluster in clusters
    ]


def _collect_component(seed: str, adjacency: dict[str, set[str]], visited: set[str]) -> set[str]:
    component: set[str] = set()
    queue = deque([seed])
    visited.add(seed)
    while queue:
        current = queue.popleft()
        component.add(current)
        for peer in adjacency.get(current, set()):
            if peer not in visited:
                visited.add(peer)
                queue.append(peer)
    return component


def _tokens(*values: str) -> list[str]:
    tokens: list[str] = []
    for value in values:
        for token in str(value).lower().replace("\\", " ").replace("/", " ").replace("=", " ").split():
            if len(token) >= 3:
                tokens.append(token)
    return tokens


def _cluster_label(events: list[NormalizedEvent]) -> str:
    process = Counter(event.process for event in events if event.process).most_common(1)
    action = Counter(event.action for event in events if event.action).most_common(1)
    artifact = Counter(event.artifact_type for event in events if event.artifact_type).most_common(1)
    return f"{process[0][0] if process else 'unknown-process'} {action[0][0] if action else 'activity'} via {artifact[0][0] if artifact else 'artifact'}"


def _cluster_summary(events: list[NormalizedEvent]) -> str:
    if not events:
        return "No events in cluster."
    first, last = events[0], events[-1]
    top_event = max(events, key=lambda row: row.score)
    return (
        f"{len(events)} related events from {first.timestamp.isoformat()} to {last.timestamp.isoformat()} centered on "
        f"{top_event.process} -> {top_event.target} [{top_event.event_id} @ {top_event.timestamp.isoformat()}]."
    )
