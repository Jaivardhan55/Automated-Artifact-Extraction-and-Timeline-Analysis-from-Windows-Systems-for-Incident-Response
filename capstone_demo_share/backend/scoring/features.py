from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any

from backend.models import NormalizedEvent
from shared.constants import EXECUTION_KEYWORDS, PERSISTENCE_KEYWORDS, SUSPICIOUS_EXTENSIONS


ARTIFACT_WEIGHTS = {
    "shimcache": 22.0,
    "prefetch": 20.0,
    "registry": 18.0,
    "evtx": 15.0,
    "lnk": 10.0,
    "browser_history": 7.0,
    "usb_activity": 14.0,
}
SEVERITY_POINTS = {"low": 0.0, "medium": 8.0, "high": 18.0, "critical": 30.0}
HEURISTIC_COMPONENT_WEIGHTS = {
    "artifact_importance": 22.0,
    "severity_signal": 30.0,
    "persistence_indicator": 28.0,
    "execution_indicator": 18.0,
    "suspicious_extension": 15.0,
    "rarity": 20.0,
    "temporal_chaining": 20.0,
    "source_type": 8.0,
    "parser_confidence": 10.0,
}
ML_FEATURE_NAMES = [
    "heuristic_score",
    "execution_flag",
    "persistence_flag",
    "rarity",
    "source_type_external",
    "temporal_chain_strength",
    "artifact_weight",
    "cluster_size_normalized",
    "frequency",
    "parser_confidence",
    "severity_signal",
    "suspicious_extension_flag",
]


@dataclass(slots=True)
class ScoringContext:
    process_counts: Counter[str]
    target_counts: Counter[str]
    grouped_events: dict[tuple[str, str], list[NormalizedEvent]]
    cluster_sizes: dict[str, int]
    total_events: int


def build_scoring_context(events: list[NormalizedEvent]) -> ScoringContext:
    process_counts = Counter((event.process or "").lower() for event in events)
    target_counts = Counter((event.target or "").lower() for event in events)
    grouped_events: dict[tuple[str, str], list[NormalizedEvent]] = defaultdict(list)
    cluster_sizes: dict[str, int] = {}
    per_cluster_counts = Counter(event.cluster_id for event in events if event.cluster_id is not None)
    for event in events:
        grouped_events[(event.host, event.user)].append(event)
        cluster_sizes[event.event_id] = per_cluster_counts.get(event.cluster_id, 1) if event.cluster_id is not None else 1
    for related in grouped_events.values():
        related.sort(key=lambda item: (item.timestamp, item.artifact_type, item.event_id))
    return ScoringContext(
        process_counts=process_counts,
        target_counts=target_counts,
        grouped_events=grouped_events,
        cluster_sizes=cluster_sizes,
        total_events=max(len(events), 1),
    )


def extract_event_features(event: NormalizedEvent, context: ScoringContext) -> dict[str, float]:
    execution_flag = 1.0 if _contains_keywords(f"{event.action} {event.process} {event.target}", EXECUTION_KEYWORDS) else 0.0
    persistence_flag = 1.0 if _contains_keywords(f"{event.action} {event.target} {event.value}", PERSISTENCE_KEYWORDS) else 0.0
    suspicious_extension = 1.0 if Path(event.target or "").suffix.lower() in SUSPICIOUS_EXTENSIONS else 0.0
    process_count = context.process_counts.get((event.process or "").lower(), 0)
    target_count = context.target_counts.get((event.target or "").lower(), 0)
    process_rarity = 1.0 - min(process_count / context.total_events, 1.0)
    target_rarity = 1.0 - min(target_count / context.total_events, 1.0)
    temporal_chain_strength = _temporal_chain_strength(event, context.grouped_events.get((event.host, event.user), []))
    cluster_size = float(context.cluster_sizes.get(event.event_id, 1))
    source_type_external = 1.0 if _is_external_source(event) else 0.0
    frequency = max(process_count, target_count) / context.total_events
    artifact_weight = ARTIFACT_WEIGHTS.get(event.artifact_type, 5.0)

    return {
        "artifact_weight": round(artifact_weight, 4),
        "artifact_importance": round(min(artifact_weight / max(ARTIFACT_WEIGHTS.values()), 1.0), 4),
        "execution_flag": execution_flag,
        "persistence_flag": persistence_flag,
        "suspicious_extension_flag": suspicious_extension,
        "rarity": round((process_rarity + target_rarity) / 2.0, 4),
        "temporal_chain_strength": round(temporal_chain_strength, 4),
        "source_type_external": source_type_external,
        "source_type_internal": round(1.0 - source_type_external, 4),
        "parser_confidence": round(max(0.0, min(float(event.confidence or 0.0), 1.0)), 4),
        "severity_signal": round(SEVERITY_POINTS.get(event.severity, 0.0) / max(SEVERITY_POINTS.values()), 4),
        "cluster_size": round(cluster_size, 4),
        "cluster_size_normalized": round(min(cluster_size / 10.0, 1.0), 4),
        "frequency": round(frequency, 4),
    }


def build_heuristic_contributions(event: NormalizedEvent, features: dict[str, float]) -> tuple[float, list[str], list[dict[str, Any]]]:
    components = [
        _contribution(
            "artifact_importance",
            features["artifact_weight"],
            HEURISTIC_COMPONENT_WEIGHTS["artifact_importance"],
            features["artifact_weight"],
            f"{event.artifact_type} artifacts have baseline forensic value (+{features['artifact_weight']:.0f}).",
        ),
        _contribution(
            "severity_signal",
            features["severity_signal"],
            HEURISTIC_COMPONENT_WEIGHTS["severity_signal"],
            SEVERITY_POINTS.get(event.severity, 0.0),
            f"Parser severity '{event.severity}' contributes {SEVERITY_POINTS.get(event.severity, 0.0):.0f} points.",
        ),
        _contribution(
            "persistence_indicator",
            features["persistence_flag"],
            HEURISTIC_COMPONENT_WEIGHTS["persistence_indicator"],
            round(features["persistence_flag"] * HEURISTIC_COMPONENT_WEIGHTS["persistence_indicator"], 2),
            "Persistence indicator detected in registry/LNK/shimcache fields (+28).",
        ),
        _contribution(
            "execution_indicator",
            features["execution_flag"],
            HEURISTIC_COMPONENT_WEIGHTS["execution_indicator"],
            round(features["execution_flag"] * HEURISTIC_COMPONENT_WEIGHTS["execution_indicator"], 2),
            "Execution-related evidence observed (+18).",
        ),
        _contribution(
            "suspicious_extension",
            features["suspicious_extension_flag"],
            HEURISTIC_COMPONENT_WEIGHTS["suspicious_extension"],
            round(features["suspicious_extension_flag"] * HEURISTIC_COMPONENT_WEIGHTS["suspicious_extension"], 2),
            f"Suspicious executable/script extension '{Path(event.target or '').suffix.lower() or 'n/a'}' in target (+15).",
        ),
        _contribution(
            "rarity",
            features["rarity"],
            HEURISTIC_COMPONENT_WEIGHTS["rarity"],
            round(features["rarity"] * HEURISTIC_COMPONENT_WEIGHTS["rarity"], 2),
            f"Rare process/target patterns in current case data contribute {round(features['rarity'] * HEURISTIC_COMPONENT_WEIGHTS['rarity'], 2):.1f} points.",
        ),
        _contribution(
            "temporal_chaining",
            features["temporal_chain_strength"],
            HEURISTIC_COMPONENT_WEIGHTS["temporal_chaining"],
            round(features["temporal_chain_strength"] * HEURISTIC_COMPONENT_WEIGHTS["temporal_chaining"], 2),
            "Nearby download/execution/persistence events suggest a chained incident sequence (+20).",
        ),
        _contribution(
            "source_type",
            features["source_type_external"],
            HEURISTIC_COMPONENT_WEIGHTS["source_type"],
            round(features["source_type_external"] * HEURISTIC_COMPONENT_WEIGHTS["source_type"], 2),
            "External or removable evidence source increases investigative priority (+8).",
        ),
        _contribution(
            "parser_confidence",
            features["parser_confidence"],
            HEURISTIC_COMPONENT_WEIGHTS["parser_confidence"],
            round(features["parser_confidence"] * HEURISTIC_COMPONENT_WEIGHTS["parser_confidence"], 2),
            f"Parser confidence adds {features['parser_confidence'] * HEURISTIC_COMPONENT_WEIGHTS['parser_confidence']:.1f} points.",
        ),
    ]
    score = round(min(sum(item["points"] for item in components), 100.0), 2)
    ordered = sorted(components, key=lambda item: item["points"], reverse=True)
    reasons = [item["reason"] for item in ordered if item["points"] > 0]
    return score, reasons or ["Event retained with default low-risk baseline score."], ordered


def build_ml_feature_row(features: dict[str, float], heuristic_score: float) -> dict[str, float]:
    return {
        "heuristic_score": round(heuristic_score, 4),
        "execution_flag": features["execution_flag"],
        "persistence_flag": features["persistence_flag"],
        "rarity": features["rarity"],
        "source_type_external": features["source_type_external"],
        "temporal_chain_strength": features["temporal_chain_strength"],
        "artifact_weight": features["artifact_weight"],
        "cluster_size_normalized": features["cluster_size_normalized"],
        "frequency": features["frequency"],
        "parser_confidence": features["parser_confidence"],
        "severity_signal": features["severity_signal"],
        "suspicious_extension_flag": features["suspicious_extension_flag"],
    }


def _contains_keywords(text: str, keywords: list[str]) -> bool:
    lowered = (text or "").lower()
    return any(keyword in lowered for keyword in keywords)


def _is_external_source(event: NormalizedEvent) -> bool:
    lowered = " ".join(
        [
            str(event.artifact_type or "").lower(),
            str(event.source_path or "").lower(),
            str(event.target or "").lower(),
            str(event.value or "").lower(),
        ]
    )
    external_tokens = [
        "downloads",
        "usb",
        "removable",
        "browser_history",
        "http://",
        "https://",
        "e:\\",
        "f:\\",
        "g:\\",
    ]
    return any(token in lowered for token in external_tokens)


def _temporal_chain_strength(event: NormalizedEvent, related_events: list[NormalizedEvent]) -> float:
    left = event.timestamp - timedelta(minutes=10)
    right = event.timestamp + timedelta(minutes=10)
    nearby = [
        peer
        for peer in related_events
        if peer.event_id != event.event_id and left <= peer.timestamp <= right
    ]
    family_text = " | ".join(f"{peer.action} {peer.artifact_type}".lower() for peer in nearby)
    has_download = "download" in family_text or "browser_history" in family_text
    has_execution = "prefetch" in family_text or "execution" in family_text or "process_start" in family_text
    has_persistence = "registry" in family_text or "shimcache" in family_text or "runonce" in family_text or "startup" in family_text
    strength = sum([1.0 if has_download else 0.0, 1.0 if has_execution else 0.0, 1.0 if has_persistence else 0.0]) / 3.0
    return min(max(strength, 0.0), 1.0)


def _contribution(name: str, value: float, weight: float, points: float, reason: str) -> dict[str, Any]:
    return {
        "feature": name,
        "value": round(float(value), 4),
        "weight": round(float(weight), 4),
        "points": round(float(points), 4),
        "reason": reason,
    }
