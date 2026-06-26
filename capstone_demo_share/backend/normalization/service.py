from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

from backend.parsers.base import ParsedEvent
from shared.constants import ARTIFACT_TYPES, SEVERITIES


def normalize_parsed_events(events: list[ParsedEvent]) -> list[dict]:
    normalized: list[dict] = []
    for event in events:
        ts = event.timestamp.astimezone(timezone.utc) if event.timestamp.tzinfo else event.timestamp.replace(tzinfo=timezone.utc)
        artifact_type = event.artifact_type if event.artifact_type in ARTIFACT_TYPES else "evtx"
        severity = event.severity if event.severity in SEVERITIES else "low"
        host = (event.host or "unknown-host").strip() or "unknown-host"
        user = (event.user or "unknown-user").strip() or "unknown-user"
        process = (event.process or "unknown-process").strip() or "unknown-process"
        action = (event.action or f"{artifact_type}_observed").strip() or f"{artifact_type}_observed"
        target = (event.target or event.source_path or "unknown-target").strip() or "unknown-target"
        value = (event.value or "").strip()
        raw_json = event.raw_json or {}
        provenance = sorted(set((raw_json.get("provenance") or []) + [event.source_path]))
        wrapped_raw = {"parser_payload": raw_json, "provenance": provenance}
        evidence_hash = event.evidence_hash or hashlib.sha256(
            f"{ts.isoformat()}|{artifact_type}|{process}|{action}|{target}|{value}".encode("utf-8", errors="ignore")
        ).hexdigest()
        event_id = hashlib.sha256(
            (
                f"{ts.isoformat()}|{artifact_type}|{event.source_path}|{host}|{user}|"
                f"{process}|{action}|{target}|{value}|{evidence_hash}|{event.parser_name}"
            ).encode("utf-8", errors="ignore")
        ).hexdigest()[:32]
        normalized.append(
            {
                "event_id": event_id,
                "timestamp": ts,
                "artifact_type": artifact_type,
                "source_path": event.source_path,
                "host": host,
                "user": user,
                "process": process,
                "action": action,
                "target": target,
                "value": value,
                "severity": severity,
                "confidence": max(0.0, min(float(event.confidence or 0.0), 1.0)),
                "raw_json": json.dumps(wrapped_raw, ensure_ascii=True),
                "evidence_hash": evidence_hash,
                "parser_name": event.parser_name or f"{artifact_type}_parser",
                "heuristic_score": 0.0,
                "score": 0.0,
                "score_reasons": json.dumps(["Event normalized and awaiting scoring."], ensure_ascii=True),
                "score_features": json.dumps({}, ensure_ascii=True),
                "feature_contributions": json.dumps([], ensure_ascii=True),
                "ml_probability": None,
                "ml_score": 0.0,
                "ml_explanation": json.dumps([], ensure_ascii=True),
                "cluster_id": None,
                "duplicate_of": None,
            }
        )
    return normalized


def normalize_timestamp(value: datetime | str) -> datetime:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
    parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return parsed.astimezone(timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
