from __future__ import annotations

import hashlib
import json
from datetime import timedelta
from difflib import SequenceMatcher
from math import sqrt

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.models import NormalizedEvent
from backend.normalization.service import normalize_timestamp


def deduplicate_events(db: Session, normalized_events: list[dict]) -> tuple[list[dict], int]:
    accepted: list[dict] = []
    duplicate_count = 0

    existing = db.execute(select(NormalizedEvent)).scalars().all()
    exact_index = {_exact_key_from_model(event): event for event in existing}
    fuzzy_pool = list(existing)

    for event in sorted(normalized_events, key=lambda item: (item["timestamp"], item["artifact_type"], item["event_id"])):
        exact_key = _exact_key_from_dict(event)
        canonical = exact_index.get(exact_key)
        if canonical:
            _append_provenance(canonical, event["source_path"])
            duplicate_count += 1
            continue

        fuzzy_match = _find_fuzzy_match(event, fuzzy_pool)
        if fuzzy_match:
            _append_provenance(fuzzy_match, event["source_path"])
            duplicate_count += 1
            continue

        accepted.append(event)
        shadow = NormalizedEvent(**event)
        exact_index[exact_key] = shadow
        fuzzy_pool.append(shadow)

    if duplicate_count:
        db.flush()
    return accepted, duplicate_count


def _exact_key_from_dict(event: dict) -> str:
    payload = "|".join(
        [
            normalize_timestamp(event["timestamp"]).isoformat(),
            event["artifact_type"],
            event["host"],
            event["user"],
            event["process"],
            event["action"],
            event["target"],
            event["value"],
            event["parser_name"],
        ]
    )
    return hashlib.sha256(payload.encode("utf-8", errors="ignore")).hexdigest()


def _exact_key_from_model(event: NormalizedEvent) -> str:
    payload = "|".join(
        [
            normalize_timestamp(event.timestamp).isoformat(),
            event.artifact_type,
            event.host,
            event.user,
            event.process,
            event.action,
            event.target,
            event.value,
            event.parser_name,
        ]
    )
    return hashlib.sha256(payload.encode("utf-8", errors="ignore")).hexdigest()


def _find_fuzzy_match(event: dict, existing: list[NormalizedEvent]) -> NormalizedEvent | None:
    for candidate in existing:
        if candidate.artifact_type != event["artifact_type"]:
            continue
        if candidate.host != event["host"] or candidate.user != event["user"]:
            continue
        if abs(normalize_timestamp(candidate.timestamp) - normalize_timestamp(event["timestamp"])) > timedelta(seconds=2):
            continue
        process_similarity = SequenceMatcher(None, candidate.process.lower(), event["process"].lower()).ratio()
        action_similarity = SequenceMatcher(None, candidate.action.lower(), event["action"].lower()).ratio()
        if process_similarity < 0.88 or action_similarity < 0.88:
            continue
        text_a = f"{candidate.process}|{candidate.action}|{candidate.target}|{candidate.value}".lower()
        text_b = f"{event['process']}|{event['action']}|{event['target']}|{event['value']}".lower()
        overlap = _token_overlap(text_a, text_b)
        cosine = _token_cosine_similarity(text_a, text_b)
        sequence = SequenceMatcher(None, text_a, text_b).ratio()
        similarity = max(sequence, (overlap + cosine) / 2.0)
        if similarity >= 0.9:
            return candidate
    return None


def _append_provenance(canonical: NormalizedEvent, source_path: str) -> None:
    try:
        payload = json.loads(canonical.raw_json or "{}")
    except json.JSONDecodeError:
        payload = {"parser_payload": {}, "provenance": []}
    payload["provenance"] = sorted(set((payload.get("provenance") or []) + [source_path]))
    canonical.raw_json = json.dumps(payload, ensure_ascii=True)


def _token_overlap(text_a: str, text_b: str) -> float:
    tokens_a = set(_tokenize(text_a))
    tokens_b = set(_tokenize(text_b))
    if not tokens_a or not tokens_b:
        return 0.0
    return len(tokens_a & tokens_b) / len(tokens_a | tokens_b)


def _token_cosine_similarity(text_a: str, text_b: str) -> float:
    freq_a = _term_frequencies(text_a)
    freq_b = _term_frequencies(text_b)
    if not freq_a or not freq_b:
        return 0.0
    shared = set(freq_a) & set(freq_b)
    numerator = sum(freq_a[token] * freq_b[token] for token in shared)
    denominator = sqrt(sum(value * value for value in freq_a.values())) * sqrt(sum(value * value for value in freq_b.values()))
    return numerator / denominator if denominator else 0.0


def _term_frequencies(text: str) -> dict[str, int]:
    frequencies: dict[str, int] = {}
    for token in _tokenize(text):
        frequencies[token] = frequencies.get(token, 0) + 1
    return frequencies


def _tokenize(text: str) -> list[str]:
    return [token for token in text.replace("\\", " ").replace("/", " ").replace("|", " ").replace("=", " ").split() if len(token) >= 3]
