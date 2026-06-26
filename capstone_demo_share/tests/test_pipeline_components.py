from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from backend.database import SessionLocal
from backend.models import NormalizedEvent
from backend.normalization.dedupe import deduplicate_events
from backend.normalization.service import normalize_parsed_events
from backend.parsers.base import ParsedEvent
from backend.scoring.service import score_all_events
from backend.timeline.merger import kway_merge_event_streams


def _parsed_event(ts: datetime, process: str, action: str, target: str, artifact_type: str = "prefetch") -> ParsedEvent:
    return ParsedEvent(
        timestamp=ts,
        artifact_type=artifact_type,
        source_path="C:/evidence/sample.bin",
        host="host-a",
        user="analyst",
        process=process,
        action=action,
        target=target,
        value="value",
        severity="high",
        confidence=0.9,
        raw_json={"field": "value"},
        evidence_hash=f"hash-{ts.timestamp()}-{process}-{action}-{target}",
        parser_name=f"{artifact_type}_parser",
    )


def test_normalization_and_dedup_preserve_single_canonical_event():
    ts = datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc)
    events = normalize_parsed_events([
        _parsed_event(ts, "evil.exe", "prefetch_execution", "C:/tmp/evil.exe"),
        _parsed_event(ts, "evil.exe", "prefetch_execution", "C:/tmp/evil.exe"),
    ])
    with SessionLocal() as db:
        accepted, duplicates = deduplicate_events(db, events)
        assert duplicates == 1
        assert len(accepted) == 1
        db.add(NormalizedEvent(**accepted[0]))
        db.commit()
        stored = db.get(NormalizedEvent, accepted[0]["event_id"])
        payload = json.loads(stored.raw_json)
        assert "C:/evidence/sample.bin" in payload["provenance"]


def test_kway_merge_orders_stably_by_timestamp_artifact_event_id():
    ts = datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc)
    first = NormalizedEvent(
        event_id="b",
        timestamp=ts,
        artifact_type="prefetch",
        source_path="a",
        host="h",
        user="u",
        process="p",
        action="a",
        target="t",
        value="v",
        severity="low",
        confidence=1.0,
        raw_json="{}",
        evidence_hash="h1",
        parser_name="prefetch_parser",
    )
    second = NormalizedEvent(
        event_id="a",
        timestamp=ts,
        artifact_type="evtx",
        source_path="a",
        host="h",
        user="u",
        process="p",
        action="a",
        target="t",
        value="v",
        severity="low",
        confidence=1.0,
        raw_json="{}",
        evidence_hash="h2",
        parser_name="evtx_parser",
    )
    merged = kway_merge_event_streams([[first], [second]])
    assert [event.event_id for event in merged] == ["a", "b"]


def test_scoring_returns_human_readable_explanations():
    base = datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc)
    with SessionLocal() as db:
        rows = normalize_parsed_events(
            [
                _parsed_event(base - timedelta(minutes=4), "chrome.exe", "download", "C:/Users/u/Downloads/evil.exe", "browser_history"),
                _parsed_event(base, "EVILTOOL.EXE", "prefetch_execution", "C:/Users/u/Downloads/evil.exe", "prefetch"),
                _parsed_event(base + timedelta(minutes=2), "registry", "registry_persistence_set", r"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\evil", "registry"),
            ]
        )
        for row in rows:
            db.add(NormalizedEvent(**row))
        db.commit()
        count = score_all_events(db)
        db.commit()
        assert count == 3
        scored = db.get(NormalizedEvent, rows[1]["event_id"])
        reasons = json.loads(scored.score_reasons)
        assert scored.score > 50
        assert any("Execution-related evidence" in reason or "Persistence indicator" in reason for reason in reasons)
