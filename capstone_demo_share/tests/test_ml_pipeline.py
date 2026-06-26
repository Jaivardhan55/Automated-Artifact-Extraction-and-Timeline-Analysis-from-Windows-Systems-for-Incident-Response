from __future__ import annotations

from datetime import datetime, timedelta, timezone

from backend.database import SessionLocal
from backend.ml.dataset import generate_synthetic_dataset, load_dataset_rows
from backend.ml.service import get_model_status, predict_events, train_model
from backend.models import NormalizedEvent
from backend.normalization.service import normalize_parsed_events
from backend.parsers.base import ParsedEvent
from backend.reporting import service as reporting_service
from backend.reporting.service import generate_investigation_report
from backend.scoring.features import build_scoring_context, extract_event_features
from backend.scoring.service import score_all_events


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


def test_feature_extraction_produces_expected_flags():
    base = datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc)
    rows = normalize_parsed_events(
        [
            _parsed_event(base - timedelta(minutes=4), "chrome.exe", "download", "C:/Users/u/Downloads/evil.exe", "browser_history"),
            _parsed_event(base, "eviltool.exe", "prefetch_execution", "C:/Users/u/Downloads/evil.exe", "prefetch"),
            _parsed_event(base + timedelta(minutes=2), "reg.exe", "registry_persistence_set", r"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\evil", "registry"),
        ]
    )
    events = [NormalizedEvent(**row) for row in rows]
    context = build_scoring_context(events)
    features = extract_event_features(events[1], context)
    assert features["execution_flag"] == 1.0
    assert features["source_type_external"] == 1.0
    assert features["temporal_chain_strength"] > 0.0


def test_dataset_generator_is_deterministic_and_labeled():
    first = generate_synthetic_dataset(seed=2026, suspicious_chains=4, normal_chains=5)
    second = generate_synthetic_dataset(seed=2026, suspicious_chains=4, normal_chains=5)
    first_rows = load_dataset_rows(first["dataset_path"])
    second_rows = load_dataset_rows(second["dataset_path"])
    assert first["records"] == second["records"]
    assert first_rows[0]["file_hashes"]["sha256"] == second_rows[0]["file_hashes"]["sha256"]
    assert {row["label"] for row in first_rows} == {0, 1}


def test_ml_training_and_prediction_pipeline():
    dataset = generate_synthetic_dataset(seed=404, suspicious_chains=8, normal_chains=10)
    trained = train_model(dataset_path=dataset["dataset_path"], seed=404)
    assert trained["metrics"]["accuracy"] >= 0.6
    status = get_model_status()
    assert status["status"] == "trained"

    base = datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc)
    with SessionLocal() as db:
        rows = normalize_parsed_events(
            [
                _parsed_event(base - timedelta(minutes=3), "chrome.exe", "download", "C:/Users/u/Downloads/runme.exe", "browser_history"),
                _parsed_event(base, "runme.exe", "prefetch_execution", "C:/Users/u/Downloads/runme.exe", "prefetch"),
                _parsed_event(base + timedelta(minutes=2), "reg.exe", "registry_persistence_set", r"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\runme", "registry"),
            ]
        )
        for row in rows:
            db.add(NormalizedEvent(**row))
        db.commit()
        score_all_events(db, apply_optional_ml=True)
        db.commit()

    predictions = predict_events(limit=5)
    assert predictions["predictions"]
    assert predictions["predictions"][0]["ml_score"] >= 0


def test_report_falls_back_when_gemini_returns_none(monkeypatch):
    monkeypatch.setattr(reporting_service, "generate_with_gemini", lambda prompt: None)
    base = datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc)
    with SessionLocal() as db:
        rows = normalize_parsed_events([
            _parsed_event(base, "chrome.exe", "download", "C:/Users/u/Downloads/evil.exe", "browser_history")
        ])
        for row in rows:
            db.add(NormalizedEvent(**row))
        db.commit()
        score_all_events(db, apply_optional_ml=False)
        report = generate_investigation_report(db)
        assert report["generated_by"] == "fallback"
        assert "Executive Summary" in report["content_markdown"]
