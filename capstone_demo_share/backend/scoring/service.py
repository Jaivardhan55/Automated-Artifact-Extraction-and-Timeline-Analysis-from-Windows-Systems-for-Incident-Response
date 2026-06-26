from __future__ import annotations

import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.ml.service import predict_feature_rows
from backend.models import NormalizedEvent
from backend.scoring.features import (
    build_heuristic_contributions,
    build_ml_feature_row,
    build_scoring_context,
    extract_event_features,
)


def score_all_events(db: Session, apply_optional_ml: bool = True) -> int:
    events = list(db.execute(select(NormalizedEvent).where(NormalizedEvent.duplicate_of.is_(None))).scalars().all())
    context = build_scoring_context(events)
    ml_rows: list[dict[str, float]] = []
    event_order: list[NormalizedEvent] = []

    for event in events:
        features = extract_event_features(event, context)
        heuristic_score, reasons, contributions = build_heuristic_contributions(event, features)
        event.heuristic_score = heuristic_score
        event.score = heuristic_score
        event.score_reasons = json.dumps(reasons, ensure_ascii=True)
        event.score_features = json.dumps(features, ensure_ascii=True)
        event.feature_contributions = json.dumps(contributions, ensure_ascii=True)
        event.ml_probability = None
        event.ml_score = 0.0
        event.ml_explanation = json.dumps([], ensure_ascii=True)
        ml_rows.append(build_ml_feature_row(features, heuristic_score))
        event_order.append(event)

    if apply_optional_ml:
        predictions = predict_feature_rows(ml_rows)
        if predictions:
            for event, prediction in zip(event_order, predictions, strict=True):
                adjustment = _ml_adjustment(event.heuristic_score, prediction["ml_score"])
                event.ml_probability = prediction["ml_probability"]
                event.ml_score = prediction["ml_score"]
                event.ml_explanation = json.dumps(prediction["ml_explanation"], ensure_ascii=True)
                event.score = round(max(0.0, min(event.heuristic_score + adjustment, 100.0)), 2)
                reasons = json.loads(event.score_reasons or "[]")
                reasons.append(
                    f"Optional ML layer estimated suspicious probability {prediction['ml_probability']:.2f} and adjusted the final score by {adjustment:+.1f}."
                )
                event.score_reasons = json.dumps(reasons, ensure_ascii=True)

    db.flush()
    return len(events)


def _ml_adjustment(heuristic_score: float, ml_score: float) -> float:
    return round((ml_score - heuristic_score) * 0.25, 2)
