from __future__ import annotations

import json
import pickle
from datetime import datetime
from datetime import timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

from backend.database import SessionLocal
from backend.ml.dataset import DATASET_DIR, generate_synthetic_dataset, load_dataset_rows
from backend.models import MLModelState, NormalizedEvent, utcnow
from backend.scoring.features import (
    ML_FEATURE_NAMES,
    build_heuristic_contributions,
    build_ml_feature_row,
    build_scoring_context,
    extract_event_features,
)


MODEL_PATH = Path("backend/storage/ml_model.pkl").resolve()


def generate_dataset(
    seed: int = 1337,
    suspicious_chains: int = 120,
    normal_chains: int = 180,
    target_size_mb: int | None = None,
) -> dict[str, Any]:
    return generate_synthetic_dataset(
        seed=seed,
        suspicious_chains=suspicious_chains,
        normal_chains=normal_chains,
        target_size_mb=target_size_mb,
    )


def train_model(
    dataset_path: str | None = None,
    seed: int = 1337,
    suspicious_chains: int = 120,
    normal_chains: int = 180,
    target_size_mb: int | None = None,
    algorithm: str = "logistic_regression",
) -> dict[str, Any]:
    if algorithm != "logistic_regression":
        raise ValueError("Only logistic_regression is currently supported for stable demo operation.")

    dataset_info = (
        generate_synthetic_dataset(
            seed=seed,
            suspicious_chains=suspicious_chains,
            normal_chains=normal_chains,
            target_size_mb=target_size_mb,
        )
        if not dataset_path
        else {"dataset_path": dataset_path}
    )
    dataset_path_value = dataset_info["dataset_path"]
    rows = load_dataset_rows(dataset_path_value)
    if len(rows) < 20:
        raise ValueError("Synthetic dataset is too small to train a stable model.")

    matrix_rows, labels = _build_training_matrix(rows)
    x_train, x_test, y_train, y_test = train_test_split(
        matrix_rows,
        labels,
        test_size=0.25,
        random_state=seed,
        stratify=labels,
    )

    model = LogisticRegression(max_iter=1000, class_weight="balanced", random_state=seed)
    model.fit(x_train, y_train)

    predictions = model.predict(x_test)
    probabilities = model.predict_proba(x_test)[:, 1]
    metrics = {
        "accuracy": round(float(accuracy_score(y_test, predictions)), 4),
        "precision": round(float(precision_score(y_test, predictions, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, predictions, zero_division=0)), 4),
        "f1": round(float(f1_score(y_test, predictions, zero_division=0)), 4),
        "positive_rate": round(float(sum(labels) / max(len(labels), 1)), 4),
        "test_samples": len(y_test),
        "avg_probability": round(float(sum(probabilities) / max(len(probabilities), 1)), 4),
    }
    coefficients = [
        {"feature": feature_name, "weight": round(float(weight), 6)}
        for feature_name, weight in zip(ML_FEATURE_NAMES, model.coef_[0], strict=True)
    ]

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    with MODEL_PATH.open("wb") as handle:
        pickle.dump({"model": model, "feature_names": ML_FEATURE_NAMES}, handle)
    load_trained_model.cache_clear()

    with SessionLocal() as db:
        state = _get_or_create_state(db)
        state.algorithm = algorithm
        state.status = "trained"
        state.model_path = str(MODEL_PATH)
        state.dataset_path = str(Path(dataset_path_value).resolve())
        state.metrics_json = json.dumps(metrics, ensure_ascii=True)
        state.feature_names_json = json.dumps(ML_FEATURE_NAMES, ensure_ascii=True)
        state.coefficient_json = json.dumps(coefficients, ensure_ascii=True)
        state.sample_count = len(labels)
        state.positive_samples = int(sum(labels))
        state.negative_samples = int(len(labels) - sum(labels))
        state.last_error = None
        state.trained_at = utcnow()
        db.add(state)
        db.commit()

    return {
        "algorithm": algorithm,
        "dataset_path": str(Path(dataset_path_value).resolve()),
        "model_path": str(MODEL_PATH),
        "metrics": metrics,
        "feature_names": ML_FEATURE_NAMES,
        "coefficients": coefficients,
        "sample_count": len(labels),
    }


def get_model_status() -> dict[str, Any]:
    with SessionLocal() as db:
        state = db.query(MLModelState).order_by(MLModelState.id.desc()).first()
        if not state:
            return {
                "status": "not_trained",
                "algorithm": "logistic_regression",
                "model_path": str(MODEL_PATH),
                "dataset_path": "",
                "metrics": {},
                "feature_names": ML_FEATURE_NAMES,
                "coefficients": [],
                "sample_count": 0,
                "positive_samples": 0,
                "negative_samples": 0,
                "trained_at": None,
                "last_error": None,
            }
        effective_status = state.status if Path(state.model_path or MODEL_PATH).exists() or state.status != "trained" else "model_file_missing"
        return {
            "status": effective_status,
            "algorithm": state.algorithm,
            "model_path": state.model_path,
            "dataset_path": state.dataset_path,
            "metrics": _safe_json(state.metrics_json, {}),
            "feature_names": _safe_json(state.feature_names_json, ML_FEATURE_NAMES),
            "coefficients": _safe_json(state.coefficient_json, []),
            "sample_count": state.sample_count,
            "positive_samples": state.positive_samples,
            "negative_samples": state.negative_samples,
            "trained_at": state.trained_at.astimezone(timezone.utc).isoformat() if state.trained_at else None,
            "last_error": state.last_error,
        }


def predict_feature_rows(rows: list[dict[str, float]]) -> list[dict[str, Any]] | None:
    if not rows:
        return []
    loaded = load_trained_model()
    if not loaded:
        return None

    model = loaded["model"]
    feature_names = loaded["feature_names"]
    matrix = [[float(row.get(name, 0.0)) for name in feature_names] for row in rows]
    probabilities = model.predict_proba(matrix)[:, 1]
    predictions: list[dict[str, Any]] = []
    for row, probability in zip(rows, probabilities, strict=True):
        ml_score = round(float(probability) * 100.0, 2)
        contributions = sorted(
            [
                {
                    "feature": feature_name,
                    "value": round(float(row.get(feature_name, 0.0)), 4),
                    "weight": round(float(weight), 6),
                    "influence": round(float(row.get(feature_name, 0.0)) * float(weight), 6),
                }
                for feature_name, weight in zip(feature_names, model.coef_[0], strict=True)
            ],
            key=lambda item: abs(item["influence"]),
            reverse=True,
        )
        predictions.append(
            {
                "ml_probability": round(float(probability), 4),
                "ml_score": ml_score,
                "ml_explanation": contributions[:8],
            }
        )
    return predictions


def predict_events(event_ids: list[str] | None = None, limit: int = 25) -> dict[str, Any]:
    with SessionLocal() as db:
        query = db.query(NormalizedEvent).filter(NormalizedEvent.duplicate_of.is_(None))
        if event_ids:
            query = query.filter(NormalizedEvent.event_id.in_(event_ids))
        events = query.order_by(NormalizedEvent.score.desc(), NormalizedEvent.timestamp.asc()).limit(limit).all()
        if not events:
            return {"predictions": [], "model_status": get_model_status()}
        context = build_scoring_context(events)
        ml_rows = []
        for event in events:
            features = extract_event_features(event, context)
            heuristic_score, _, _ = build_heuristic_contributions(event, features)
            ml_rows.append(build_ml_feature_row(features, heuristic_score))
        predictions = predict_feature_rows(ml_rows)
        if not predictions:
            return {"predictions": [], "model_status": get_model_status()}
        payload = []
        for event, prediction in zip(events, predictions, strict=True):
            payload.append(
                {
                    "event_id": event.event_id,
                    "process": event.process,
                    "action": event.action,
                    "target": event.target,
                    "heuristic_score": round(float(event.heuristic_score or 0.0), 2),
                    "score": round(float(event.score or 0.0), 2),
                    **prediction,
                }
            )
        return {"predictions": payload, "model_status": get_model_status()}


@lru_cache(maxsize=1)
def load_trained_model() -> dict[str, Any] | None:
    if not MODEL_PATH.exists():
        return None
    with MODEL_PATH.open("rb") as handle:
        return pickle.load(handle)


def _build_training_matrix(rows: list[dict[str, Any]]) -> tuple[list[list[float]], list[int]]:
    events = [_dataset_row_to_event(row["event"]) for row in rows]
    context = build_scoring_context(events)
    matrix: list[list[float]] = []
    labels: list[int] = []
    for row, event in zip(rows, events, strict=True):
        features = extract_event_features(event, context)
        heuristic_score, _, _ = build_heuristic_contributions(event, features)
        ml_row = build_ml_feature_row(features, heuristic_score)
        matrix.append([float(ml_row[name]) for name in ML_FEATURE_NAMES])
        labels.append(int(row["label"]))
    return matrix, labels


def _dataset_row_to_event(payload: dict[str, Any]) -> NormalizedEvent:
    normalized = payload.copy()
    if isinstance(normalized.get("timestamp"), str):
        normalized["timestamp"] = datetime.fromisoformat(normalized["timestamp"].replace("Z", "+00:00"))
    if isinstance(normalized.get("raw_json"), dict):
        normalized["raw_json"] = json.dumps(normalized["raw_json"], ensure_ascii=True)
    if "ingested_at" in normalized:
        normalized.pop("ingested_at", None)
    return NormalizedEvent(**normalized)


def _get_or_create_state(db) -> MLModelState:
    state = db.query(MLModelState).order_by(MLModelState.id.desc()).first()
    if not state:
        state = MLModelState()
    return state


def _safe_json(value: str | None, default: Any) -> Any:
    try:
        return json.loads(value or json.dumps(default))
    except json.JSONDecodeError:
        return default
