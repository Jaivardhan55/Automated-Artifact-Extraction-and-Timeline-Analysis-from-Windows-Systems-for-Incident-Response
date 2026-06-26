from __future__ import annotations

import json
import pickle
from pathlib import Path

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity


class LocalVectorStore:
    def __init__(self, index_path: Path = Path("backend/storage/vector_index.pkl")) -> None:
        self.index_path = index_path
        self.index_path.parent.mkdir(parents=True, exist_ok=True)
        self.vectorizer = TfidfVectorizer(max_features=4096, ngram_range=(1, 2))
        self.matrix = None
        self.event_ids: list[str] = []

    @staticmethod
    def event_text(event: dict) -> str:
        raw_json = event.get("raw_json")
        raw_text = json.dumps(raw_json.get("parser_payload", {}), ensure_ascii=True) if isinstance(raw_json, dict) else str(raw_json)
        return " ".join(
            [
                str(event.get("artifact_type", "")),
                str(event.get("process", "")),
                str(event.get("action", "")),
                str(event.get("target", "")),
                str(event.get("value", "")),
                str(event.get("user", "")),
                str(event.get("host", "")),
                raw_text,
            ]
        )

    def fit(self, events: list[dict]) -> None:
        corpus = [self.event_text(event) for event in events] or [""]
        self.event_ids = [event["event_id"] for event in events]
        self.matrix = self.vectorizer.fit_transform(corpus)
        with self.index_path.open("wb") as handle:
            pickle.dump({"vectorizer": self.vectorizer, "matrix": self.matrix, "event_ids": self.event_ids}, handle)

    def search(self, event: dict, top_k: int = 8) -> list[tuple[str, float]]:
        return self.search_text(self.event_text(event), top_k=top_k)

    def search_text(self, query: str, top_k: int = 8) -> list[tuple[str, float]]:
        if self.matrix is None or not self.event_ids:
            return []
        query_vector = self.vectorizer.transform([query or ""])
        scores = cosine_similarity(query_vector, self.matrix)[0]
        ranked = scores.argsort()[::-1]
        return [(self.event_ids[int(idx)], float(scores[int(idx)])) for idx in ranked[:top_k]]
