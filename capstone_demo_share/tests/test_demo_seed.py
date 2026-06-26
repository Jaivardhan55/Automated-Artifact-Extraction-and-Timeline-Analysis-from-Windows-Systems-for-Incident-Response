from __future__ import annotations

from backend.database import SessionLocal
from backend.demo.service import seed_diverse_demo_events
from backend.models import ArtifactFile, NormalizedEvent


def test_diverse_demo_seed_creates_varied_events_and_score_bands():
    result = seed_diverse_demo_events(target_events=180, seed=20260406, replace_existing=True)
    assert result["inserted_events"] >= 170
    assert result["cluster_count"] >= 10
    assert sum(result["score_bands"].values()) == result["total_events"]
    non_zero_bands = [band for band, count in result["score_bands"].items() if count > 0]
    assert len(non_zero_bands) >= 3

    with SessionLocal() as db:
        processes = {row[0] for row in db.query(NormalizedEvent.process).all()}
        sources = {row[0] for row in db.query(ArtifactFile.source_path).all()}
        assert len(processes) >= 20
        assert all(path.startswith("C:/synthetic-diverse/") for path in sources)
