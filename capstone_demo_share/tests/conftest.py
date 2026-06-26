from __future__ import annotations

import shutil
import time
from pathlib import Path

import pytest
from sqlalchemy import delete
from sqlalchemy.exc import OperationalError

from backend.config import settings
from backend.database import SessionLocal, init_db
from backend.models import ArtifactFile, IncidentCluster, InvestigationReport, MLModelState, NormalizedEvent


@pytest.fixture(autouse=True)
def clean_runtime_state():
    settings.ensure_directories()
    init_db()
    _reset_database_with_retry()

    for folder in [settings.artifact_watch_path, settings.upload_path, settings.sample_pack_path]:
        if folder.exists():
            shutil.rmtree(folder)
        folder.mkdir(parents=True, exist_ok=True)

    index_path = Path("backend/storage/vector_index.pkl")
    if index_path.exists():
        index_path.unlink()
    model_path = Path("backend/storage/ml_model.pkl")
    if model_path.exists():
        model_path.unlink()
    dataset_dir = Path("backend/storage/ml_datasets")
    if dataset_dir.exists():
        shutil.rmtree(dataset_dir)

    yield


def _reset_database_with_retry(attempts: int = 20, delay_seconds: float = 0.25) -> None:
    last_error: OperationalError | None = None
    for _ in range(attempts):
        try:
            with SessionLocal() as db:
                db.execute(delete(NormalizedEvent))
                db.execute(delete(ArtifactFile))
                db.execute(delete(IncidentCluster))
                db.execute(delete(InvestigationReport))
                db.execute(delete(MLModelState))
                db.commit()
            return
        except OperationalError as exc:
            if "database is locked" not in str(exc).lower():
                raise
            last_error = exc
            time.sleep(delay_seconds)
    if last_error:
        raise last_error
