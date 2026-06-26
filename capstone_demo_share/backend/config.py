from __future__ import annotations

import os
from pathlib import Path
from pydantic import BaseModel


class Settings(BaseModel):
    gemini_api_key: str | None = os.getenv("GEMINI_API_KEY") or None
    gemini_model: str = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
    database_url: str = os.getenv(
        "DATABASE_URL",
        f"sqlite:///{Path('backend/storage/dfir.db').resolve().as_posix()}",
    )
    vector_backend: str = os.getenv("VECTOR_BACKEND", "tfidf")
    artifact_watch_path: Path = Path(os.getenv("ARTIFACT_WATCH_PATH", "backend/artifacts/watch")).resolve()
    upload_path: Path = Path("backend/artifacts/uploads").resolve()
    sample_pack_path: Path = Path("backend/artifacts/sample_pack").resolve()
    app_env: str = os.getenv("APP_ENV", "dev")
    watcher_interval_seconds: float = 2.0

    def ensure_directories(self) -> None:
        self.artifact_watch_path.mkdir(parents=True, exist_ok=True)
        self.upload_path.mkdir(parents=True, exist_ok=True)
        self.sample_pack_path.mkdir(parents=True, exist_ok=True)
        Path("backend/storage").resolve().mkdir(parents=True, exist_ok=True)


settings = Settings()
