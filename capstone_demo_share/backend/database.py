from __future__ import annotations

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from backend.config import settings


class Base(DeclarativeBase):
    pass


engine = create_engine(
    settings.database_url,
    connect_args={"check_same_thread": False, "timeout": 30} if settings.database_url.startswith("sqlite") else {},
)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def init_db() -> None:
    from backend import models  # noqa: F401

    Base.metadata.create_all(bind=engine)
    if settings.database_url.startswith("sqlite"):
        _apply_sqlite_runtime_pragmas()
        _apply_sqlite_migrations()


def session_scope():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _apply_sqlite_runtime_pragmas() -> None:
    with engine.begin() as connection:
        connection.execute(text("PRAGMA journal_mode=WAL"))
        connection.execute(text("PRAGMA synchronous=NORMAL"))


def _apply_sqlite_migrations() -> None:
    inspector = inspect(engine)
    if "normalized_events" not in inspector.get_table_names():
        return

    existing_columns = {column["name"] for column in inspector.get_columns("normalized_events")}
    required_columns = {
        "heuristic_score": "FLOAT DEFAULT 0.0",
        "score_features": "TEXT DEFAULT '{}'",
        "feature_contributions": "TEXT DEFAULT '[]'",
        "ml_probability": "FLOAT",
        "ml_score": "FLOAT DEFAULT 0.0",
        "ml_explanation": "TEXT DEFAULT '[]'",
    }
    with engine.begin() as connection:
        for column_name, column_ddl in required_columns.items():
            if column_name not in existing_columns:
                connection.execute(text(f"ALTER TABLE normalized_events ADD COLUMN {column_name} {column_ddl}"))
