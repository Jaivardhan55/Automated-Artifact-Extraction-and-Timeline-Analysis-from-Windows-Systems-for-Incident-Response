from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any


@dataclass(slots=True)
class ArtifactMetadata:
    source_path: Path
    sha256: str
    host: str = "unknown-host"
    user: str = "unknown-user"
    size_bytes: int = 0
    modified_at: datetime | None = None


@dataclass(slots=True)
class ParsedEvent:
    timestamp: datetime
    artifact_type: str
    source_path: str
    host: str
    user: str
    process: str
    action: str
    target: str
    value: str
    severity: str = "low"
    confidence: float = 0.5
    raw_json: dict[str, Any] = field(default_factory=dict)
    evidence_hash: str = ""
    parser_name: str = "unknown"
