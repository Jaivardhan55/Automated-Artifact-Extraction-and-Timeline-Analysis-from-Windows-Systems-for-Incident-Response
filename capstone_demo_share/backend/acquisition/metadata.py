from __future__ import annotations

import getpass
import hashlib
import socket
from datetime import datetime, timezone
from pathlib import Path

from backend.parsers.base import ArtifactMetadata


def collect_artifact_metadata(path: Path, host: str | None = None, user: str | None = None) -> ArtifactMetadata:
    resolved = path.resolve()
    stat = resolved.stat()
    sha256 = hashlib.sha256(resolved.read_bytes()).hexdigest()
    modified_at = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc)
    return ArtifactMetadata(
        source_path=resolved,
        sha256=sha256,
        host=host or socket.gethostname() or "unknown-host",
        user=user or getpass.getuser() or "unknown-user",
        size_bytes=stat.st_size,
        modified_at=modified_at,
    )
