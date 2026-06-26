from __future__ import annotations

import hashlib
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.parsers.base import ArtifactMetadata, ParsedEvent

logger = logging.getLogger(__name__)


class RegistryParser:
    parser_name = "registry_parser"

    def parse(self, path: Path, metadata: ArtifactMetadata) -> list[ParsedEvent]:
        try:
            from Registry import Registry
        except Exception:
            logger.warning("python-registry unavailable; no registry records parsed for %s", path)
            return []

        try:
            hive = Registry.Registry(str(path))
        except Exception as exc:
            logger.warning("Unable to open registry hive %s: %s", path, exc)
            return []

        events: list[ParsedEvent] = []
        try:
            self._walk_key(hive.root(), path, metadata, events)
        except Exception as exc:
            logger.warning("Registry walk failed for %s: %s", path, exc)
        return sorted(events, key=lambda event: event.timestamp)

    def _walk_key(self, key: Any, path: Path, metadata: ArtifactMetadata, events: list[ParsedEvent]) -> None:
        timestamp = self._key_timestamp(key) or metadata.modified_at or datetime.now(timezone.utc)
        key_path = self._key_path(key)

        values = []
        try:
            values = key.values()
        except Exception:
            values = []

        if not values:
            events.append(self._build_event(timestamp, key_path, "", "", path, metadata, {}))

        for value in values:
            value_name = self._safe_call(value, "name", default="")
            value_data = self._serialize_value(self._safe_call(value, "value", default=""))
            payload = {"key_path": key_path, "value_name": value_name, "value_data": value_data}
            events.append(self._build_event(timestamp, key_path, value_name, value_data, path, metadata, payload))

        subkeys = []
        try:
            subkeys = key.subkeys()
        except Exception:
            subkeys = []

        for child in subkeys:
            self._walk_key(child, path, metadata, events)

    def _build_event(
        self,
        timestamp: datetime,
        key_path: str,
        value_name: str,
        value_data: str,
        path: Path,
        metadata: ArtifactMetadata,
        payload: dict[str, Any],
    ) -> ParsedEvent:
        lowered = key_path.lower()
        severity = "high" if any(token in lowered for token in ["\\run", "\\runonce", "\\services\\", "\\winlogon"]) else "low"
        action = "registry_persistence_set" if severity == "high" else "registry_value_observed"
        raw = payload or {"key_path": key_path, "value_name": value_name, "value_data": value_data}
        evidence_seed = f"{timestamp.isoformat()}|{key_path}|{value_name}|{value_data}"
        return ParsedEvent(
            timestamp=timestamp,
            artifact_type="registry",
            source_path=str(path.resolve()),
            host=metadata.host,
            user=metadata.user,
            process="registry",
            action=action,
            target=f"{key_path}\\{value_name}".rstrip("\\"),
            value=value_data,
            severity=severity,
            confidence=0.7,
            raw_json=raw,
            evidence_hash=hashlib.sha256(evidence_seed.encode("utf-8", errors="ignore")).hexdigest(),
            parser_name=self.parser_name,
        )

    @staticmethod
    def _key_timestamp(key: Any) -> datetime | None:
        try:
            ts = key.timestamp()
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            return ts.astimezone(timezone.utc)
        except Exception:
            return None

    @staticmethod
    def _key_path(key: Any) -> str:
        try:
            return key.path()
        except Exception:
            return "registry\\unknown"

    @staticmethod
    def _safe_call(obj: Any, name: str, default: Any = "") -> Any:
        try:
            return getattr(obj, name)()
        except Exception:
            return default

    @staticmethod
    def _serialize_value(value: Any) -> str:
        if isinstance(value, bytes):
            return value.hex()
        if isinstance(value, list):
            return ", ".join(str(item) for item in value)
        return str(value)
