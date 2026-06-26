from __future__ import annotations

import hashlib
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.parsers.base import ArtifactMetadata, ParsedEvent

logger = logging.getLogger(__name__)
PATH_PATTERN = re.compile(rb"(?:[A-Za-z]:\\[^\x00]{3,260})")


class ShimcacheParser:
    parser_name = "shimcache_parser"

    def parse(self, path: Path, metadata: ArtifactMetadata) -> list[ParsedEvent]:
        try:
            from Registry import Registry
        except Exception:
            logger.warning("python-registry unavailable; no shimcache records parsed for %s", path)
            return []

        try:
            hive = Registry.Registry(str(path))
        except Exception as exc:
            logger.warning("Unable to open shimcache hive %s: %s", path, exc)
            return []

        candidates = [
            r"ControlSet001\\Control\\Session Manager\\AppCompatCache",
            r"CurrentControlSet\\Control\\Session Manager\\AppCompatCache",
            r"ControlSet001\\Control\\Session Manager\\AppCompatibility",
            r"CurrentControlSet\\Control\\Session Manager\\AppCompatibility",
        ]

        events: list[ParsedEvent] = []
        for key_path in candidates:
            try:
                key = hive.open(key_path)
            except Exception:
                continue
            ts = self._key_timestamp(key) or metadata.modified_at or datetime.now(timezone.utc)
            for value in self._safe_values(key):
                value_name = self._safe_name(value)
                value_data = self._safe_value(value)
                if isinstance(value_data, bytes):
                    for decoded_path in self._extract_paths(value_data):
                        seed = f"{ts.isoformat()}|{decoded_path}|{value_name}|{path.resolve()}"
                        events.append(
                            ParsedEvent(
                                timestamp=ts,
                                artifact_type="shimcache",
                                source_path=str(path.resolve()),
                                host=metadata.host,
                                user=metadata.user,
                                process=Path(decoded_path).name,
                                action="shimcache_execution",
                                target=decoded_path,
                                value=value_name,
                                severity="high",
                                confidence=0.72,
                                raw_json={"key_path": key_path, "value_name": value_name, "target": decoded_path},
                                evidence_hash=hashlib.sha256(seed.encode("utf-8", errors="ignore")).hexdigest(),
                                parser_name=self.parser_name,
                            )
                        )
        return sorted(events, key=lambda event: event.timestamp)

    @staticmethod
    def _extract_paths(blob: bytes) -> list[str]:
        decoded: list[str] = []
        for match in PATH_PATTERN.findall(blob):
            try:
                text = match.decode("utf-8", errors="ignore").strip("\x00")
            except Exception:
                continue
            if "\\" in text and len(text) >= 5:
                decoded.append(text)

        try:
            wide = blob.decode("utf-16le", errors="ignore")
        except Exception:
            wide = ""
        for token in re.findall(r"[A-Za-z]:\\[^\x00\r\n]{3,260}", wide):
            if "\\" in token and len(token) >= 5:
                decoded.append(token.strip("\x00"))
        return sorted(set(decoded))

    @staticmethod
    def _safe_values(key: Any) -> list[Any]:
        try:
            return key.values()
        except Exception:
            return []

    @staticmethod
    def _safe_name(value: Any) -> str:
        try:
            return value.name()
        except Exception:
            return ""

    @staticmethod
    def _safe_value(value: Any):
        try:
            return value.value()
        except Exception:
            return b""

    @staticmethod
    def _key_timestamp(key: Any) -> datetime | None:
        try:
            ts = key.timestamp()
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            return ts.astimezone(timezone.utc)
        except Exception:
            return None
