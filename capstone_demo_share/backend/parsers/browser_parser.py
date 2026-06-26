from __future__ import annotations

import hashlib
import logging
import shutil
import sqlite3
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from backend.parsers.base import ArtifactMetadata, ParsedEvent

logger = logging.getLogger(__name__)
CHROME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


class BrowserHistoryParser:
    parser_name = "browser_history_parser"

    def parse(self, path: Path, metadata: ArtifactMetadata) -> list[ParsedEvent]:
        if not path.exists():
            return []

        with tempfile.TemporaryDirectory() as tmpdir:
            copied = Path(tmpdir) / "History"
            try:
                shutil.copy2(path, copied)
            except OSError as exc:
                logger.warning("Unable to copy browser DB %s: %s", path, exc)
                return []

            try:
                conn = sqlite3.connect(f"file:{copied.as_posix()}?mode=ro", uri=True)
            except sqlite3.Error as exc:
                logger.warning("Unable to open browser DB %s: %s", path, exc)
                return []

            events = self._parse_visits(conn, path, metadata)
            events.extend(self._parse_downloads(conn, path, metadata))
            conn.close()
            return sorted(events, key=lambda event: event.timestamp)

    def _parse_visits(self, conn: sqlite3.Connection, path: Path, metadata: ArtifactMetadata) -> list[ParsedEvent]:
        query = """
            SELECT urls.url, urls.title, visits.visit_time
            FROM visits
            JOIN urls ON urls.id = visits.url
            ORDER BY visits.visit_time ASC
            LIMIT 5000
        """
        events: list[ParsedEvent] = []
        try:
            rows = conn.execute(query).fetchall()
        except sqlite3.Error:
            return events

        for url, title, visit_time in rows:
            ts = self._chrome_ts(visit_time) or metadata.modified_at or datetime.now(timezone.utc)
            payload = {"url": url, "title": title, "visit_time": visit_time}
            seed = f"{ts.isoformat()}|{url}|{title}|{path.resolve()}"
            events.append(
                ParsedEvent(
                    timestamp=ts,
                    artifact_type="browser_history",
                    source_path=str(path.resolve()),
                    host=metadata.host,
                    user=metadata.user,
                    process="chrome.exe",
                    action="browser_visit",
                    target=url or "unknown-url",
                    value=title or "",
                    severity="low",
                    confidence=0.85,
                    raw_json=payload,
                    evidence_hash=hashlib.sha256(seed.encode("utf-8", errors="ignore")).hexdigest(),
                    parser_name=self.parser_name,
                )
            )
        return events

    def _parse_downloads(self, conn: sqlite3.Connection, path: Path, metadata: ArtifactMetadata) -> list[ParsedEvent]:
        query = """
            SELECT target_path, tab_url, start_time, total_bytes
            FROM downloads
            ORDER BY start_time ASC
            LIMIT 5000
        """
        events: list[ParsedEvent] = []
        try:
            rows = conn.execute(query).fetchall()
        except sqlite3.Error:
            return events

        for target_path, tab_url, start_time, total_bytes in rows:
            ts = self._chrome_ts(start_time) or metadata.modified_at or datetime.now(timezone.utc)
            payload = {
                "target_path": target_path,
                "tab_url": tab_url,
                "start_time": start_time,
                "total_bytes": total_bytes,
            }
            seed = f"{ts.isoformat()}|{target_path}|{tab_url}|{path.resolve()}"
            target_name = Path(target_path).name if target_path else "download"
            severity = "high" if target_name.lower().endswith((".exe", ".dll", ".ps1", ".scr")) else "medium"
            events.append(
                ParsedEvent(
                    timestamp=ts,
                    artifact_type="browser_history",
                    source_path=str(path.resolve()),
                    host=metadata.host,
                    user=metadata.user,
                    process="chrome.exe",
                    action="download",
                    target=target_path or tab_url or "download",
                    value=f"url={tab_url or ''}; bytes={total_bytes or 0}",
                    severity=severity,
                    confidence=0.9,
                    raw_json=payload,
                    evidence_hash=hashlib.sha256(seed.encode("utf-8", errors="ignore")).hexdigest(),
                    parser_name=self.parser_name,
                )
            )
        return events

    @staticmethod
    def _chrome_ts(value: int | float | None) -> datetime | None:
        if not value:
            return None
        try:
            return CHROME_EPOCH + timedelta(microseconds=int(value))
        except Exception:
            return None
