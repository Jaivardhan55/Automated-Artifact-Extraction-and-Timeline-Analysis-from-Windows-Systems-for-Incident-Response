from __future__ import annotations

import hashlib
import logging
import re
import struct
from datetime import datetime, timedelta, timezone
from pathlib import Path

from backend.parsers.base import ArtifactMetadata, ParsedEvent

logger = logging.getLogger(__name__)
FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
PRINTABLE_PATH = re.compile(rb"(?:[A-Za-z]:\\\\|\\\\\\\\)[\x20-\x7e]{3,260}")


class LnkParser:
    parser_name = "lnk_parser"

    def parse(self, path: Path, metadata: ArtifactMetadata) -> list[ParsedEvent]:
        try:
            data = path.read_bytes()
        except OSError as exc:
            logger.warning("Unable to read LNK file %s: %s", path, exc)
            return []

        if len(data) < 76 or struct.unpack_from("<I", data, 0)[0] != 0x4C:
            return []

        created = self._filetime_to_dt(struct.unpack_from("<Q", data, 28)[0])
        modified = self._filetime_to_dt(struct.unpack_from("<Q", data, 36)[0])
        accessed = self._filetime_to_dt(struct.unpack_from("<Q", data, 44)[0])
        target = self._extract_target(data) or path.stem
        base_process = Path(target).name if "\\" in target else path.stem

        events: list[ParsedEvent] = []
        for action, ts in [("lnk_created", created), ("lnk_modified", modified), ("link_open", accessed)]:
            if not ts:
                continue
            seed = f"{path.resolve()}|{action}|{target}|{ts.isoformat()}"
            events.append(
                ParsedEvent(
                    timestamp=ts,
                    artifact_type="lnk",
                    source_path=str(path.resolve()),
                    host=metadata.host,
                    user=metadata.user,
                    process=base_process,
                    action=action,
                    target=target,
                    value=target,
                    severity="high" if "startup" in target.lower() else "medium",
                    confidence=0.7,
                    raw_json={"target_path": target},
                    evidence_hash=hashlib.sha256(seed.encode("utf-8", errors="ignore")).hexdigest(),
                    parser_name=self.parser_name,
                )
            )

        if not events:
            ts = metadata.modified_at or datetime.now(timezone.utc)
            seed = f"{path.resolve()}|link_observed|{target}|{ts.isoformat()}"
            events.append(
                ParsedEvent(
                    timestamp=ts,
                    artifact_type="lnk",
                    source_path=str(path.resolve()),
                    host=metadata.host,
                    user=metadata.user,
                    process=base_process,
                    action="link_observed",
                    target=target,
                    value=target,
                    severity="medium",
                    confidence=0.55,
                    raw_json={"target_path": target},
                    evidence_hash=hashlib.sha256(seed.encode("utf-8", errors="ignore")).hexdigest(),
                    parser_name=self.parser_name,
                )
            )
        return sorted(events, key=lambda event: event.timestamp)

    @staticmethod
    def _extract_target(data: bytes) -> str | None:
        for match in PRINTABLE_PATH.findall(data):
            decoded = match.decode("utf-8", errors="ignore").strip("\x00")
            if "\\" in decoded:
                return decoded

        decoded_wide = data.decode("utf-16le", errors="ignore")
        wide_match = re.search(r"(?:[A-Za-z]:\\|\\\\)[^\x00\r\n]{3,260}", decoded_wide)
        if wide_match:
            return wide_match.group(0).strip("\x00")
        return None

    @staticmethod
    def _filetime_to_dt(value: int) -> datetime | None:
        if value <= 0:
            return None
        try:
            return FILETIME_EPOCH + timedelta(microseconds=value / 10)
        except OverflowError:
            return None
