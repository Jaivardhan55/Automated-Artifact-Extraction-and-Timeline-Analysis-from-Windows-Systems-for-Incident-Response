from __future__ import annotations

import hashlib
import logging
import struct
from datetime import datetime, timedelta, timezone
from pathlib import Path

from backend.parsers.base import ArtifactMetadata, ParsedEvent

logger = logging.getLogger(__name__)
FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


class PrefetchParser:
    parser_name = "prefetch_parser"

    def parse(self, path: Path, metadata: ArtifactMetadata) -> list[ParsedEvent]:
        try:
            data = path.read_bytes()
        except OSError as exc:
            logger.warning("Unable to read prefetch file %s: %s", path, exc)
            return []

        if len(data) < 128 or data[4:8] != b"SCCA":
            return []

        version = struct.unpack_from("<I", data, 0)[0]
        exe_name = data[16:76].decode("utf-16le", errors="ignore").strip("\x00") or path.stem

        last_run_offsets = {
            17: [120],
            23: [128],
            26: [128],
            30: [128, 136, 144, 152, 160, 168, 176, 184],
            31: [128, 136, 144, 152, 160, 168, 176, 184],
        }.get(version, [128])
        run_count_offset = {17: 144, 23: 152, 26: 208, 30: 208, 31: 208}.get(version, 208)

        run_times = []
        for offset in last_run_offsets:
            if len(data) >= offset + 8:
                filetime_value = struct.unpack_from("<Q", data, offset)[0]
                ts = self._filetime_to_dt(filetime_value)
                if ts:
                    run_times.append(ts)

        run_count = 0
        if len(data) >= run_count_offset + 4:
            run_count = struct.unpack_from("<I", data, run_count_offset)[0]

        if not run_times:
            run_times = [metadata.modified_at or datetime.now(timezone.utc)]

        events = []
        for ts in sorted(set(run_times)):
            payload = {
                "version": version,
                "exe_name": exe_name,
                "run_count": run_count,
                "file_size": len(data),
            }
            evidence_seed = f"{path.resolve()}|{exe_name}|{ts.isoformat()}|{run_count}"
            events.append(
                ParsedEvent(
                    timestamp=ts,
                    artifact_type="prefetch",
                    source_path=str(path.resolve()),
                    host=metadata.host,
                    user=metadata.user,
                    process=exe_name,
                    action="prefetch_execution",
                    target=exe_name,
                    value=f"run_count={run_count}",
                    severity="high" if exe_name.lower().endswith((".exe", ".scr", ".dll")) else "medium",
                    confidence=0.75,
                    raw_json=payload,
                    evidence_hash=hashlib.sha256(evidence_seed.encode("utf-8", errors="ignore")).hexdigest(),
                    parser_name=self.parser_name,
                )
            )
        return sorted(events, key=lambda event: event.timestamp)

    @staticmethod
    def _filetime_to_dt(value: int) -> datetime | None:
        if value <= 0:
            return None
        try:
            return FILETIME_EPOCH + timedelta(microseconds=value / 10)
        except OverflowError:
            return None
