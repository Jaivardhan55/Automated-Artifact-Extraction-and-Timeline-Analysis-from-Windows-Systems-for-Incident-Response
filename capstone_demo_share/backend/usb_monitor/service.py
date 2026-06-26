from __future__ import annotations

import asyncio
import getpass
import hashlib
import json
import logging
import re
import socket
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.api.events import broadcaster
from backend.config import settings
from backend.database import SessionLocal
from backend.models import NormalizedEvent
from backend.normalization.dedupe import deduplicate_events
from backend.normalization.service import normalize_parsed_events
from backend.parsers.base import ParsedEvent
from backend.reporting.service import generate_investigation_report
from backend.scoring.service import score_all_events
from backend.timeline.service import event_to_dict

logger = logging.getLogger(__name__)
LOG_ROOT = Path.home() / "AppData" / "Local" / "DFIRUsbDemo"
ACTIVITY_LOG = LOG_ROOT / "activity.jsonl"
PAYLOAD_DIR = Path("backend/artifacts/usb_demo_payloads").resolve()
DRIVE_PATTERN = re.compile(r"([A-Za-z]:\\[^\s\"]+)")


class UsbActivityMonitor:
    def __init__(self) -> None:
        self.task: asyncio.Task | None = None
        self.stop_event = asyncio.Event()
        self.mounted_drives: dict[str, dict[str, Any]] = {}
        self.active_sessions: dict[str, list[ParsedEvent]] = {}
        self.completed_session_events: list[ParsedEvent] = []
        self.last_reconstructed_events: list[dict[str, Any]] = []
        self.pending_sessions = 0
        self.seen_processes: set[str] = set()

    async def start(self) -> None:
        PAYLOAD_DIR.mkdir(parents=True, exist_ok=True)
        ensure_demo_payloads()
        if self.task is None or self.task.done():
            self.stop_event = asyncio.Event()
            self.task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        if self.task and not self.task.done():
            self.stop_event.set()
            self.task.cancel()
            try:
                await self.task
            except asyncio.CancelledError:
                pass

    def status(self) -> dict[str, Any]:
        return {
            "mounted_drives": list(self.mounted_drives.values()),
            "recent_events": self.last_reconstructed_events[:50],
            "pending_sessions": self.pending_sessions,
            "buffered_live_events": sum(len(events) for events in self.active_sessions.values()),
            "activity_log": str(ACTIVITY_LOG),
            "payload_dir": str(PAYLOAD_DIR),
        }

    async def reconstruct_device_activity(self) -> dict[str, Any]:
        events = await asyncio.to_thread(self._flush_completed_sessions)
        report = await asyncio.to_thread(self._generate_usb_report)
        payload = {"imported_events": events, "report": report, "status": self.status()}
        await broadcaster.publish("usb_reconstructed", payload)
        return payload

    async def _run(self) -> None:
        while not self.stop_event.is_set():
            try:
                await asyncio.to_thread(self._poll_once)
            except Exception as exc:
                logger.warning("USB monitor poll failed: %s", exc)
            await asyncio.sleep(2)

    def _poll_once(self) -> None:
        current = _read_removable_drives()
        previous_letters = set(self.mounted_drives)
        current_letters = set(current)
        new_letters = current_letters - previous_letters

        if new_letters and not self.active_sessions and not self.completed_session_events and self.pending_sessions == 0:
            self.last_reconstructed_events = []

        for letter in sorted(new_letters):
            self.active_sessions.setdefault(letter, [])
            self._buffer_usb_event(
                drive_letter=letter,
                action="usb_inserted",
                process="usb_device",
                target=letter,
                value=current[letter].get("volume_name", "Removable Drive"),
                severity="medium",
                payload=current[letter],
            )

        for letter in sorted(previous_letters - current_letters):
            stale = self.mounted_drives[letter]
            self._buffer_usb_event(
                drive_letter=letter,
                action="usb_removed",
                process="usb_device",
                target=letter,
                value=stale.get("volume_name", "Removable Drive"),
                severity="medium",
                payload=stale,
            )
            self.completed_session_events.extend(self.active_sessions.pop(letter, []))
            self.pending_sessions += 1

        self.mounted_drives = current
        self._capture_usb_processes(current_letters)

    def _capture_usb_processes(self, drive_letters: set[str]) -> None:
        if not drive_letters:
            return

        powershell = (
            "Get-CimInstance Win32_Process | "
            "Select-Object ProcessId,Name,ExecutablePath,CommandLine | ConvertTo-Json -Depth 3 -Compress"
        )
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", powershell],
            capture_output=True,
            text=True,
            timeout=20,
        )
        if result.returncode != 0 or not result.stdout.strip():
            return

        try:
            processes = json.loads(result.stdout)
        except json.JSONDecodeError:
            return

        rows = processes if isinstance(processes, list) else [processes]
        for row in rows:
            command_line = str(row.get("CommandLine") or "")
            executable_path = str(row.get("ExecutablePath") or "")
            pid = str(row.get("ProcessId") or "")
            matched_path = executable_path
            if not any(matched_path.upper().startswith(letter.upper()) for letter in drive_letters):
                for candidate in DRIVE_PATTERN.findall(command_line):
                    if any(candidate.upper().startswith(letter.upper()) for letter in drive_letters):
                        matched_path = candidate
                        break
            if not matched_path or not any(matched_path.upper().startswith(letter.upper()) for letter in drive_letters):
                continue
            signature = f"{pid}|{matched_path}|{command_line}"
            if signature in self.seen_processes:
                continue
            self.seen_processes.add(signature)
            drive_letter = next(letter for letter in drive_letters if matched_path.upper().startswith(letter.upper()))
            self._buffer_usb_event(
                drive_letter=drive_letter,
                action="usb_process_execution",
                process=str(row.get("Name") or Path(matched_path).name or "usb_process"),
                target=matched_path,
                value=command_line[:500],
                severity="high",
                payload={"pid": pid, "executable_path": executable_path, "command_line": command_line},
            )

    def _flush_completed_sessions(self) -> int:
        from backend.clustering.service import rebuild_clusters

        parsed = list(self.completed_session_events)
        parsed.extend(self._load_demo_activity_log())

        if not parsed:
            return 0

        normalized = normalize_parsed_events(parsed)
        with SessionLocal() as db:
            accepted, _ = deduplicate_events(db, normalized)
            for payload in accepted:
                db.merge(NormalizedEvent(**payload))
            score_all_events(db, apply_optional_ml=False)
            rebuild_clusters(db)
            score_all_events(db, apply_optional_ml=True)
            rebuild_clusters(db)
            db.commit()
            recent = (
                db.query(NormalizedEvent)
                .filter(NormalizedEvent.parser_name == "usb_monitor", NormalizedEvent.duplicate_of.is_(None))
                .order_by(NormalizedEvent.timestamp.desc())
                .limit(50)
                .all()
            )
            self.last_reconstructed_events = [event_to_dict(event) for event in recent]

        self.completed_session_events.clear()
        self.pending_sessions = 0
        self._clear_activity_log()
        return len(accepted)

    def _load_demo_activity_log(self) -> list[ParsedEvent]:
        if not ACTIVITY_LOG.exists():
            return []

        parsed: list[ParsedEvent] = []
        for line in ACTIVITY_LOG.read_text(encoding="utf-8", errors="ignore").splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            ts = datetime.fromisoformat(str(row.get("timestamp", "")).replace("Z", "+00:00"))
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            action = str(row.get("action") or "usb_demo_action")
            target = str(row.get("target") or "usb-demo")
            process = str(row.get("process") or "usb_demo_payload")
            value = str(row.get("value") or row.get("details") or "")
            seed = f"{ts.isoformat()}|{action}|{process}|{target}|{value}"
            parsed.append(
                ParsedEvent(
                    timestamp=ts.astimezone(timezone.utc),
                    artifact_type="usb_activity",
                    source_path=str(ACTIVITY_LOG),
                    host=socket.gethostname() or "unknown-host",
                    user=getpass.getuser() or "unknown-user",
                    process=process,
                    action=action,
                    target=target,
                    value=value,
                    severity="high" if any(token in action.lower() for token in ["persistence", "execution", "collection"]) else "medium",
                    confidence=0.95,
                    raw_json=row,
                    evidence_hash=hashlib.sha256(seed.encode("utf-8", errors="ignore")).hexdigest(),
                    parser_name="usb_monitor",
                )
            )
        return parsed

    def _generate_usb_report(self) -> dict:
        from backend.clustering.service import rebuild_clusters

        with SessionLocal() as db:
            rebuild_clusters(db)
            score_all_events(db, apply_optional_ml=True)
            rebuild_clusters(db)
            report = generate_investigation_report(db)
            db.commit()
            return report

    def _buffer_usb_event(
        self,
        drive_letter: str,
        action: str,
        process: str,
        target: str,
        value: str,
        severity: str,
        payload: dict[str, Any],
    ) -> None:
        now = datetime.now(timezone.utc)
        seed = f"{now.isoformat()}|{action}|{process}|{target}|{value}"
        parsed = ParsedEvent(
            timestamp=now,
            artifact_type="usb_activity",
            source_path=target if target else str(ACTIVITY_LOG),
            host=socket.gethostname() or "unknown-host",
            user=getpass.getuser() or "unknown-user",
            process=process,
            action=action,
            target=target,
            value=value,
            severity=severity,
            confidence=0.9,
            raw_json=payload,
            evidence_hash=hashlib.sha256(seed.encode("utf-8", errors="ignore")).hexdigest(),
            parser_name="usb_monitor",
        )
        self.active_sessions.setdefault(drive_letter, []).append(parsed)

    @staticmethod
    def _clear_activity_log() -> None:
        if ACTIVITY_LOG.exists():
            ACTIVITY_LOG.write_text("", encoding="utf-8")


def _read_removable_drives() -> dict[str, dict[str, Any]]:
    powershell = (
        "Get-CimInstance Win32_LogicalDisk -Filter \"DriveType=2\" | "
        "Select-Object DeviceID,VolumeName,FileSystem,Size,FreeSpace | ConvertTo-Json -Depth 3 -Compress"
    )
    result = subprocess.run(
        ["powershell", "-NoProfile", "-Command", powershell],
        capture_output=True,
        text=True,
        timeout=20,
    )
    if result.returncode != 0 or not result.stdout.strip():
        return {}
    try:
        rows = json.loads(result.stdout)
    except json.JSONDecodeError:
        return {}
    devices = rows if isinstance(rows, list) else [rows]
    mapped: dict[str, dict[str, Any]] = {}
    for item in devices:
        letter = str(item.get("DeviceID") or "").strip()
        if letter:
            mapped[letter] = {
                "drive_letter": letter,
                "volume_name": str(item.get("VolumeName") or "Removable Drive"),
                "file_system": str(item.get("FileSystem") or ""),
                "size": int(item.get("Size") or 0),
                "free_space": int(item.get("FreeSpace") or 0),
            }
    return mapped


def ensure_demo_payloads() -> list[str]:
    PAYLOAD_DIR.mkdir(parents=True, exist_ok=True)
    LOG_ROOT.mkdir(parents=True, exist_ok=True)
    payloads = {
        "01_usb_file_drop.cmd": """@echo off
setlocal
set LOGDIR=%LOCALAPPDATA%\\DFIRUsbDemo
if not exist "%LOGDIR%" mkdir "%LOGDIR%"
set OUT=%LOGDIR%\\usb_drop_marker.txt
echo DFIR USB demo file-drop from %~f0 at %DATE% %TIME%> "%OUT%"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$entry=[ordered]@{timestamp=(Get-Date).ToUniversalTime().ToString('o');action='usb_file_drop';process='01_usb_file_drop.cmd';target=$env:OUT;value='Created benign marker file from USB script'}; ($entry|ConvertTo-Json -Compress) | Add-Content -Path (Join-Path $env:LOCALAPPDATA 'DFIRUsbDemo\\activity.jsonl')"
timeout /t 10 /nobreak >nul
endlocal
""",
        "02_usb_registry_persistence.cmd": """@echo off
setlocal
reg add "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" /v DFIRUsbDemo /t REG_SZ /d "notepad.exe" /f >nul
powershell -NoProfile -ExecutionPolicy Bypass -Command "$entry=[ordered]@{timestamp=(Get-Date).ToUniversalTime().ToString('o');action='usb_registry_persistence';process='02_usb_registry_persistence.cmd';target='HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\DFIRUsbDemo';value='Set benign Run key to notepad.exe'}; ($entry|ConvertTo-Json -Compress) | Add-Content -Path (Join-Path $env:LOCALAPPDATA 'DFIRUsbDemo\\activity.jsonl')"
timeout /t 10 /nobreak >nul
endlocal
""",
        "03_usb_process_launch.cmd": """@echo off
setlocal
start "" notepad.exe
powershell -NoProfile -ExecutionPolicy Bypass -Command "$entry=[ordered]@{timestamp=(Get-Date).ToUniversalTime().ToString('o');action='usb_process_execution';process='03_usb_process_launch.cmd';target='notepad.exe';value='Launched Notepad from USB demo script'}; ($entry|ConvertTo-Json -Compress) | Add-Content -Path (Join-Path $env:LOCALAPPDATA 'DFIRUsbDemo\\activity.jsonl')"
timeout /t 10 /nobreak >nul
endlocal
""",
        "04_usb_collection_sim.cmd": """@echo off
setlocal
set LOGDIR=%LOCALAPPDATA%\\DFIRUsbDemo
if not exist "%LOGDIR%" mkdir "%LOGDIR%"
(echo Hostname: %COMPUTERNAME% & whoami) > "%LOGDIR%\\host_inventory.txt"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$entry=[ordered]@{timestamp=(Get-Date).ToUniversalTime().ToString('o');action='usb_collection_simulation';process='04_usb_collection_sim.cmd';target=(Join-Path $env:LOCALAPPDATA 'DFIRUsbDemo\\host_inventory.txt');value='Collected benign hostname/whoami output'}; ($entry|ConvertTo-Json -Compress) | Add-Content -Path (Join-Path $env:LOCALAPPDATA 'DFIRUsbDemo\\activity.jsonl')"
timeout /t 10 /nobreak >nul
endlocal
""",
        "05_usb_cleanup_demo.cmd": """@echo off
setlocal
reg delete "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" /v DFIRUsbDemo /f >nul 2>nul
powershell -NoProfile -ExecutionPolicy Bypass -Command "$entry=[ordered]@{timestamp=(Get-Date).ToUniversalTime().ToString('o');action='usb_cleanup';process='05_usb_cleanup_demo.cmd';target='HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\DFIRUsbDemo';value='Removed DFIR USB demo Run key if present'}; ($entry|ConvertTo-Json -Compress) | Add-Content -Path (Join-Path $env:LOCALAPPDATA 'DFIRUsbDemo\\activity.jsonl')"
timeout /t 5 /nobreak >nul
endlocal
""",
        "README.txt": """USB Attack Demo Pack - Safe Payloads

Copy this folder to your test pendrive.

Recommended demo sequence:
1. Plug the pendrive into the Windows VM/host while the dashboard is open.
2. Run 01_usb_file_drop.cmd
3. Run 02_usb_registry_persistence.cmd
4. Run 03_usb_process_launch.cmd
5. Run 04_usb_collection_sim.cmd
6. Optionally run 05_usb_cleanup_demo.cmd to remove the benign Run key.
7. Unplug the pendrive.
8. In the dashboard, open USB Monitor and click Reconstruct Device Activity.

Notes:
- These scripts are benign. They write local demo markers, optionally create a Run key pointing to notepad.exe, and log actions to %LOCALAPPDATA%\\DFIRUsbDemo\\activity.jsonl.
- The monitor records USB insert/remove and command-line execution from removable drives in near real time.
""",
    }
    written: list[str] = []
    for name, content in payloads.items():
        path = PAYLOAD_DIR / name
        path.write_text(content, encoding="utf-8", newline="\r\n")
        written.append(str(path))
    return written


usb_monitor = UsbActivityMonitor()
