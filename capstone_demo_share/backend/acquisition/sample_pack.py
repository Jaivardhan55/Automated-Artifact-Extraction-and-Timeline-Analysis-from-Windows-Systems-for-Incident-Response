from __future__ import annotations

import shutil
import sqlite3
import struct
from datetime import datetime, timedelta, timezone
from pathlib import Path

from backend.config import settings

FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def ensure_sample_pack() -> list[Path]:
    settings.ensure_directories()
    created: list[Path] = []
    created.append(_write_evtx_xml(settings.sample_pack_path / "security.evtx"))
    created.append(_write_prefetch(settings.sample_pack_path / "EVILTOOL.EXE-12345678.pf"))
    created.append(_write_lnk(settings.sample_pack_path / "startup_evil.lnk"))
    created.append(_write_browser_history(settings.sample_pack_path / "History"))

    source_hive = Path("datasets/ugrd-nr/[nr]-##-1_all-in-one_v13/[nr]-##-1_all-in-one_v13.hive").resolve()
    if source_hive.exists():
        target_hive = settings.sample_pack_path / "NTUSER.DAT"
        shutil.copy2(source_hive, target_hive)
        created.append(target_hive)

    return created


def _write_evtx_xml(path: Path) -> Path:
    now = datetime.now(timezone.utc).replace(microsecond=0)
    xml = f"""<Events>
  <Event>
    <System>
      <Provider Name="Microsoft-Windows-Security-Auditing" />
      <EventID>4624</EventID>
      <TimeCreated SystemTime="{(now - timedelta(minutes=7)).isoformat().replace('+00:00', 'Z')}" />
      <Computer>{settings.app_env}-demo-host</Computer>
      <Security UserID="S-1-5-21-demo" />
    </System>
    <EventData>
      <Data Name="TargetUserName">demo-user</Data>
      <Data Name="ProcessName">C:\\Windows\\System32\\winlogon.exe</Data>
    </EventData>
  </Event>
  <Event>
    <System>
      <Provider Name="Microsoft-Windows-Security-Auditing" />
      <EventID>4688</EventID>
      <TimeCreated SystemTime="{(now - timedelta(minutes=3)).isoformat().replace('+00:00', 'Z')}" />
      <Computer>{settings.app_env}-demo-host</Computer>
      <Security UserID="demo-user" />
    </System>
    <EventData>
      <Data Name="NewProcessName">C:\\Users\\demo-user\\Downloads\\eviltool.exe</Data>
      <Data Name="CommandLine">"C:\\Users\\demo-user\\Downloads\\eviltool.exe" --install</Data>
    </EventData>
  </Event>
</Events>
"""
    path.write_text(xml, encoding="utf-8")
    return path


def _write_prefetch(path: Path) -> Path:
    data = bytearray(512)
    struct.pack_into("<I", data, 0, 30)
    data[4:8] = b"SCCA"
    exe_name = "EVILTOOL.EXE".encode("utf-16le")
    data[16 : 16 + len(exe_name)] = exe_name
    run_time = _dt_to_filetime(datetime.now(timezone.utc) - timedelta(minutes=2))
    for offset in [128, 136]:
        struct.pack_into("<Q", data, offset, run_time)
    struct.pack_into("<I", data, 208, 3)
    path.write_bytes(bytes(data))
    return path


def _write_lnk(path: Path) -> Path:
    data = bytearray(512)
    struct.pack_into("<I", data, 0, 0x4C)
    timestamp = _dt_to_filetime(datetime.now(timezone.utc) - timedelta(minutes=1))
    struct.pack_into("<Q", data, 28, timestamp)
    struct.pack_into("<Q", data, 36, timestamp)
    struct.pack_into("<Q", data, 44, timestamp)
    target = b"C:\\Users\\demo-user\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\eviltool.exe"
    data[80 : 80 + len(target)] = target
    path.write_bytes(bytes(data))
    return path


def _write_browser_history(path: Path) -> Path:
    if path.exists():
        path.unlink()
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT)")
    conn.execute("CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER)")
    conn.execute("CREATE TABLE downloads(id INTEGER PRIMARY KEY, target_path TEXT, tab_url TEXT, start_time INTEGER, total_bytes INTEGER)")
    now = datetime.now(timezone.utc)
    visit_time = _dt_to_chrome(now - timedelta(minutes=5))
    download_time = _dt_to_chrome(now - timedelta(minutes=4))
    conn.execute(
        "INSERT INTO urls(id, url, title) VALUES(1, ?, ?)",
        ("https://malicious.example/payload", "payload"),
    )
    conn.execute("INSERT INTO visits(url, visit_time) VALUES(1, ?)", (visit_time,))
    conn.execute(
        "INSERT INTO downloads(target_path, tab_url, start_time, total_bytes) VALUES(?, ?, ?, ?)",
        (r"C:\Users\demo-user\Downloads\eviltool.exe", "https://malicious.example/payload", download_time, 204800),
    )
    conn.commit()
    conn.close()
    return path


def _dt_to_filetime(value: datetime) -> int:
    return int((value - FILETIME_EPOCH).total_seconds() * 10_000_000)


def _dt_to_chrome(value: datetime) -> int:
    return int((value - FILETIME_EPOCH).total_seconds() * 1_000_000)
