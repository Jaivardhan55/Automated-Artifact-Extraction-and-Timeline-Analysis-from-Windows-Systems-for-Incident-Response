from __future__ import annotations

import hashlib
import json
import math
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from backend.normalization.service import normalize_parsed_events
from backend.parsers.base import ParsedEvent


DATASET_DIR = Path("backend/storage/ml_datasets").resolve()


def generate_synthetic_dataset(
    seed: int = 1337,
    suspicious_chains: int = 120,
    normal_chains: int = 180,
    target_size_mb: int | None = None,
    output_path: Path | None = None,
) -> dict[str, Any]:
    rng = random.Random(seed)
    DATASET_DIR.mkdir(parents=True, exist_ok=True)
    dataset_path = output_path or DATASET_DIR / f"synthetic_dfir_dataset_seed_{seed}.jsonl"

    parsed_events: list[ParsedEvent] = []
    metadata_rows: list[dict[str, Any]] = []
    scenario_counts: dict[str, int] = {}
    base_time = datetime(2026, 1, 3, 7, 15, tzinfo=timezone.utc)

    for index in range(suspicious_chains):
        chain_id = f"suspicious-{index:04d}"
        chain_base = base_time + timedelta(hours=index * 2, minutes=rng.randint(0, 45))
        for event, metadata in _build_suspicious_chain(rng, chain_id, chain_base, index):
            parsed_events.append(event)
            metadata_rows.append(metadata)
            scenario_counts[metadata["scenario"]] = scenario_counts.get(metadata["scenario"], 0) + 1

    for index in range(normal_chains):
        chain_id = f"normal-{index:04d}"
        chain_base = base_time + timedelta(hours=360 + index * 2, minutes=rng.randint(0, 35))
        for event, metadata in _build_normal_chain(rng, chain_id, chain_base, index):
            parsed_events.append(event)
            metadata_rows.append(metadata)
            scenario_counts[metadata["scenario"]] = scenario_counts.get(metadata["scenario"], 0) + 1

    normalized = normalize_parsed_events(parsed_events)
    records: list[dict[str, Any]] = []
    suspicious_records = 0
    for event, metadata in zip(normalized, metadata_rows, strict=True):
        payload = event.copy()
        payload["timestamp"] = payload["timestamp"].astimezone(timezone.utc).isoformat()
        payload["raw_json"] = json.loads(payload["raw_json"])
        suspicious_records += int(metadata["label"])
        records.append(
            {
                "label": metadata["label"],
                "chain_id": metadata["chain_id"],
                "scenario": metadata["scenario"],
                "event": payload,
                "file_hashes": metadata["file_hashes"],
            }
        )

    if target_size_mb and target_size_mb > 0:
        _inflate_records_to_target_size(records, target_size_mb=target_size_mb, seed=seed)

    with dataset_path.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=True) + "\n")

    size_bytes = dataset_path.stat().st_size if dataset_path.exists() else 0

    return {
        "dataset_path": str(dataset_path),
        "seed": seed,
        "records": len(records),
        "suspicious_records": suspicious_records,
        "normal_records": len(records) - suspicious_records,
        "size_bytes": size_bytes,
        "size_mb": round(size_bytes / (1024 * 1024), 2),
        "target_size_mb": target_size_mb,
        "scenarios": dict(sorted(scenario_counts.items())),
    }


def load_dataset_rows(dataset_path: str | Path) -> list[dict[str, Any]]:
    path = Path(dataset_path)
    if not path.exists():
        raise FileNotFoundError(f"Dataset not found: {path}")
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def _build_suspicious_chain(
    rng: random.Random,
    chain_id: str,
    chain_base: datetime,
    index: int,
) -> list[tuple[ParsedEvent, dict[str, Any]]]:
    host = f"lab-host-{(index % 5) + 1}"
    user = ["tanis", "student", "analyst", "guest", "ops"][index % 5]
    drive = ["E:", "F:", "G:", "H:"][index % 4]
    suspicious_families = [
        {
            "scenario": "browser_download_execution_persistence",
            "file_name": rng.choice(["invoice_viewer.exe", "sync_runner.ps1", "update_helper.cmd", "archive_loader.js"]),
            "steps": [
                ("browser_history", 0, "chrome.exe", "download", "Downloaded external payload", "medium"),
                ("prefetch", 1, None, "prefetch_execution", "Execution observed after download", "high"),
                ("registry", 3, "reg.exe", "registry_persistence_set", "Created Run-key persistence", "high"),
                ("shimcache", 5, "appcompatcache", "shimcache_execution", "Execution residue present in shimcache", "medium"),
            ],
        },
        {
            "scenario": "usb_execution_persistence_cleanup",
            "file_name": rng.choice(["portable_dropper.cmd", "usb_sync.exe", "stage_loader.ps1"]),
            "steps": [
                ("usb_activity", 0, "usb_device", "usb_inserted", "Removable media inserted", "medium"),
                ("usb_activity", 1, "cmd.exe", "usb_process_execution", "Process launched from removable drive", "high"),
                ("registry", 3, "reg.exe", "registry_persistence_set", "Persistence created after USB launch", "high"),
                ("usb_activity", 5, "cmd.exe", "usb_cleanup", "Cleanup executed from removable drive", "medium"),
            ],
        },
        {
            "scenario": "lnk_prefetch_startup_chain",
            "file_name": rng.choice(["startup_bridge.exe", "autoopen_agent.vbs", "dochelper.hta"]),
            "steps": [
                ("lnk", 0, "startup_link", "link_open", "Startup link opened", "medium"),
                ("prefetch", 1, None, "prefetch_execution", "Executable launched through startup link", "high"),
                ("registry", 3, "reg.exe", "registry_persistence_set", "Secondary persistence path created", "high"),
                ("evtx", 4, None, "process_start", "Process creation logged in EVTX", "high"),
            ],
        },
        {
            "scenario": "download_execution_collection_cleanup",
            "file_name": rng.choice(["collector.exe", "inventory_runner.ps1", "archive_stage.bat"]),
            "steps": [
                ("browser_history", 0, "msedge.exe", "download", "Downloaded external collection tool", "medium"),
                ("prefetch", 2, None, "prefetch_execution", "Collection executable launched", "high"),
                ("evtx", 4, None, "process_start", "Command-line collection activity started", "high"),
                ("usb_activity", 7, "cmd.exe", "usb_cleanup", "Cleanup script invoked after collection", "medium"),
            ],
        },
    ]
    family = suspicious_families[index % len(suspicious_families)]
    file_name = family["file_name"]
    target_path = f"C:/Users/{user}/Downloads/{file_name}"
    registry_target = fr"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\{Path(file_name).stem}"
    startup_target = f"C:/Users/{user}/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/{Path(file_name).stem}.lnk"
    removable_target = f"{drive}\\{file_name}"

    events: list[tuple[ParsedEvent, dict[str, Any]]] = []
    for step_index, step in enumerate(family["steps"]):
        artifact_type, minute_offset, process, action, value, severity = step
        timestamp = chain_base + timedelta(minutes=minute_offset)
        resolved_process = process or file_name
        target = target_path
        if artifact_type == "registry":
            target = registry_target
        elif artifact_type == "lnk":
            target = startup_target
        elif artifact_type == "usb_activity":
            target = removable_target if "execution" in action or "cleanup" in action else drive
        elif artifact_type == "evtx":
            target = target_path

        content = f"{chain_id}|{step_index}|{artifact_type}|{resolved_process}|{action}|{target}|{value}".encode("utf-8")
        hashes = _hash_bundle(content)
        raw_json = {
            "chain_id": chain_id,
            "scenario": family["scenario"],
            "hashes": hashes,
            "source_type": "external",
            "label": "suspicious",
            "family": family["scenario"],
        }
        event = ParsedEvent(
            timestamp=timestamp,
            artifact_type=artifact_type,
            source_path=f"C:/synthetic/{chain_id}/{artifact_type}_{step_index}.bin",
            host=host,
            user=user,
            process=resolved_process,
            action=action,
            target=target,
            value=value,
            severity=severity,
            confidence=round(0.82 + rng.random() * 0.16, 2),
            raw_json=raw_json,
            evidence_hash=hashes["sha256"],
            parser_name=f"{artifact_type}_parser" if artifact_type != "usb_activity" else "usb_monitor",
        )
        events.append((event, {"chain_id": chain_id, "label": 1, "scenario": family["scenario"], "file_hashes": hashes}))
    return events


def _build_normal_chain(
    rng: random.Random,
    chain_id: str,
    chain_base: datetime,
    index: int,
) -> list[tuple[ParsedEvent, dict[str, Any]]]:
    host = f"lab-host-{(index % 5) + 1}"
    user = ["tanis", "student", "analyst", "guest", "ops"][index % 5]
    normal_families = [
        {
            "scenario": "routine_browser_office_flow",
            "steps": [
                ("browser_history", 0, "chrome.exe", "visit", "https://intranet.local/home", "Visited internal intranet page", "low"),
                ("lnk", 2, "recent_docs", "link_open", "C:/Users/Public/Documents/Agenda.docx", "Opened office document", "low"),
                ("prefetch", 4, "explorer.exe", "prefetch_execution", "C:/Windows/explorer.exe", "Shell launch", "low"),
                ("evtx", 6, "winlogon.exe", "logon", "domain-user-logon", "Interactive user logon", "medium"),
            ],
        },
        {
            "scenario": "benign_admin_maintenance",
            "steps": [
                ("evtx", 0, "powershell.exe", "process_start", "C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe", "Benign admin maintenance task", "medium"),
                ("registry", 2, "reg.exe", "registry_read", r"HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion", "Read system configuration", "low"),
                ("prefetch", 4, "mmc.exe", "prefetch_execution", "C:/Windows/System32/mmc.exe", "Opened management console", "low"),
                ("browser_history", 8, "msedge.exe", "visit", "https://portal.office.local", "Visited internal portal", "low"),
            ],
        },
        {
            "scenario": "software_install_without_persistence",
            "steps": [
                ("browser_history", 0, "chrome.exe", "download", f"C:/Users/{user}/Downloads/teams_update.msi", "Downloaded signed business software installer", "low"),
                ("prefetch", 3, "msiexec.exe", "prefetch_execution", "C:/Windows/System32/msiexec.exe", "Installed trusted software", "medium"),
                ("evtx", 6, "msiexec.exe", "process_start", "C:/Windows/System32/msiexec.exe", "Installer process created", "medium"),
                ("lnk", 11, "recent_apps", "link_open", "C:/Program Files/App/app.exe", "Opened installed application", "low"),
            ],
        },
        {
            "scenario": "document_download_no_execution",
            "steps": [
                ("browser_history", 0, "chrome.exe", "download", f"C:/Users/{user}/Downloads/quarterly_report.pdf", "Downloaded PDF document", "low"),
                ("lnk", 1, "recent_docs", "link_open", f"C:/Users/{user}/Downloads/quarterly_report.pdf", "Opened downloaded PDF", "low"),
                ("browser_history", 4, "chrome.exe", "visit", "https://docs.internal.local", "Visited internal docs portal", "low"),
                ("evtx", 7, "winlogon.exe", "logon", "remote-assistance-logon", "Remote support login event", "medium"),
            ],
        },
        {
            "scenario": "borderline_scripted_inventory",
            "steps": [
                ("evtx", 0, "powershell.exe", "process_start", "C:/Scripts/inventory.ps1", "Ran signed inventory script", "medium"),
                ("prefetch", 2, "powershell.exe", "prefetch_execution", "C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe", "Inventory script execution", "medium"),
                ("registry", 4, "reg.exe", "registry_read", r"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer", "Read explorer preferences", "low"),
                ("browser_history", 9, "msedge.exe", "visit", "https://assetdb.internal.local", "Visited asset database", "low"),
            ],
        },
    ]
    family = normal_families[index % len(normal_families)]
    events: list[tuple[ParsedEvent, dict[str, Any]]] = []
    for step_index, step in enumerate(family["steps"]):
        artifact_type, minute_offset, process, action, target, value, severity = step
        timestamp = chain_base + timedelta(minutes=minute_offset + rng.randint(0, 1))
        content = f"{chain_id}|{step_index}|{artifact_type}|{process}|{action}|{target}|{value}".encode("utf-8")
        hashes = _hash_bundle(content)
        raw_json = {
            "chain_id": chain_id,
            "scenario": family["scenario"],
            "hashes": hashes,
            "source_type": "external" if "download" in action and target.endswith(".msi") else "internal",
            "label": "normal",
            "family": family["scenario"],
        }
        event = ParsedEvent(
            timestamp=timestamp,
            artifact_type=artifact_type,
            source_path=f"C:/synthetic/{chain_id}/{artifact_type}_{step_index}.bin",
            host=host,
            user=user,
            process=process,
            action=action,
            target=target,
            value=value,
            severity=severity,
            confidence=round(0.72 + rng.random() * 0.18, 2),
            raw_json=raw_json,
            evidence_hash=hashes["sha256"],
            parser_name=f"{artifact_type}_parser",
        )
        events.append((event, {"chain_id": chain_id, "label": 0, "scenario": family["scenario"], "file_hashes": hashes}))
    return events


def _hash_bundle(content: bytes) -> dict[str, str]:
    return {
        "md5": hashlib.md5(content).hexdigest(),
        "sha1": hashlib.sha1(content).hexdigest(),
        "sha256": hashlib.sha256(content).hexdigest(),
    }


def _inflate_records_to_target_size(records: list[dict[str, Any]], target_size_mb: int, seed: int) -> None:
    if not records:
        return
    target_bytes = target_size_mb * 1024 * 1024
    serialized = [json.dumps(record, ensure_ascii=True) for record in records]
    current_bytes = sum(len(row.encode("utf-8")) + 1 for row in serialized)
    if current_bytes >= target_bytes:
        return

    extra_per_record = math.ceil((target_bytes - current_bytes) / max(len(records), 1))
    for index, record in enumerate(records):
        raw_json = record["event"].setdefault("raw_json", {})
        parser_payload = raw_json.setdefault("parser_payload", {})
        parser_payload["telemetry_blob"] = _telemetry_blob(
            chain_id=record["chain_id"],
            scenario=record["scenario"],
            record_index=index,
            seed=seed,
            char_count=extra_per_record,
        )


def _telemetry_blob(chain_id: str, scenario: str, record_index: int, seed: int, char_count: int) -> str:
    base_lines = [
        f"session={chain_id}",
        f"scenario={scenario}",
        f"seed={seed}",
        f"record_index={record_index}",
        "provider=synthetic-edr",
        "channel=windows-dfir-telemetry",
        "observation=timeline-correlation artifact-normalization score-enrichment vector-retrieval",
        "entities=process target host user registry prefetch evtx lnk browser usb",
    ]
    block = "\n".join(base_lines) + "\n"
    repeated = (block * ((char_count // max(len(block), 1)) + 2))[: max(char_count, 0)]
    return repeated
