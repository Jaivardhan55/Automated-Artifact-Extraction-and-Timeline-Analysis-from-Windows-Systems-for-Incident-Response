from __future__ import annotations

import hashlib
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import delete, func, select

from backend.clustering.service import rebuild_clusters
from backend.database import SessionLocal
from backend.models import ArtifactFile, IncidentCluster, NormalizedEvent
from backend.normalization.dedupe import deduplicate_events
from backend.normalization.service import normalize_parsed_events
from backend.parsers.base import ParsedEvent
from backend.scoring.service import score_all_events


DEMO_SOURCE_PREFIX = "C:/synthetic-diverse"
USERS = ["tanis", "analyst", "student", "guest", "ops", "auditor", "svc_patch"]
HOSTS = [f"lab-host-{index}" for index in range(1, 9)]
WORDS_A = ["apollo", "nova", "ember", "cobalt", "atlas", "delta", "mercury", "zenith", "quartz", "pulse"]
WORDS_B = ["sync", "report", "bridge", "agent", "task", "update", "audit", "review", "stage", "helper"]
SAFE_DOCS = ["Agenda.docx", "QuarterlyPlan.xlsx", "PolicyUpdate.pdf", "HelpdeskGuide.docx", "StaffNotice.pdf"]
INTERNAL_SITES = [
    "https://portal.office.local",
    "https://intranet.local/home",
    "https://assetdb.internal.local",
    "https://support.internal.local",
    "https://docs.internal.local",
]


def seed_diverse_demo_events(
    target_events: int = 720,
    seed: int = 20260406,
    replace_existing: bool = True,
) -> dict[str, Any]:
    rng = random.Random(seed)
    parsed_events = _build_demo_event_corpus(rng, target_events)
    normalized = normalize_parsed_events(parsed_events)

    with SessionLocal() as db:
        existing_before = int(
            db.execute(select(func.count(NormalizedEvent.event_id)).where(NormalizedEvent.duplicate_of.is_(None))).scalar() or 0
        )

        removed_rows = 0
        if replace_existing:
            removed_rows = _remove_demo_rows(db)

        artifact_map: dict[str, int] = {}
        accepted, duplicate_count = deduplicate_events(db, normalized)

        for payload in accepted:
            source_path = payload["source_path"]
            artifact_id = artifact_map.get(source_path)
            if artifact_id is None:
                artifact = ArtifactFile(
                    source_path=source_path,
                    sha256=payload["evidence_hash"],
                    host=payload["host"],
                    user=payload["user"],
                    size_bytes=len(payload["raw_json"].encode("utf-8")),
                    modified_at=payload["timestamp"],
                    parser_name=payload["parser_name"],
                    status="simulated",
                )
                db.add(artifact)
                db.flush()
                artifact_id = artifact.id
                artifact_map[source_path] = artifact_id
            payload["artifact_id"] = artifact_id
            db.merge(NormalizedEvent(**payload))

        score_all_events(db, apply_optional_ml=False)
        rebuild_clusters(db)
        score_all_events(db, apply_optional_ml=True)
        clusters = rebuild_clusters(db)
        db.commit()

        total_events = int(
            db.execute(select(func.count(NormalizedEvent.event_id)).where(NormalizedEvent.duplicate_of.is_(None))).scalar() or 0
        )
        suspicious_events = int(
            db.execute(
                select(func.count(NormalizedEvent.event_id)).where(
                    NormalizedEvent.duplicate_of.is_(None),
                    NormalizedEvent.score >= 75,
                )
            ).scalar()
            or 0
        )
        score_bands = _score_band_counts(db)

    return {
        "seed": seed,
        "target_events": target_events,
        "generated_events": len(parsed_events),
        "inserted_events": len(accepted),
        "duplicates": duplicate_count,
        "removed_previous_demo_events": removed_rows,
        "existing_before": existing_before,
        "total_events": total_events,
        "high_risk_events": suspicious_events,
        "cluster_count": len(clusters),
        "score_bands": score_bands,
    }


def _build_demo_event_corpus(rng: random.Random, target_events: int) -> list[ParsedEvent]:
    events: list[ParsedEvent] = []
    chain_index = 0
    base_time = datetime(2026, 1, 2, 8, 0, tzinfo=timezone.utc)

    suspicious_target = max(60, int(target_events * 0.18))
    borderline_target = max(120, int(target_events * 0.24))
    benign_target = max(target_events - suspicious_target - borderline_target, 200)

    suspicious_builders = [
        _family_browser_dropper,
        _family_usb_exec,
        _family_startup_link,
        _family_encoded_powershell,
        _family_service_install,
        _family_remote_tool_abuse,
    ]
    borderline_builders = [
        _family_signed_inventory,
        _family_installer_update,
        _family_archive_review,
        _family_remote_support,
        _family_admin_share_copy,
        _family_macro_document_open,
    ]
    benign_builders = [
        _family_browser_browsing,
        _family_office_workflow,
        _family_logon_activity,
        _family_defender_scan,
        _family_backup_sync,
        _family_printer_activity,
        _family_registry_audit,
        _family_collaboration_apps,
    ]

    while len(events) < suspicious_target:
        builder = suspicious_builders[chain_index % len(suspicious_builders)]
        chain_base = base_time + timedelta(minutes=chain_index * 33 + rng.randint(0, 9))
        events.extend(builder(rng, f"susp-{chain_index:04d}", chain_base, chain_index))
        chain_index += 1

    while len(events) < suspicious_target + borderline_target:
        builder = borderline_builders[chain_index % len(borderline_builders)]
        chain_base = base_time + timedelta(hours=72, minutes=chain_index * 26 + rng.randint(0, 12))
        events.extend(builder(rng, f"border-{chain_index:04d}", chain_base, chain_index))
        chain_index += 1

    while len(events) < target_events:
        builder = benign_builders[chain_index % len(benign_builders)]
        chain_base = base_time + timedelta(hours=180, minutes=chain_index * 18 + rng.randint(0, 15))
        events.extend(builder(rng, f"benign-{chain_index:04d}", chain_base, chain_index))
        chain_index += 1

    return events[:target_events]


def _family_browser_dropper(rng: random.Random, chain_id: str, chain_base: datetime, index: int) -> list[ParsedEvent]:
    user, host = _entity_pair(index)
    filename = _artifact_name(rng, index, [".exe", ".ps1", ".cmd", ".js"])
    target_path = f"C:/Users/{user}/Downloads/{filename}"
    run_key = fr"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\{Path(filename).stem}"
    return [
        _event(chain_id, 0, "browser_history", host, user, "chrome.exe", "download", target_path, "Downloaded external payload", "medium", 0.68 + rng.random() * 0.1, "external", chain_base),
        _event(chain_id, 2, "prefetch", host, user, filename, "prefetch_execution", target_path, "Execution observed after download", "medium", 0.72 + rng.random() * 0.12, "external", chain_base),
        _event(chain_id, 5, "evtx", host, user, filename, "process_start", target_path, "Process launch recorded in security log", "high", 0.7 + rng.random() * 0.14, "external", chain_base),
        _event(chain_id, 8, "registry", host, user, "reg.exe", "registry_persistence_set", run_key, "Created user Run persistence", "high", 0.76 + rng.random() * 0.14, "external", chain_base),
        _event(chain_id, 11, "shimcache", host, user, "appcompatcache", "shimcache_execution", target_path, "Execution residue present in shimcache", "medium", 0.62 + rng.random() * 0.14, "external", chain_base),
    ]


def _family_usb_exec(rng: random.Random, chain_id: str, chain_base: datetime, index: int) -> list[ParsedEvent]:
    user, host = _entity_pair(index)
    drive = rng.choice(["E:", "F:", "G:", "H:"])
    filename = _artifact_name(rng, index, [".cmd", ".ps1", ".exe"])
    removable_path = f"{drive}\\{filename}"
    run_key = fr"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\{Path(filename).stem}"
    return [
        _event(chain_id, 0, "usb_activity", host, user, "usb_device", "usb_inserted", drive, "Removable media mounted", "low", 0.78 + rng.random() * 0.08, "removable", chain_base),
        _event(chain_id, 2, "usb_activity", host, user, "cmd.exe", "usb_process_execution", removable_path, "Process launched from removable media", "high", 0.76 + rng.random() * 0.12, "removable", chain_base),
        _event(chain_id, 6, "registry", host, user, "reg.exe", "registry_persistence_set", run_key, "Persistence set after USB execution", "high", 0.72 + rng.random() * 0.14, "removable", chain_base),
        _event(chain_id, 10, "usb_activity", host, user, "cmd.exe", "usb_cleanup", removable_path, "Cleanup command executed from removable media", "medium", 0.64 + rng.random() * 0.12, "removable", chain_base),
    ]


def _family_startup_link(rng: random.Random, chain_id: str, chain_base: datetime, index: int) -> list[ParsedEvent]:
    user, host = _entity_pair(index)
    filename = _artifact_name(rng, index, [".hta", ".vbs", ".exe"])
    startup_lnk = f"C:/Users/{user}/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/{Path(filename).stem}.lnk"
    target_path = f"C:/Users/{user}/AppData/Local/Temp/{filename}"
    run_key = fr"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\{Path(filename).stem}"
    return [
        _event(chain_id, 0, "lnk", host, user, "startup_link", "link_open", startup_lnk, "Startup shortcut triggered", "medium", 0.74 + rng.random() * 0.1, "internal", chain_base),
        _event(chain_id, 2, "prefetch", host, user, filename, "prefetch_execution", target_path, "Executable launched from startup link", "high", 0.78 + rng.random() * 0.12, "internal", chain_base),
        _event(chain_id, 5, "evtx", host, user, filename, "process_start", target_path, "Process creation logged", "high", 0.72 + rng.random() * 0.14, "internal", chain_base),
        _event(chain_id, 8, "registry", host, user, "reg.exe", "registry_persistence_set", run_key, "Run key persistence added", "medium", 0.68 + rng.random() * 0.12, "internal", chain_base),
    ]


def _family_encoded_powershell(rng: random.Random, chain_id: str, chain_base: datetime, index: int) -> list[ParsedEvent]:
    user, host = _entity_pair(index)
    script_name = _artifact_name(rng, index, [".ps1"])
    encoded_target = f"C:/Users/{user}/AppData/Roaming/{script_name}"
    scheduled_target = fr"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\{Path(script_name).stem}_sched"
    return [
        _event(chain_id, 0, "evtx", host, user, "powershell.exe", "process_start", encoded_target, "PowerShell launched with encoded command", "high", 0.69 + rng.random() * 0.12, "internal", chain_base),
        _event(chain_id, 4, "prefetch", host, user, "powershell.exe", "prefetch_execution", "C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe", "Script engine execution observed", "medium", 0.7 + rng.random() * 0.1, "internal", chain_base),
        _event(chain_id, 9, "registry", host, user, "schtasks.exe", "registry_persistence_set", scheduled_target, "Scheduled persistence artefact created", "medium", 0.64 + rng.random() * 0.11, "internal", chain_base),
        _event(chain_id, 13, "browser_history", host, user, "msedge.exe", "visit", "https://paste.internal.example/session", "Operator visited staging reference", "low", 0.48 + rng.random() * 0.08, "external", chain_base),
    ]


def _family_service_install(rng: random.Random, chain_id: str, chain_base: datetime, index: int) -> list[ParsedEvent]:
    user, host = _entity_pair(index)
    service_name = _stem_name(rng, index)
    service_target = fr"HKLM\System\CurrentControlSet\Services\{service_name}"
    binary_path = f"C:/ProgramData/{service_name}.exe"
    return [
        _event(chain_id, 0, "evtx", host, user, "sc.exe", "process_start", binary_path, "Service control utility invoked", "medium", 0.63 + rng.random() * 0.11, "internal", chain_base),
        _event(chain_id, 3, "registry", host, user, "reg.exe", "registry_persistence_set", service_target, "New service configuration written", "high", 0.68 + rng.random() * 0.12, "internal", chain_base),
        _event(chain_id, 6, "prefetch", host, user, f"{service_name}.exe", "prefetch_execution", binary_path, "Service binary executed", "high", 0.72 + rng.random() * 0.12, "internal", chain_base),
        _event(chain_id, 10, "evtx", host, user, f"{service_name}.exe", "service_start", binary_path, "Service start event recorded", "medium", 0.58 + rng.random() * 0.1, "internal", chain_base),
    ]


def _family_remote_tool_abuse(rng: random.Random, chain_id: str, chain_base: datetime, index: int) -> list[ParsedEvent]:
    user, host = _entity_pair(index)
    tool_name = _artifact_name(rng, index, [".exe"])
    target_path = f"C:/Users/{user}/Downloads/{tool_name}"
    return [
        _event(chain_id, 0, "browser_history", host, user, "chrome.exe", "download", target_path, "Downloaded remote support utility", "medium", 0.6 + rng.random() * 0.12, "external", chain_base),
        _event(chain_id, 4, "prefetch", host, user, tool_name, "prefetch_execution", target_path, "Remote tool executed", "medium", 0.66 + rng.random() * 0.1, "external", chain_base),
        _event(chain_id, 7, "evtx", host, user, tool_name, "process_start", target_path, "Remote utility launched with session flags", "medium", 0.61 + rng.random() * 0.11, "external", chain_base),
        _event(chain_id, 11, "browser_history", host, user, "chrome.exe", "visit", "https://support.vendor.example/relay", "Relay endpoint contacted", "low", 0.46 + rng.random() * 0.08, "external", chain_base),
    ]


def _family_signed_inventory(rng: random.Random, chain_id: str, chain_base: datetime, index: int) -> list[ParsedEvent]:
    user, host = _entity_pair(index)
    script_name = f"inventory_{index:03d}.ps1"
    return [
        _event(chain_id, 0, "evtx", host, user, "powershell.exe", "process_start", f"C:/Scripts/{script_name}", "Signed inventory script launched", "medium", 0.52 + rng.random() * 0.1, "internal", chain_base),
        _event(chain_id, 2, "prefetch", host, user, "powershell.exe", "prefetch_execution", "C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe", "Inventory script execution traced", "low", 0.5 + rng.random() * 0.08, "internal", chain_base),
        _event(chain_id, 6, "registry", host, user, "reg.exe", "registry_read", r"HKLM\Software\Microsoft\Windows NT\CurrentVersion", "Read OS version metadata", "low", 0.44 + rng.random() * 0.08, "internal", chain_base),
        _event(chain_id, 9, "browser_history", host, user, "msedge.exe", "visit", "https://assetdb.internal.local", "Visited internal asset database", "low", 0.42 + rng.random() * 0.08, "internal", chain_base),
    ]


def _family_installer_update(rng: random.Random, chain_id: str, chain_base: datetime, index: int) -> list[ParsedEvent]:
    user, host = _entity_pair(index)
    installer = f"vendor_update_{index:03d}.msi"
    return [
        _event(chain_id, 0, "browser_history", host, user, "chrome.exe", "download", f"C:/Users/{user}/Downloads/{installer}", "Downloaded signed line-of-business installer", "low", 0.4 + rng.random() * 0.08, "external", chain_base),
        _event(chain_id, 3, "prefetch", host, user, "msiexec.exe", "prefetch_execution", "C:/Windows/System32/msiexec.exe", "Installer engine execution", "low", 0.46 + rng.random() * 0.08, "internal", chain_base),
        _event(chain_id, 7, "evtx", host, user, "msiexec.exe", "process_start", "C:/Windows/System32/msiexec.exe", "Installer created child process", "medium", 0.5 + rng.random() * 0.08, "internal", chain_base),
        _event(chain_id, 12, "lnk", host, user, "recent_apps", "link_open", "C:/Program Files/Vendor/App.exe", "User opened installed application", "low", 0.38 + rng.random() * 0.08, "internal", chain_base),
    ]


def _family_archive_review(rng: random.Random, chain_id: str, chain_base: datetime, index: int) -> list[ParsedEvent]:
    user, host = _entity_pair(index)
    archive = f"case_bundle_{index:03d}.zip"
    return [
        _event(chain_id, 0, "browser_history", host, user, "msedge.exe", "download", f"C:/Users/{user}/Downloads/{archive}", "Downloaded archive bundle", "low", 0.36 + rng.random() * 0.07, "external", chain_base),
        _event(chain_id, 5, "evtx", host, user, "explorer.exe", "extract_archive", f"C:/Users/{user}/Downloads/{archive}", "Archive extracted in Explorer", "low", 0.4 + rng.random() * 0.08, "internal", chain_base),
        _event(chain_id, 9, "lnk", host, user, "recent_docs", "link_open", f"C:/Users/{user}/Downloads/Readme_{index:03d}.pdf", "Opened extracted PDF", "low", 0.34 + rng.random() * 0.08, "internal", chain_base),
    ]


def _family_remote_support(rng: random.Random, chain_id: str, chain_base: datetime, index: int) -> list[ParsedEvent]:
    user, host = _entity_pair(index)
    return [
        _event(chain_id, 0, "evtx", host, user, "winlogon.exe", "logon", f"{host}\\{user}", "Remote support technician logon", "medium", 0.48 + rng.random() * 0.08, "internal", chain_base),
        _event(chain_id, 3, "browser_history", host, user, "msedge.exe", "visit", "https://support.internal.local/session", "Visited support session portal", "low", 0.4 + rng.random() * 0.07, "internal", chain_base),
        _event(chain_id, 6, "evtx", host, user, "mmc.exe", "process_start", "C:/Windows/System32/mmc.exe", "Management console opened", "low", 0.43 + rng.random() * 0.08, "internal", chain_base),
    ]


def _family_admin_share_copy(rng: random.Random, chain_id: str, chain_base: datetime, index: int) -> list[ParsedEvent]:
    user, host = _entity_pair(index)
    tool_name = f"diag_tool_{index:03d}.exe"
    return [
        _event(chain_id, 0, "evtx", host, user, "explorer.exe", "network_share_copy", fr"\\fileserver\tools\{tool_name}", "Copied diagnostic tool from admin share", "medium", 0.47 + rng.random() * 0.09, "internal", chain_base),
        _event(chain_id, 4, "prefetch", host, user, tool_name, "prefetch_execution", f"C:/Temp/{tool_name}", "Diagnostic tool launched for troubleshooting", "medium", 0.49 + rng.random() * 0.08, "internal", chain_base),
        _event(chain_id, 8, "registry", host, user, "reg.exe", "registry_read", r"HKLM\Software\Company\Support", "Read support configuration", "low", 0.42 + rng.random() * 0.08, "internal", chain_base),
        _event(chain_id, 12, "browser_history", host, user, "msedge.exe", "visit", "https://kb.internal.local/article/patch", "Viewed internal remediation article", "low", 0.35 + rng.random() * 0.07, "internal", chain_base),
    ]


def _family_macro_document_open(rng: random.Random, chain_id: str, chain_base: datetime, index: int) -> list[ParsedEvent]:
    user, host = _entity_pair(index)
    doc_name = f"Quarterly_Review_{index:03d}.docm"
    return [
        _event(chain_id, 0, "browser_history", host, user, "chrome.exe", "download", f"C:/Users/{user}/Downloads/{doc_name}", "Downloaded macro-enabled document", "medium", 0.52 + rng.random() * 0.07, "external", chain_base),
        _event(chain_id, 4, "lnk", host, user, "recent_docs", "link_open", f"C:/Users/{user}/Downloads/{doc_name}", "Opened downloaded document", "medium", 0.48 + rng.random() * 0.08, "internal", chain_base),
        _event(chain_id, 7, "evtx", host, user, "WINWORD.EXE", "process_start", f"C:/Users/{user}/Downloads/{doc_name}", "Office application started with document", "medium", 0.5 + rng.random() * 0.08, "internal", chain_base),
    ]


def _family_browser_browsing(rng: random.Random, chain_id: str, chain_base: datetime, index: int) -> list[ParsedEvent]:
    user, host = _entity_pair(index)
    return [
        _event(chain_id, 0, "browser_history", host, user, rng.choice(["chrome.exe", "msedge.exe"]), "visit", rng.choice(INTERNAL_SITES), "Visited internal portal", "low", 0.28 + rng.random() * 0.05, "internal", chain_base),
        _event(chain_id, 5, "browser_history", host, user, rng.choice(["chrome.exe", "msedge.exe"]), "visit", "https://status.internal.local", "Viewed service status page", "low", 0.26 + rng.random() * 0.05, "internal", chain_base),
    ]


def _family_office_workflow(rng: random.Random, chain_id: str, chain_base: datetime, index: int) -> list[ParsedEvent]:
    user, host = _entity_pair(index)
    document = rng.choice(SAFE_DOCS)
    return [
        _event(chain_id, 0, "lnk", host, user, "recent_docs", "link_open", f"C:/Users/{user}/Documents/{document}", "Opened routine office document", "low", 0.3 + rng.random() * 0.06, "internal", chain_base),
        _event(chain_id, 4, "evtx", host, user, "explorer.exe", "file_open", f"C:/Users/{user}/Documents/{document}", "Document opened in shell", "low", 0.32 + rng.random() * 0.06, "internal", chain_base),
        _event(chain_id, 8, "browser_history", host, user, "msedge.exe", "visit", "https://sharepoint.internal.local", "Visited document collaboration site", "low", 0.27 + rng.random() * 0.05, "internal", chain_base),
    ]


def _family_logon_activity(rng: random.Random, chain_id: str, chain_base: datetime, index: int) -> list[ParsedEvent]:
    user, host = _entity_pair(index)
    return [
        _event(chain_id, 0, "evtx", host, user, "winlogon.exe", "logon", f"{host}\\{user}", "Interactive logon", "low", 0.34 + rng.random() * 0.05, "internal", chain_base),
        _event(chain_id, 35, "evtx", host, user, "winlogon.exe", "logoff", f"{host}\\{user}", "Interactive logoff", "low", 0.33 + rng.random() * 0.05, "internal", chain_base),
    ]


def _family_defender_scan(rng: random.Random, chain_id: str, chain_base: datetime, index: int) -> list[ParsedEvent]:
    user, host = _entity_pair(index)
    return [
        _event(chain_id, 0, "evtx", host, user, "MsMpEng.exe", "defender_scan_start", "C:/", "Routine Defender quick scan", "low", 0.38 + rng.random() * 0.06, "internal", chain_base),
        _event(chain_id, 11, "evtx", host, user, "MsMpEng.exe", "defender_scan_complete", "C:/", "Routine Defender quick scan completed", "low", 0.39 + rng.random() * 0.06, "internal", chain_base),
    ]


def _family_backup_sync(rng: random.Random, chain_id: str, chain_base: datetime, index: int) -> list[ParsedEvent]:
    user, host = _entity_pair(index)
    return [
        _event(chain_id, 0, "evtx", host, user, "OneDrive.exe", "sync_start", f"C:/Users/{user}/OneDrive", "Cloud sync started", "low", 0.31 + rng.random() * 0.05, "internal", chain_base),
        _event(chain_id, 6, "browser_history", host, user, "chrome.exe", "visit", "https://onedrive.live.internal", "Viewed sync portal", "low", 0.26 + rng.random() * 0.05, "internal", chain_base),
        _event(chain_id, 16, "evtx", host, user, "OneDrive.exe", "sync_complete", f"C:/Users/{user}/OneDrive", "Cloud sync completed", "low", 0.32 + rng.random() * 0.05, "internal", chain_base),
    ]


def _family_printer_activity(rng: random.Random, chain_id: str, chain_base: datetime, index: int) -> list[ParsedEvent]:
    user, host = _entity_pair(index)
    return [
        _event(chain_id, 0, "evtx", host, user, "spoolsv.exe", "print_job_start", "OfficePrinter-01", "User print job queued", "low", 0.35 + rng.random() * 0.05, "internal", chain_base),
        _event(chain_id, 4, "evtx", host, user, "spoolsv.exe", "print_job_complete", "OfficePrinter-01", "User print job completed", "low", 0.34 + rng.random() * 0.05, "internal", chain_base),
    ]


def _family_registry_audit(rng: random.Random, chain_id: str, chain_base: datetime, index: int) -> list[ParsedEvent]:
    user, host = _entity_pair(index)
    return [
        _event(chain_id, 0, "registry", host, user, "reg.exe", "registry_read", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer", "Read explorer preferences", "low", 0.28 + rng.random() * 0.05, "internal", chain_base),
        _event(chain_id, 4, "registry", host, user, "reg.exe", "registry_read", r"HKLM\Software\Microsoft\Windows\CurrentVersion\Policies", "Read policy configuration", "low", 0.29 + rng.random() * 0.05, "internal", chain_base),
        _event(chain_id, 8, "evtx", host, user, "mmc.exe", "process_start", "C:/Windows/System32/mmc.exe", "Administrative console opened", "low", 0.34 + rng.random() * 0.05, "internal", chain_base),
    ]


def _family_collaboration_apps(rng: random.Random, chain_id: str, chain_base: datetime, index: int) -> list[ParsedEvent]:
    user, host = _entity_pair(index)
    app = rng.choice(["Teams.exe", "OUTLOOK.EXE", "Slack.exe"])
    return [
        _event(chain_id, 0, "prefetch", host, user, app, "prefetch_execution", f"C:/Users/{user}/AppData/Local/{app}", "Collaboration app launched", "low", 0.33 + rng.random() * 0.05, "internal", chain_base),
        _event(chain_id, 5, "browser_history", host, user, "msedge.exe", "visit", "https://calendar.internal.local", "Viewed meeting calendar", "low", 0.25 + rng.random() * 0.05, "internal", chain_base),
    ]


def _event(
    chain_id: str,
    minute_offset: int,
    artifact_type: str,
    host: str,
    user: str,
    process: str,
    action: str,
    target: str,
    value: str,
    severity: str,
    confidence: float,
    source_type: str,
    chain_base: datetime,
) -> ParsedEvent:
    timestamp = chain_base + timedelta(minutes=minute_offset)
    content = f"{chain_id}|{artifact_type}|{host}|{user}|{process}|{action}|{target}|{value}|{timestamp.isoformat()}".encode("utf-8")
    evidence_hash = hashlib.sha256(content).hexdigest()
    parser_name = "usb_monitor" if artifact_type == "usb_activity" else f"{artifact_type}_parser"
    return ParsedEvent(
        timestamp=timestamp,
        artifact_type=artifact_type,
        source_path=f"{DEMO_SOURCE_PREFIX}/{chain_id}/{artifact_type}_{minute_offset}.bin",
        host=host,
        user=user,
        process=process,
        action=action,
        target=target,
        value=value,
        severity=severity,
        confidence=round(max(0.18, min(confidence, 0.96)), 2),
        raw_json={
            "chain_id": chain_id,
            "source_type": source_type,
            "scenario": chain_id.split("-")[0],
            "provenance_marker": "diverse_demo_seed",
        },
        evidence_hash=evidence_hash,
        parser_name=parser_name,
    )


def _entity_pair(index: int) -> tuple[str, str]:
    return USERS[index % len(USERS)], HOSTS[index % len(HOSTS)]


def _stem_name(rng: random.Random, index: int) -> str:
    return f"{WORDS_A[index % len(WORDS_A)]}_{WORDS_B[(index * 3) % len(WORDS_B)]}_{index:03d}"


def _artifact_name(rng: random.Random, index: int, extensions: list[str]) -> str:
    stem = _stem_name(rng, index)
    return f"{stem}{rng.choice(extensions)}"


def _remove_demo_rows(db) -> int:
    demo_event_ids = list(
        db.execute(
            select(NormalizedEvent.event_id).where(
                (NormalizedEvent.source_path.like(f"{DEMO_SOURCE_PREFIX}%")) | (NormalizedEvent.source_path.like("C:/synthetic/%"))
            )
        )
        .scalars()
        .all()
    )
    removed = len(demo_event_ids)
    if demo_event_ids:
        db.execute(delete(NormalizedEvent).where(NormalizedEvent.event_id.in_(demo_event_ids)))
    db.execute(
        delete(ArtifactFile).where(
            (ArtifactFile.source_path.like(f"{DEMO_SOURCE_PREFIX}%")) | (ArtifactFile.source_path.like("C:/synthetic/%"))
        )
    )
    db.execute(delete(IncidentCluster))
    db.flush()
    return removed


def _score_band_counts(db) -> dict[str, int]:
    events = list(db.execute(select(NormalizedEvent).where(NormalizedEvent.duplicate_of.is_(None))).scalars().all())
    counts = {"0-24": 0, "25-49": 0, "50-74": 0, "75-100": 0}
    for event in events:
        if event.score >= 75:
            counts["75-100"] += 1
        elif event.score >= 50:
            counts["50-74"] += 1
        elif event.score >= 25:
            counts["25-49"] += 1
        else:
            counts["0-24"] += 1
    return counts
