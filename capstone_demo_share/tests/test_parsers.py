from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from backend.acquisition.metadata import collect_artifact_metadata
from backend.acquisition.sample_pack import _write_browser_history, _write_evtx_xml, _write_lnk, _write_prefetch
from backend.parsers.browser_parser import BrowserHistoryParser
from backend.parsers.evtx_parser import EvtxParser
from backend.parsers.lnk_parser import LnkParser
from backend.parsers.prefetch_parser import PrefetchParser


def test_evtx_xml_parser_extracts_real_fields(tmp_path: Path):
    sample = _write_evtx_xml(tmp_path / "security.evtx")
    metadata = collect_artifact_metadata(sample, host="host-a", user="analyst")
    events = EvtxParser().parse(sample, metadata)
    assert len(events) >= 2
    assert any(event.action == "evtx_event_4688" and "eviltool.exe" in event.target.lower() for event in events)


def test_prefetch_parser_extracts_execution_metadata(tmp_path: Path):
    sample = _write_prefetch(tmp_path / "EVILTOOL.EXE-12345678.pf")
    metadata = collect_artifact_metadata(sample, host="host-a", user="analyst")
    events = PrefetchParser().parse(sample, metadata)
    assert len(events) >= 1
    assert events[0].artifact_type == "prefetch"
    assert events[0].process == "EVILTOOL.EXE"
    assert "run_count=" in events[0].value


def test_lnk_parser_extracts_target_and_timestamps(tmp_path: Path):
    sample = _write_lnk(tmp_path / "startup_evil.lnk")
    metadata = collect_artifact_metadata(sample, host="host-a", user="analyst")
    events = LnkParser().parse(sample, metadata)
    assert len(events) >= 1
    assert any("startup" in event.target.lower() and event.artifact_type == "lnk" for event in events)


def test_browser_history_parser_reads_visits_and_downloads(tmp_path: Path):
    sample = _write_browser_history(tmp_path / "History")
    metadata = collect_artifact_metadata(sample, host="host-a", user="analyst")
    events = BrowserHistoryParser().parse(sample, metadata)
    assert len(events) >= 2
    assert any(event.action == "download" and "eviltool.exe" in event.target.lower() for event in events)
    assert all(event.timestamp <= datetime.now(timezone.utc) for event in events)
