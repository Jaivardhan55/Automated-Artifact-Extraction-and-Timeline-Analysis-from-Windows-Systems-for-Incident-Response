from __future__ import annotations

import hashlib
import logging
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

from backend.parsers.base import ArtifactMetadata, ParsedEvent

logger = logging.getLogger(__name__)


class EvtxParser:
    parser_name = "evtx_parser"

    def parse(self, path: Path, metadata: ArtifactMetadata) -> list[ParsedEvent]:
        if path.suffix.lower() == ".xml":
            return self._parse_xml_log(path, metadata)

        try:
            from Evtx.Evtx import Evtx
        except Exception:
            logger.warning("python-evtx unavailable; attempting XML fallback for %s", path)
            return self._parse_xml_log(path, metadata)

        events: list[ParsedEvent] = []
        try:
            with Evtx(str(path)) as evtx:
                for record in evtx.records():
                    xml_text = record.xml()
                    parsed = self._parse_event_xml(xml_text, path, metadata)
                    if parsed:
                        events.append(parsed)
        except Exception as exc:
            logger.warning("Failed to parse EVTX %s: %s", path, exc)
            return self._parse_xml_log(path, metadata)
        if not events:
            fallback = self._parse_xml_log(path, metadata)
            if fallback:
                return fallback
        return sorted(events, key=lambda event: event.timestamp)

    def _parse_xml_log(self, path: Path, metadata: ArtifactMetadata) -> list[ParsedEvent]:
        try:
            xml_text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        wrapped = xml_text
        if "<Events" not in xml_text and xml_text.strip().startswith("<Event"):
            wrapped = f"<Events>{xml_text}</Events>"

        try:
            root = ET.fromstring(wrapped)
        except ET.ParseError:
            return []

        records = [root] if self._strip_ns(root.tag) == "Event" else list(root)
        events: list[ParsedEvent] = []
        for node in records:
            parsed = self._parse_event_node(node, path, metadata, ET.tostring(node, encoding="unicode"))
            if parsed:
                events.append(parsed)
        return sorted(events, key=lambda event: event.timestamp)

    def _parse_event_xml(self, xml_text: str, path: Path, metadata: ArtifactMetadata) -> ParsedEvent | None:
        try:
            node = ET.fromstring(xml_text)
        except ET.ParseError:
            return None
        return self._parse_event_node(node, path, metadata, xml_text)

    def _parse_event_node(
        self,
        node: ET.Element,
        path: Path,
        metadata: ArtifactMetadata,
        xml_text: str,
    ) -> ParsedEvent | None:
        system = self._find_child(node, "System")
        if system is None:
            return None

        event_id = self._child_text(system, "EventID") or "0"
        provider_node = self._find_child(system, "Provider")
        provider = provider_node.attrib.get("Name", "Windows") if provider_node is not None else "Windows"
        computer = self._child_text(system, "Computer") or metadata.host
        sec_node = self._find_child(system, "Security")
        user = sec_node.attrib.get("UserID", metadata.user) if sec_node is not None else metadata.user
        time_node = self._find_child(system, "TimeCreated")
        timestamp_raw = time_node.attrib.get("SystemTime") if time_node is not None else None
        timestamp = self._parse_timestamp(timestamp_raw) or metadata.modified_at or datetime.now(timezone.utc)

        event_data = self._find_child(node, "EventData")
        data_pairs: list[str] = []
        if event_data is not None:
            for child in list(event_data):
                key = child.attrib.get("Name", self._strip_ns(child.tag))
                data_pairs.append(f"{key}={child.text or ''}".strip())

        process = provider
        target = f"event_id={event_id}"
        if event_id == "4688":
            process = self._extract_field(data_pairs, "NewProcessName") or provider
            target = self._extract_field(data_pairs, "CommandLine") or process
        elif event_id in {"4624", "4625"}:
            process = self._extract_field(data_pairs, "ProcessName") or provider
            target_user = self._extract_field(data_pairs, "TargetUserName") or user
            target = f"logon_user={target_user}"

        severity = "high" if event_id in {"4688", "7045", "4697", "1102"} else "medium" if event_id in {"4624", "4625"} else "low"
        payload = {
            "event_id": event_id,
            "provider": provider,
            "computer": computer,
            "event_data": data_pairs,
            "xml": xml_text,
        }

        return ParsedEvent(
            timestamp=timestamp,
            artifact_type="evtx",
            source_path=str(path.resolve()),
            host=computer,
            user=user,
            process=process,
            action=f"evtx_event_{event_id}",
            target=target,
            value="; ".join(data_pairs[:20]),
            severity=severity,
            confidence=0.8,
            raw_json=payload,
            evidence_hash=hashlib.sha256(xml_text.encode("utf-8", errors="ignore")).hexdigest(),
            parser_name=self.parser_name,
        )

    @staticmethod
    def _parse_timestamp(value: str | None) -> datetime | None:
        if not value:
            return None
        cleaned = value.replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(cleaned)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
        except ValueError:
            return None

    @staticmethod
    def _strip_ns(tag: str) -> str:
        return tag.split("}", 1)[-1] if "}" in tag else tag

    def _find_child(self, node: ET.Element, child_name: str) -> ET.Element | None:
        for child in list(node):
            if self._strip_ns(child.tag) == child_name:
                return child
        return None

    def _child_text(self, node: ET.Element, child_name: str) -> str | None:
        child = self._find_child(node, child_name)
        return child.text if child is not None else None

    @staticmethod
    def _extract_field(items: list[str], key: str) -> str | None:
        prefix = f"{key}="
        for item in items:
            if item.startswith(prefix):
                return item[len(prefix) :]
        return None
