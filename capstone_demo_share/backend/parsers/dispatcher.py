from __future__ import annotations

from pathlib import Path

from backend.parsers.base import ArtifactMetadata, ParsedEvent
from backend.parsers.browser_parser import BrowserHistoryParser
from backend.parsers.evtx_parser import EvtxParser
from backend.parsers.lnk_parser import LnkParser
from backend.parsers.prefetch_parser import PrefetchParser
from backend.parsers.registry_parser import RegistryParser
from backend.parsers.shimcache_parser import ShimcacheParser


class ParserDispatcher:
    def __init__(self) -> None:
        self.evtx = EvtxParser()
        self.registry = RegistryParser()
        self.prefetch = PrefetchParser()
        self.lnk = LnkParser()
        self.shimcache = ShimcacheParser()
        self.browser = BrowserHistoryParser()

    def parse(self, path: Path, metadata: ArtifactMetadata) -> tuple[str, list[ParsedEvent]]:
        name = path.name.lower()
        suffix = path.suffix.lower()

        if suffix == ".evtx" or suffix == ".xml":
            return "evtx_parser", self.evtx.parse(path, metadata)
        if suffix == ".pf":
            return "prefetch_parser", self.prefetch.parse(path, metadata)
        if suffix == ".lnk":
            return "lnk_parser", self.lnk.parse(path, metadata)
        if name == "history" or suffix in {".sqlite", ".sqlite3"} and "history" in name:
            return "browser_history_parser", self.browser.parse(path, metadata)
        if suffix in {".hive", ".dat", ""} and self._looks_like_registry_hive(path):
            events = self.registry.parse(path, metadata)
            if "system" in name or "appcompat" in name:
                events.extend(self.shimcache.parse(path, metadata))
            return "registry_parser", events

        return "unsupported_parser", []

    @staticmethod
    def _looks_like_registry_hive(path: Path) -> bool:
        try:
            with path.open("rb") as handle:
                return handle.read(4) == b"regf"
        except OSError:
            return False
