from __future__ import annotations

import asyncio
import logging
import shutil
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import func, select

from backend.acquisition.metadata import collect_artifact_metadata
from backend.acquisition.sample_pack import ensure_sample_pack
from backend.api.events import broadcaster
from backend.clustering.service import rebuild_clusters
from backend.config import settings
from backend.database import SessionLocal, init_db
from backend.ml.service import generate_dataset, predict_events, train_model
from backend.models import ArtifactFile, IncidentCluster, InvestigationReport, NormalizedEvent
from backend.normalization.dedupe import deduplicate_events
from backend.normalization.service import normalize_parsed_events
from backend.parsers.dispatcher import ParserDispatcher
from backend.reporting.service import generate_investigation_report
from backend.scoring.service import score_all_events

logger = logging.getLogger(__name__)


class PipelineRuntime:
    def __init__(self) -> None:
        self.dispatcher = ParserDispatcher()
        self.lock = asyncio.Lock()
        self.watch_task: asyncio.Task | None = None
        self.status: dict[str, Any] = {
            "state": "idle",
            "watch_path": str(settings.artifact_watch_path),
            "last_message": "Pipeline is idle.",
            "last_error": None,
            "last_run_at": None,
            "ingested_files": 0,
            "parsed_events": 0,
            "duplicates_removed": 0,
            "scored_events": 0,
            "clusters": 0,
            "report_id": None,
        }

    async def start(self) -> None:
        settings.ensure_directories()
        init_db()
        if self.watch_task is None or self.watch_task.done():
            self.watch_task = asyncio.create_task(self._watch_loop())
        await self._refresh_counts()
        await broadcaster.publish("pipeline_status", self.status)

    async def stop(self) -> None:
        if self.watch_task and not self.watch_task.done():
            self.watch_task.cancel()
            try:
                await self.watch_task
            except asyncio.CancelledError:
                pass

    async def ingest_path(self, artifact_path: Path) -> dict[str, Any]:
        async with self.lock:
            result = await asyncio.to_thread(self._process_path_sync, artifact_path.resolve())
        await broadcaster.publish("artifact_ingested", {"path": result.get("path"), "new_events": result.get("new_events", 0)})
        await broadcaster.publish("pipeline_status", self.status)
        return result

    async def ingest_upload(self, file_name: str, file_bytes: bytes) -> dict[str, Any]:
        settings.ensure_directories()
        destination = settings.upload_path / Path(file_name).name
        destination.write_bytes(file_bytes)
        return await self.ingest_path(destination)

    async def rescan_watch_path(self) -> dict[str, Any]:
        async with self.lock:
            result = await asyncio.to_thread(self._rescan_watch_path_sync)
        if result.get("processed"):
            await broadcaster.publish("pipeline_status", self.status)
        return result

    async def ingest_sample_pack(self) -> dict[str, Any]:
        async with self.lock:
            result = await asyncio.to_thread(self._ingest_sample_pack_sync)
        await broadcaster.publish("sample_pack_ingested", {"files": result.get("sample_files", [])})
        await broadcaster.publish("pipeline_status", self.status)
        return result

    async def generate_report(self) -> dict[str, Any]:
        async with self.lock:
            report = await asyncio.to_thread(self._generate_report_sync)
        await broadcaster.publish("report_updated", report)
        await self._refresh_counts()
        return report

    async def rebuild_clusters(self) -> list[dict]:
        async with self.lock:
            clusters = await asyncio.to_thread(self._rebuild_clusters_sync)
        await broadcaster.publish("clusters_updated", {"count": len(clusters)})
        await self._refresh_counts()
        return clusters

    async def generate_ml_dataset(
        self,
        seed: int = 1337,
        suspicious_chains: int = 120,
        normal_chains: int = 180,
        target_size_mb: int | None = None,
    ) -> dict[str, Any]:
        async with self.lock:
            payload = await asyncio.to_thread(generate_dataset, seed, suspicious_chains, normal_chains, target_size_mb)
        self.status["last_message"] = f"Generated ML dataset with {payload['records']} records."
        self.status["last_run_at"] = datetime.now(timezone.utc).isoformat()
        await broadcaster.publish("ml_dataset_generated", payload)
        await broadcaster.publish("pipeline_status", self.status)
        return payload

    async def train_ml_model(
        self,
        dataset_path: str | None = None,
        seed: int = 1337,
        suspicious_chains: int = 120,
        normal_chains: int = 180,
        target_size_mb: int | None = None,
    ) -> dict[str, Any]:
        async with self.lock:
            result = await asyncio.to_thread(train_model, dataset_path, seed, suspicious_chains, normal_chains, target_size_mb)
            await asyncio.to_thread(self._rescore_all_events_sync)
        self.status["last_message"] = f"Trained optional ML model on {result['sample_count']} samples."
        self.status["last_run_at"] = datetime.now(timezone.utc).isoformat()
        await broadcaster.publish("ml_model_trained", result)
        await broadcaster.publish("pipeline_status", self.status)
        return result

    async def ml_predict(self, event_ids: list[str] | None = None, limit: int = 25) -> dict[str, Any]:
        return await asyncio.to_thread(predict_events, event_ids, limit)

    async def _watch_loop(self) -> None:
        while True:
            try:
                await self.rescan_watch_path()
            except Exception as exc:
                logger.exception("Watch loop failed: %s", exc)
                self.status["state"] = "error"
                self.status["last_error"] = str(exc)
                self.status["last_message"] = "Watch loop failed."
                await broadcaster.publish("pipeline_status", self.status)
            await asyncio.sleep(settings.watcher_interval_seconds)

    def _rescan_watch_path_sync(self) -> dict[str, Any]:
        settings.ensure_directories()
        processed: list[dict[str, Any]] = []
        for path in sorted(settings.artifact_watch_path.rglob("*")):
            if path.is_file():
                result = self._process_path_sync(path)
                if result.get("status") != "already_ingested":
                    processed.append(result)
        self._refresh_counts_sync()
        return {"processed": processed, "status": self.status}

    def _ingest_sample_pack_sync(self) -> dict[str, Any]:
        created = ensure_sample_pack()
        outputs = []
        for path in created:
            destination = settings.artifact_watch_path / path.name
            if path.resolve() != destination.resolve():
                shutil.copy2(path, destination)
            outputs.append(self._process_path_sync(destination))
        self._refresh_counts_sync()
        return {"sample_files": [str(path) for path in created], "results": outputs, "status": self.status}

    def _generate_report_sync(self) -> dict[str, Any]:
        with SessionLocal() as db:
            report = generate_investigation_report(db)
            db.commit()
            self.status["report_id"] = report["id"]
            self.status["last_message"] = f"Generated report {report['id']}."
            self.status["last_run_at"] = datetime.now(timezone.utc).isoformat()
            return report

    def _rebuild_clusters_sync(self) -> list[dict]:
        with SessionLocal() as db:
            clusters = rebuild_clusters(db)
            db.commit()
            self.status["clusters"] = len(clusters)
            self.status["last_message"] = f"Rebuilt {len(clusters)} clusters."
            self.status["last_run_at"] = datetime.now(timezone.utc).isoformat()
            return clusters

    def _rescore_all_events_sync(self) -> None:
        with SessionLocal() as db:
            scored_events, cluster_payload = self._score_and_cluster(db)
            db.commit()
            self.status["scored_events"] = scored_events
            self.status["clusters"] = len(cluster_payload)

    def _process_path_sync(self, artifact_path: Path) -> dict[str, Any]:
        if not artifact_path.exists() or not artifact_path.is_file():
            return {"path": str(artifact_path), "status": "missing", "parsed_events": 0}

        self.status["state"] = "ingesting"
        self.status["last_message"] = f"Processing {artifact_path.name}"
        self.status["last_error"] = None
        metadata = collect_artifact_metadata(artifact_path, host=socket.gethostname(), user=None)

        with SessionLocal() as db:
            existing = (
                db.execute(
                    select(ArtifactFile).where(
                        ArtifactFile.sha256 == metadata.sha256,
                        ArtifactFile.source_path == str(metadata.source_path),
                    )
                )
                .scalars()
                .first()
            )
            if existing and existing.status == "parsed":
                self.status["state"] = "idle"
                self.status["last_message"] = f"Skipped already ingested artifact {artifact_path.name}."
                return {"path": str(artifact_path), "status": "already_ingested", "parsed_events": 0}

            parser_name, parsed_events = self.dispatcher.parse(artifact_path, metadata)
            artifact = existing or ArtifactFile(
                source_path=str(metadata.source_path),
                sha256=metadata.sha256,
                host=metadata.host,
                user=metadata.user,
                size_bytes=metadata.size_bytes,
                modified_at=metadata.modified_at,
                parser_name=parser_name,
                status="pending",
            )
            artifact.parser_name = parser_name
            artifact.status = "parsed"
            if not existing:
                db.add(artifact)
                db.flush()

            normalized = normalize_parsed_events(parsed_events)
            for event in normalized:
                event["artifact_id"] = artifact.id

            accepted, duplicate_count = deduplicate_events(db, normalized)
            for payload in accepted:
                db.merge(NormalizedEvent(**payload))

            scored_events, cluster_payload = self._score_and_cluster(db)
            db.commit()

            self.status.update(
                {
                    "state": "idle",
                    "last_message": f"Parsed {len(accepted)} new events from {artifact_path.name}.",
                    "last_run_at": datetime.now(timezone.utc).isoformat(),
                    "duplicates_removed": int(self.status["duplicates_removed"]) + duplicate_count,
                    "scored_events": scored_events,
                    "clusters": len(cluster_payload),
                }
            )
            self._refresh_counts_sync()

        return {
            "path": str(artifact_path),
            "status": "parsed",
            "parser_name": parser_name,
            "parsed_events": len(parsed_events),
            "new_events": len(accepted),
            "duplicates_removed": duplicate_count,
        }

    def _score_and_cluster(self, db) -> tuple[int, list[dict]]:
        score_all_events(db, apply_optional_ml=False)
        rebuild_clusters(db)
        scored_events = score_all_events(db, apply_optional_ml=True)
        cluster_payload = rebuild_clusters(db)
        return scored_events, cluster_payload

    async def _refresh_counts(self) -> None:
        await asyncio.to_thread(self._refresh_counts_sync)

    def _refresh_counts_sync(self) -> None:
        with SessionLocal() as db:
            self.status["ingested_files"] = int(db.execute(select(func.count(ArtifactFile.id))).scalar() or 0)
            self.status["parsed_events"] = int(
                db.execute(select(func.count(NormalizedEvent.event_id)).where(NormalizedEvent.duplicate_of.is_(None))).scalar() or 0
            )
            self.status["clusters"] = int(db.execute(select(func.count(IncidentCluster.cluster_id))).scalar() or 0)
            self.status["report_id"] = db.execute(select(func.max(InvestigationReport.id))).scalar()
            if self.status["state"] != "ingesting":
                self.status["state"] = "idle"


runtime = PipelineRuntime()
