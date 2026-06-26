from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse, StreamingResponse
from sqlalchemy import desc, func, select

from backend.analytics.service import build_analytics_summary
from backend.api.events import broadcaster
from backend.api.schemas import (
    EventResponse,
    MLDatasetGenerateRequest,
    MLPredictRequest,
    MLTrainRequest,
    PathIngestRequest,
)
from backend.clustering.service import list_clusters
from backend.config import settings
from backend.database import SessionLocal
from backend.ml.service import get_model_status
from backend.models import IncidentCluster, NormalizedEvent
from backend.pipeline import runtime
from backend.reporting.service import get_latest_report
from backend.timeline.service import build_timeline_page, event_to_dict, export_timeline_csv
from backend.usb_monitor import usb_monitor

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
FRONTEND_DIST = Path("frontend/dist").resolve()


@asynccontextmanager
async def lifespan(app: FastAPI):
    await runtime.start()
    await usb_monitor.start()
    try:
        yield
    finally:
        await usb_monitor.stop()
        await runtime.stop()


app = FastAPI(title="Windows DFIR Timeline Platform", version="1.1.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
async def health() -> dict:
    return {"status": "ok", "app_env": settings.app_env, "watch_path": str(settings.artifact_watch_path)}


@app.get("/api/pipeline/status")
async def pipeline_status() -> dict:
    return runtime.status


@app.get("/api/stream/events")
async def stream_events() -> StreamingResponse:
    async def generator():
        async for message in broadcaster.subscribe():
            yield message

    return StreamingResponse(generator(), media_type="text/event-stream")


@app.post("/api/ingest/upload")
async def ingest_upload(file: UploadFile = File(...)) -> dict:
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")
    return await runtime.ingest_upload(file.filename or "artifact.bin", content)


@app.post("/api/ingest/path")
async def ingest_path(request: PathIngestRequest) -> dict:
    path = Path(request.path).expanduser().resolve()
    if not path.exists():
        raise HTTPException(status_code=404, detail=f"Path not found: {path}")
    return await runtime.ingest_path(path)


@app.post("/api/ingest/rescan-watch")
async def rescan_watch() -> dict:
    return await runtime.rescan_watch_path()


@app.post("/api/ingest/sample-pack")
async def ingest_sample_pack() -> dict:
    return await runtime.ingest_sample_pack()


@app.get("/api/overview")
async def overview() -> dict:
    with SessionLocal() as db:
        total_events = int(db.execute(select(func.count(NormalizedEvent.event_id)).where(NormalizedEvent.duplicate_of.is_(None))).scalar() or 0)
        suspicious_events = int(
            db.execute(
                select(func.count(NormalizedEvent.event_id)).where(
                    NormalizedEvent.duplicate_of.is_(None),
                    NormalizedEvent.score >= 50,
                )
            ).scalar()
            or 0
        )
        cluster_count = int(db.execute(select(func.count(IncidentCluster.cluster_id))).scalar() or 0)
        by_type = db.execute(
            select(NormalizedEvent.artifact_type, func.count(NormalizedEvent.event_id))
            .where(NormalizedEvent.duplicate_of.is_(None))
            .group_by(NormalizedEvent.artifact_type)
        ).all()
        recent = build_timeline_page(db, page=1, page_size=10)
        return {
            "total_events": total_events,
            "suspicious_events": suspicious_events,
            "cluster_count": cluster_count,
            "artifact_counts": {name: count for name, count in by_type},
            "recent_events": recent["items"],
            "pipeline": runtime.status,
            "ml_status": get_model_status(),
        }


@app.get("/api/analytics/summary")
async def analytics_summary(
    start_time: str | None = None,
    end_time: str | None = None,
    artifact_type: str | None = None,
    user: str | None = None,
    host: str | None = None,
    min_score: float | None = None,
    severity: str | None = None,
    query: str | None = None,
) -> dict:
    with SessionLocal() as db:
        return build_analytics_summary(
            db,
            start_time=start_time,
            end_time=end_time,
            artifact_type=artifact_type,
            user=user,
            host=host,
            min_score=min_score,
            severity=severity,
            query=query,
        )


@app.get("/api/timeline")
async def timeline(
    page: int = Query(1, ge=1),
    page_size: int = Query(100, ge=1, le=500),
    start_time: str | None = None,
    end_time: str | None = None,
    artifact_type: str | None = None,
    user: str | None = None,
    host: str | None = None,
    min_score: float | None = None,
    severity: str | None = None,
    query: str | None = None,
) -> dict:
    with SessionLocal() as db:
        return build_timeline_page(
            db,
            page=page,
            page_size=page_size,
            start_time=start_time,
            end_time=end_time,
            artifact_type=artifact_type,
            user=user,
            host=host,
            min_score=min_score,
            severity=severity,
            query=query,
        )


@app.get("/api/timeline/export")
async def timeline_export(
    start_time: str | None = None,
    end_time: str | None = None,
    artifact_type: str | None = None,
    user: str | None = None,
    host: str | None = None,
    min_score: float | None = None,
    severity: str | None = None,
    query: str | None = None,
) -> PlainTextResponse:
    with SessionLocal() as db:
        csv_text = export_timeline_csv(
            db,
            start_time=start_time,
            end_time=end_time,
            artifact_type=artifact_type,
            user=user,
            host=host,
            min_score=min_score,
            severity=severity,
            query=query,
        )
    return PlainTextResponse(csv_text, media_type="text/csv")


@app.get("/api/events/suspicious")
async def suspicious_events(limit: int = Query(50, ge=1, le=500)) -> list[dict]:
    with SessionLocal() as db:
        events = list(
            db.execute(
                select(NormalizedEvent)
                .where(NormalizedEvent.duplicate_of.is_(None))
                .order_by(desc(NormalizedEvent.score), NormalizedEvent.timestamp.asc())
                .limit(limit)
            )
            .scalars()
            .all()
        )
        return [event_to_dict(event) for event in events]


@app.get("/api/events/{event_id}", response_model=EventResponse)
async def event_detail(event_id: str) -> dict:
    with SessionLocal() as db:
        event = db.get(NormalizedEvent, event_id)
        if not event:
            raise HTTPException(status_code=404, detail=f"Event {event_id} not found")
        return event_to_dict(event)


@app.post("/api/clusters/rebuild")
async def rebuild_cluster_graph() -> list[dict]:
    return await runtime.rebuild_clusters()


@app.get("/api/clusters")
async def clusters() -> list[dict]:
    with SessionLocal() as db:
        return list_clusters(db)


@app.post("/api/reports/generate")
async def generate_report() -> dict:
    return await runtime.generate_report()


@app.get("/api/reports/latest")
async def latest_report() -> dict | None:
    with SessionLocal() as db:
        return get_latest_report(db)


@app.get("/api/usb/status")
async def usb_status() -> dict:
    return usb_monitor.status()


@app.post("/api/usb/reconstruct")
async def usb_reconstruct() -> dict:
    return await usb_monitor.reconstruct_device_activity()


@app.get("/api/usb/demo-files")
async def usb_demo_files() -> dict:
    from backend.usb_monitor.service import ensure_demo_payloads

    return {"payload_dir": usb_monitor.status()["payload_dir"], "files": ensure_demo_payloads()}


@app.post("/api/ml/dataset/generate")
async def ml_dataset_generate(request: MLDatasetGenerateRequest) -> dict:
    return await runtime.generate_ml_dataset(
        seed=request.seed,
        suspicious_chains=request.suspicious_chains,
        normal_chains=request.normal_chains,
        target_size_mb=request.target_size_mb,
    )


@app.post("/api/ml/train")
async def ml_train(request: MLTrainRequest) -> dict:
    return await runtime.train_ml_model(
        dataset_path=request.dataset_path,
        seed=request.seed,
        suspicious_chains=request.suspicious_chains,
        normal_chains=request.normal_chains,
        target_size_mb=request.target_size_mb,
    )


@app.get("/api/ml/status")
async def ml_status() -> dict:
    return get_model_status()


@app.post("/api/ml/predict")
async def ml_predict(request: MLPredictRequest) -> dict:
    return await runtime.ml_predict(event_ids=request.event_ids, limit=request.limit)


@app.get("/", include_in_schema=False)
async def frontend_index() -> FileResponse:
    index_path = FRONTEND_DIST / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="Frontend bundle not found. Build frontend/dist first.")
    return FileResponse(index_path)


@app.get("/{full_path:path}", include_in_schema=False)
async def frontend_assets(full_path: str) -> FileResponse:
    if full_path.startswith("api/"):
        raise HTTPException(status_code=404, detail="Not found")
    asset_path = (FRONTEND_DIST / full_path).resolve()
    if asset_path.exists() and asset_path.is_file() and str(asset_path).startswith(str(FRONTEND_DIST)):
        return FileResponse(asset_path)
    index_path = FRONTEND_DIST / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="Frontend bundle not found. Build frontend/dist first.")
    return FileResponse(index_path)
