# DFIR Platform Master Specification

## System Architecture
The platform is a local-first Windows DFIR and incident-response stack with a FastAPI backend, SQLite persistence, a local vector index, and a React + TypeScript dashboard.

Pipeline flow:
1. Acquisition watches a folder and accepts manual uploads.
2. Parsers extract events from EVTX, Registry hives, Prefetch, LNK, Shimcache, and Chromium browser history.
3. Normalization converts parser output into a single event schema.
4. Deduplication removes exact and near-duplicate events while preserving provenance on the canonical record.
5. Timeline service performs a stable K-way merge over per-parser event streams.
6. Scoring assigns an explainable suspiciousness score to every event using explicit feature vectors and weighted contributions.
7. Clustering groups related events through a local vector index plus temporal/entity linkage.
8. Reporting performs a local RAG retrieval step over vectorized event text, then produces a markdown investigation report with event citations using Gemini when configured and a deterministic fallback otherwise.
9. USB monitoring records removable-drive insert/remove and process execution events in near real time.
10. API and SSE expose live status, timeline, event, cluster, USB, and report data to the dashboard.
11. Analytics endpoints provide SIEM-style posture summaries for top entities, score bands, severity distribution, and activity buckets.

Implemented backend modules:
- `backend/config.py` centralizes env-driven runtime settings and artifact directories.
- `backend/models.py` defines SQLAlchemy tables for artifacts, normalized events, clusters, and reports.
- `backend/parsers/*` provides artifact-specific extraction and a dispatcher.
- `backend/normalization/*` applies schema normalization and deduplication.
- `backend/timeline/*` performs K-way merged pagination and CSV export.
- `backend/scoring/service.py` computes explainable suspiciousness scores.
- `backend/scoring/features.py` computes reusable event feature vectors, weighted heuristic contributions, and ML feature rows.
- `backend/clustering/*` builds a local TF-IDF vector index and incident clusters.
- `backend/ml/*` generates a deterministic synthetic labeled forensic dataset, trains an optional logistic regression model, persists model state, and serves ML predictions.
- `backend/demo/*` seeds a safe, diverse demo corpus with benign, borderline, and suspicious event families for live dashboard walkthroughs.
- `backend/analytics/*` builds SIEM-style aggregate summaries for the dashboard.
- `backend/reporting/*` builds a retrieved evidence pack from the local vector store and generates Gemini or fallback markdown reports with citations.
- `backend/usb_monitor/*` buffers removable-drive insert/remove and USB-launched process activity during a live session, reconstructs demo actions from `%LOCALAPPDATA%\DFIRUsbDemo\activity.jsonl`, persists those events only after `Reconstruct Device Activity`, and generates safe demo payload scripts.
- `backend/pipeline.py` orchestrates watch-folder ingestion, scoring, clustering, and reporting.
- `backend/api/*` exposes FastAPI REST and SSE routes.

Implemented frontend modules:
- `frontend/src/App.tsx` provides all dashboard tabs and operator actions.
- `frontend/src/api.ts` is the typed API client and SSE subscriber.
- `frontend/src/types.ts` mirrors backend response contracts.
- AI reports are rendered as structured dashboard sections/tables/cards instead of a raw `<pre>` markdown blob, with tighter typography and cleaner product-style spacing.

## Canonical Event Schema
All parser modules must emit dictionaries that normalize into this schema, and API responses must preserve these field names.

```json
{
  "event_id": "string",
  "timestamp": "ISO-8601 UTC string",
  "artifact_type": "evtx|registry|prefetch|lnk|shimcache|browser_history|usb_activity",
  "source_path": "absolute path to original artifact",
  "host": "string",
  "user": "string",
  "process": "string",
  "action": "string",
  "target": "string",
  "value": "string",
  "severity": "low|medium|high|critical",
  "confidence": 0.0,
  "raw_json": {
    "parser_payload": {},
    "provenance": ["absolute source paths"]
  },
  "evidence_hash": "sha256 hex digest",
  "parser_name": "string"
}
```

USB reconstruction events use `artifact_type = "usb_activity"` and `parser_name = "usb_monitor"`.

Database-only fields may extend this schema for query and graph state:
- `heuristic_score`: float from 0 to 100
- `score`: float from 0 to 100
- `score_reasons`: JSON list of human-readable strings
- `score_features`: JSON feature vector
- `feature_contributions`: JSON list of weighted heuristic contributions
- `ml_probability`: nullable float in 0..1
- `ml_score`: float in 0..100
- `ml_explanation`: JSON list of feature-weight contribution rows
- `cluster_id`: nullable integer
- `duplicate_of`: nullable canonical event ID
- `ingested_at`: UTC timestamp

## Parser Contracts
Each parser exposes `parse(path: Path, metadata: ArtifactMetadata) -> list[ParsedEvent]` and must return only real extracted records from the supplied artifact.

Supported parser behavior:
- EVTX parser uses native `.evtx` parsing when available and supports exported XML event logs as a fallback format.
- Registry parser recursively walks hive keys/values and emits key update and persistence-relevant value events.
- Prefetch parser extracts executable name, run count, and last execution timestamps from `.pf` binaries.
- LNK parser extracts target paths and shell-link timestamps from `.lnk` binaries.
- Shimcache parser extracts AppCompatCache paths from SYSTEM hive data and emits execution-presence evidence.
- Browser parser reads Chromium `History` SQLite databases and emits visit/download events.

## Normalization and Deduplication
Normalization rules:
- Convert every timestamp to UTC ISO-8601.
- Fill missing `host` and `user` from acquisition metadata or `unknown-host` / `unknown-user`.
- Guarantee non-empty `artifact_type`, `parser_name`, `action`, and `target` using parser defaults if source data is sparse.
- Generate `event_id` deterministically from normalized core fields plus `evidence_hash`.

Deduplication rules:
- Exact duplicate key: SHA-256 over `timestamp|artifact_type|host|user|process|action|target|value|parser_name`.
- Fuzzy duplicate key: same artifact type, same host/user, same process/action family, timestamps within a 2-second window, and high combined similarity using sequence matching plus token overlap / cosine-like term similarity.
- Canonical events are kept in the timeline; duplicate source paths are appended to `raw_json.provenance`.

## Timeline Contract
The timeline service builds ordered pages through a stable K-way merge across parser-specific sorted streams.

Ordering rules:
- Primary sort key: `timestamp`
- Secondary sort key: `artifact_type`
- Tertiary sort key: `event_id`

Supported filters:
- `start_time`, `end_time`
- `artifact_type`
- `user`
- `host`
- `min_score`
- `severity`
- free-text query over process/action/target/value

Timeline API must support pagination and CSV export.

## Scoring Logic
Every persisted event receives:
- `heuristic_score`: primary explainable rule-based score
- `score`: 0-100 float
- `score_reasons`: ordered list of readable explanations
- `feature_contributions`: structured weighted contribution rows
- optional `ml_probability`, `ml_score`, and `ml_explanation`

Scoring components:
1. Artifact importance:
   - shimcache, registry persistence, prefetch execution, and EVTX process/logon events score higher than benign browsing.
2. Persistence indicators:
   - Registry Run/RunOnce/Services/Winlogon keys, Startup folder LNKs, and AppCompatCache traces increase score.
3. Execution traces:
   - Prefetch creation, process creation EVTX events, and suspicious executable launches increase score.
4. Rarity:
   - Rare process names, rare targets, and unusual extensions increase score.
5. Time correlation:
   - Nearby download -> execution -> persistence chains increase score.
6. Confidence and severity:
   - Parser-provided confidence and severity bias the final score but do not replace human-readable explanations.

Implementation details:
- Feature vectors include execution, persistence, suspicious extension, rarity, temporal chain strength, source type, parser confidence, severity signal, artifact weight, cluster size, and frequency.
- Heuristic scoring remains primary and always visible.
- Optional ML adjustment uses a bounded delta from the trained logistic regression model, preserving the heuristic score as the defensible baseline.
- The score engine must never emit a score without at least one explanation.

## Clustering and Vector Search
Events are embedded into a local vector index using deterministic text embeddings. Clustering combines nearest-neighbor similarity with host/user/process/time constraints to form incident chains.

Cluster contract:
- `cluster_id`
- `label`
- `event_count`
- `score`
- `summary`
- `events`: ordered event references

Cluster labels must be generated from actual dominant process/action/target values from member events.

## Report Structure
Reports are markdown and must contain only claims grounded in real event IDs and timestamps.

Required sections:
1. Executive Summary
2. Timeline Highlights
3. Attack Chains / Incident Clusters
4. Evidence Table
5. Recommendations

Citation format:
- Every concrete claim must include one or more event citations in the form `[event_id @ timestamp]`.

Gemini mode:
- Enabled only when `GEMINI_API_KEY` is set.
- The report service first fits the local TF-IDF vector store over current normalized events, runs multiple investigative retrieval queries plus cluster-label/entity queries, and selects the top weighted evidence events using similarity plus event score.
- Prompt must include the RAG retrieval queries, retrieved evidence records, and cluster summaries, and instruct the model not to invent evidence outside that context.
- Prompt style is formal, concise, evidence-led, and forbids placeholder metadata or chatbot-like filler.

Fallback mode:
- Deterministic markdown built from persisted clusters and highest-scoring events.

## API Contracts
Base path: `/api`

### Health and Status
- `GET /api/health`
- `GET /api/pipeline/status`
- `GET /api/stream/events` as SSE

### Ingestion
- `POST /api/ingest/upload` multipart upload
- `POST /api/ingest/path` JSON body `{ "path": "absolute path" }`
- `POST /api/ingest/rescan-watch`
- `POST /api/ingest/sample-pack`

### Timeline and Events
- `GET /api/timeline`
- `GET /api/timeline/export`
- `GET /api/events/{event_id}`
- `GET /api/events/suspicious`
- `GET /api/overview`
- `GET /api/analytics/summary`

### Clusters
- `POST /api/clusters/rebuild`
- `GET /api/clusters`

### Reports
- `POST /api/reports/generate`
- `GET /api/reports/latest`

### USB Monitoring
- `GET /api/usb/status`
- `POST /api/usb/reconstruct`
- `GET /api/usb/demo-files`

### Optional ML Layer
- `POST /api/ml/dataset/generate`
- `POST /api/ml/train`
- `GET /api/ml/status`
- `POST /api/ml/predict`

## Frontend Contract
Dashboard tabs:
- Overview
- SOC Analytics
- Live Timeline
- Suspicious Events
- Incident Clusters
- AI Report
- USB Monitor
- ML Ops
- Pipeline Status

Frontend requirements:
- Poll overview/timeline/report APIs and subscribe to SSE for live updates.
- Show event details, raw JSON, and score explanations.
- Support upload, watched-folder rescan, sample-pack ingestion, cluster rebuild, and report generation.
- Show a report-generation progress bar and disable the Generate Report button while `/api/reports/generate` is in flight.
- Use an Inter/Segoe UI/system sans stack, compact heading hierarchy, improved card contrast, and cleaner report typography for a more professional demo presentation.
- Provide an ML operations panel with dataset generation, model training/retraining, model metrics, coefficients, and live predictions.
- Label ML metrics as hold-out evaluation metrics for the synthetic benchmark rather than live-case accuracy.
- Provide a SIEM-style analytics tab with severity distribution, score bands, top processes/hosts/users, activity buckets, and hot clusters.
- Provide SOC analytics filters for artifact type, severity, host, user, free-text query, and minimum score without affecting the main timeline tab.
- Render activity timeline buckets as readable card-sized bars with explicit count and time labels rather than compressed micro-bars.
- Use customized vibrant scrollbars instead of browser-default scrollbars.
- Provide a persistent light/dark dashboard theme toggle in the header.
- USB Monitor tab must show currently attached removable drives, buffered-session counters, safe demo payload paths, and reconstructed USB activity events only after the device is removed and `Reconstruct Device Activity` is clicked.

## Environment Variables
- `GEMINI_API_KEY`
- `GEMINI_MODEL`
- `DATABASE_URL`
- `VECTOR_BACKEND`
- `ARTIFACT_WATCH_PATH`
- `APP_ENV`

## Optional ML Layer
Training algorithm:
- Logistic Regression with class balancing and deterministic random seed.

Training features:
- `heuristic_score`
- `execution_flag`
- `persistence_flag`
- `rarity`
- `source_type_external`
- `temporal_chain_strength`
- `artifact_weight`
- `cluster_size_normalized`
- `frequency`
- `parser_confidence`
- `severity_signal`
- `suspicious_extension_flag`

Dataset generator:
- Emits deterministic JSONL records under `backend/storage/ml_datasets/`.
- Produces labeled normal/suspicious forensic events, realistic timestamps, and real MD5/SHA1/SHA256 digests over safe synthetic content bytes.
- Suspicious chains follow families such as `browser download -> execution -> persistence`, `USB launch -> persistence -> cleanup`, `startup/LNK -> execution -> persistence`, and `download -> execution -> collection -> cleanup`.
- Normal chains include routine browsing/office activity, benign admin maintenance, software installation without persistence, document download/no execution, and scripted inventory activity.
- Default generation size is `120` suspicious chains and `180` normal chains, yielding a large multi-scenario corpus for demo retraining.
- The generator also supports explicit target sizes such as `100 MB` and `500 MB`, achieved by embedding deterministic synthetic telemetry blobs in each record for oversized simulation workloads.

## Test Contract
Unit tests must cover:
- parser extraction behavior
- normalization and deduplication
- K-way merge ordering
- scoring explanations
- feature extraction
- synthetic dataset generation
- ML training and prediction
- report fallback behavior

Integration tests must cover:
- sample-pack ingestion
- timeline population
- suspicious event ranking
- cluster rebuild
- report generation

## Verification Status
Latest local verification on 2026-04-06:
- `python -m pytest -q` passed with 13 tests.
- `npm run build` in `frontend/` completed successfully.
- Running backend on `127.0.0.1:8000` and frontend on `127.0.0.1:5173` succeeded.
- `POST /api/ingest/sample-pack` produced 67 normalized timeline events, explainable suspicious scores, and 12 incident clusters in the current verification run.
- `POST /api/ml/dataset/generate` created a deterministic 56-record synthetic dataset.
- `POST /api/ml/dataset/generate` was re-verified with the new defaults and produced a deterministic 1,200-record synthetic dataset spanning 9 scenario families.
- `POST /api/ml/dataset/generate` with `target_size_mb=100` produced a `102.59 MB` dataset.
- `POST /api/ml/dataset/generate` with `target_size_mb=500` produced a `513.03 MB` dataset.
- `POST /api/ml/train` trained the logistic regression model and persisted `backend/storage/ml_model.pkl`.
- `GET /api/ml/status` returned `trained` with accuracy/precision/recall/F1 metrics.
- `POST /api/ml/predict` returned per-event ML probabilities, ML scores, and feature-weight contributions for live events.
- `GET /api/analytics/summary` returned live SIEM-style analytics aggregates for the dashboard.
- `GET /api/usb/demo-files`, `GET /api/usb/status`, and `POST /api/usb/reconstruct` remain verified; safe payloads are generated at `backend/artifacts/usb_demo_payloads`.
- `GET /api/usb/status` was re-verified after the USB workflow fix: with no pendrive attached, `mounted_drives = []`, `recent_events = []`, `pending_sessions = 0`, and `buffered_live_events = 0`, confirming USB events are not shown until the operator clicks `Reconstruct Device Activity` after device removal.

## Implementation Notes and Limitations
- EVTX parsing prefers `python-evtx`; if a file is XML-exported event data with an `.evtx` or `.xml` extension, the parser falls back to XML parsing.
- Registry and Shimcache parsing use `python-registry`; if a hive is malformed or a specific Shimcache key is absent, the parser safely emits no records for that artifact instead of inventing entries.
- Local vector search is implemented with persisted TF-IDF embeddings as the FAISS-equivalent backend.
- Optional ML ranking is implemented with deterministic synthetic training data and a logistic regression model; heuristic scoring remains the primary visible score.
- Diverse dashboard seeding now uses a separate synthetic corpus generator designed to create less repetitive timelines, more unique targets/processes, and healthier score-band spread for demo realism.
- Gemini report generation is optional and activates only when `GEMINI_API_KEY` is present; otherwise deterministic markdown fallback is used.
- Default Gemini model is `gemini-2.5-flash`; the backend also accepts values prefixed with `models/`.
- FastAPI uses lifespan startup/shutdown hooks, removing the earlier startup event deprecation warnings.
