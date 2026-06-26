# Demo Guide

## Prerequisites
- Python 3.11+
- Node.js 20+
- Windows host or Windows VM

## Recommended Friend-Laptop Setup
Best handoff path for a demo machine:
1. Copy the whole `capstone` folder.
2. On the target laptop, run `setup_friend_laptop.bat`.
3. Then run `run_demo_app.bat`.

This builds the frontend once, seeds the safe demo corpus, and serves the dashboard directly from FastAPI on a single local URL:
- `http://127.0.0.1:8000`

Useful helper script:
- `reseed_demo_data.bat` to restore the demo dataset if the database gets reset.

## Backend Setup
From `C:\Users\tanis\Desktop\Projects\capstone`:

```powershell
python -m pip install -r requirements.txt
python -m uvicorn backend.api.main:app --host 127.0.0.1 --port 8000
```

Backend URLs:
- API health: `http://127.0.0.1:8000/api/health`
- OpenAPI docs: `http://127.0.0.1:8000/docs`
- SSE stream: `http://127.0.0.1:8000/api/stream/events`

## Frontend Setup
In a second terminal:

```powershell
cd C:\Users\tanis\Desktop\Projects\capstone\frontend
npm install
npm run dev -- --host 127.0.0.1
```

Dashboard URL:
- `http://127.0.0.1:5173`

For development only. For demo handoff, prefer the single-app mode above.

## Environment Variables
Optional:

```powershell
$env:GEMINI_API_KEY="your_key"
$env:GEMINI_MODEL="gemini-2.5-flash"
$env:DATABASE_URL="sqlite:///C:/Users/tanis/Desktop/Projects/capstone/backend/storage/dfir.db"
$env:ARTIFACT_WATCH_PATH="C:/Users/tanis/Desktop/Projects/capstone/backend/artifacts/watch"
$env:VECTOR_BACKEND="tfidf"
$env:APP_ENV="dev"
```

## Live Demo Flow
1. Open the dashboard at `http://127.0.0.1:5173`.
2. Go to `Pipeline Status`.
3. Click `Ingest Sample Evidence Pack`.
4. Go to `Live Timeline` and verify new events appear with timestamps, artifact type, process, action, target, and score.
5. Click any event and inspect score explanations plus parser raw JSON in the right-side detail panel.
6. Go to `Suspicious Events` and review the ranking order.
7. Go to `Incident Clusters` and click `Rebuild Clusters`.
8. Go to `AI Report` and click `Generate Report`.
9. Confirm the report includes event citations in `[event_id @ timestamp]` format.
10. To ingest real artifacts, either:
    - copy files into `C:\Users\tanis\Desktop\Projects\capstone\backend\artifacts\watch`, then click `Rescan Watch Folder`, or
    - upload a file from the dashboard, or
    - paste an absolute artifact path and click `Ingest Path`.

## Verified Sample-Pack Result
The local sample-pack workflow produced:
- 80 timeline events
- 10 suspicious events in the top-ranked panel
- 10 incident clusters
- one fallback report with valid event citations

## Stopping Servers
If you started the servers manually, stop each terminal with `Ctrl+C`.
