from __future__ import annotations

from fastapi.testclient import TestClient

from backend.api.main import app


def test_end_to_end_sample_pack_ingest_timeline_clusters_report():
    with TestClient(app) as client:
      ingest = client.post("/api/ingest/sample-pack")
      assert ingest.status_code == 200

      timeline = client.get("/api/timeline?page=1&page_size=100")
      assert timeline.status_code == 200
      timeline_payload = timeline.json()
      assert timeline_payload["total"] >= 4
      assert any(item["score_reasons"] for item in timeline_payload["items"])

      suspicious = client.get("/api/events/suspicious?limit=20")
      assert suspicious.status_code == 200
      suspicious_payload = suspicious.json()
      assert len(suspicious_payload) >= 1
      assert suspicious_payload[0]["score"] >= suspicious_payload[-1]["score"]

      clusters = client.post("/api/clusters/rebuild")
      assert clusters.status_code == 200
      assert len(clusters.json()) >= 1

      report = client.post("/api/reports/generate")
      assert report.status_code == 200
      content = report.json()["content_markdown"]
      assert "Executive Summary" in content
      assert "[" in content and "@" in content

      overview = client.get("/api/overview")
      assert overview.status_code == 200
      assert overview.json()["total_events"] >= 4
      assert "ml_status" in overview.json()


def test_ml_endpoints_generate_train_and_status():
    with TestClient(app) as client:
      dataset = client.post("/api/ml/dataset/generate", json={"seed": 2026, "suspicious_chains": 4, "normal_chains": 5})
      assert dataset.status_code == 200
      dataset_payload = dataset.json()
      assert dataset_payload["records"] > 0

      trained = client.post("/api/ml/train", json={"dataset_path": dataset_payload["dataset_path"], "seed": 2026})
      assert trained.status_code == 200
      assert trained.json()["algorithm"] == "logistic_regression"

      status = client.get("/api/ml/status")
      assert status.status_code == 200
      assert status.json()["status"] == "trained"

      predict = client.post("/api/ml/predict", json={"limit": 5})
      assert predict.status_code == 200


def test_analytics_summary_accepts_filters():
    with TestClient(app) as client:
      ingest = client.post("/api/ingest/sample-pack")
      assert ingest.status_code == 200

      analytics = client.get("/api/analytics/summary?artifact_type=browser_history&min_score=50&query=download")
      assert analytics.status_code == 200
      payload = analytics.json()
      assert payload["total_events"] >= 1
      assert "browser_history" in payload["artifact_counts"]
