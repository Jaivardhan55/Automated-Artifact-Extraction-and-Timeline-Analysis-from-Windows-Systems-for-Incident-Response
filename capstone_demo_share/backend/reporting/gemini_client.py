from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request

from backend.config import settings

logger = logging.getLogger(__name__)


def generate_with_gemini(prompt: str) -> str | None:
    if not settings.gemini_api_key:
        return None

    model_name = settings.gemini_model.replace("models/", "", 1)
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent?key={settings.gemini_api_key}"
    payload = json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode("utf-8")
    request = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")

    try:
        with urllib.request.urlopen(request, timeout=45) as response:
            body = json.loads(response.read().decode("utf-8", errors="ignore"))
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, ValueError) as exc:
        logger.warning("Gemini report generation failed: %s", exc)
        return None

    candidates = body.get("candidates") or []
    if not candidates:
        return None
    parts = candidates[0].get("content", {}).get("parts", [])
    text = "\n".join(part.get("text", "") for part in parts).strip()
    return text or None
