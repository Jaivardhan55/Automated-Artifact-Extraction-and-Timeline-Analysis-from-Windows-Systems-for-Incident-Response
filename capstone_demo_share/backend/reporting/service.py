from __future__ import annotations

import json
from collections import Counter

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.clustering.vector_store import LocalVectorStore
from backend.models import IncidentCluster, InvestigationReport, NormalizedEvent, utcnow
from backend.reporting.gemini_client import generate_with_gemini
from backend.timeline.service import event_to_dict


def generate_investigation_report(db: Session) -> dict:
    events = list(
        db.execute(
            select(NormalizedEvent)
            .where(NormalizedEvent.duplicate_of.is_(None))
            .order_by(NormalizedEvent.score.desc(), NormalizedEvent.timestamp.asc())
            .limit(200)
        )
        .scalars()
        .all()
    )
    clusters = list(db.execute(select(IncidentCluster).order_by(IncidentCluster.score.desc())).scalars().all())
    event_payload = [event_to_dict(event) for event in events]
    cluster_payload = [
        {
            "cluster_id": cluster.cluster_id,
            "label": cluster.label,
            "score": cluster.score,
            "summary": cluster.summary,
            "event_ids": [event.event_id for event in cluster.events],
        }
        for cluster in clusters
    ]
    rag_context = _build_rag_context(event_payload, cluster_payload)

    markdown = generate_with_gemini(_build_prompt(rag_context, cluster_payload))
    generated_by = "gemini" if markdown else "fallback"
    if not markdown:
        markdown = _fallback_report(rag_context["retrieved_events"], cluster_payload)

    report = InvestigationReport(
        title="Windows DFIR Investigation Report",
        content_markdown=markdown,
        generated_by=generated_by,
        created_at=utcnow(),
    )
    db.add(report)
    db.flush()
    return _report_to_dict(report)


def get_latest_report(db: Session) -> dict | None:
    report = (
        db.execute(select(InvestigationReport).order_by(InvestigationReport.created_at.desc()).limit(1))
        .scalars()
        .first()
    )
    return _report_to_dict(report) if report else None


def _build_rag_context(events: list[dict], clusters: list[dict]) -> dict:
    if not events:
        return {"retrieval_queries": [], "retrieved_events": [], "event_count": 0}

    vector_store = LocalVectorStore()
    vector_store.fit(events)
    by_id = {event["event_id"]: event for event in events}

    process_terms = [event["process"] for event in events[:40] if event.get("process")]
    action_terms = [event["action"] for event in events[:40] if event.get("action")]
    target_terms = [event["target"] for event in events[:40] if event.get("target")]
    retrieval_queries = [
        "registry run key startup persistence execution prefetch shimcache suspicious process",
        "browser download execution chain lnk launched program suspicious script",
        "usb removable drive execution persistence collection activity reconstruction",
    ]
    retrieval_queries.extend(cluster["label"] for cluster in clusters[:8] if cluster.get("label"))
    retrieval_queries.extend(term for term, _ in Counter(process_terms + action_terms).most_common(12))
    retrieval_queries.extend(term for term, _ in Counter(target_terms).most_common(8))

    ranked: dict[str, float] = {}
    for query in retrieval_queries:
        for event_id, similarity in vector_store.search_text(str(query), top_k=12):
            event = by_id.get(event_id)
            if not event:
                continue
            weighted_score = (similarity * 0.7) + ((float(event.get("score", 0.0)) / 100.0) * 0.3)
            ranked[event_id] = max(ranked.get(event_id, 0.0), weighted_score)

    if not ranked:
        selected = events[:50]
    else:
        selected_ids = sorted(
            ranked,
            key=lambda event_id: (
                ranked[event_id],
                float(by_id[event_id].get("score", 0.0)),
                by_id[event_id].get("timestamp", ""),
            ),
            reverse=True,
        )[:80]
        selected = [by_id[event_id] for event_id in selected_ids]
        selected.sort(key=lambda event: (event.get("timestamp", ""), -float(event.get("score", 0.0))))

    return {
        "retrieval_queries": retrieval_queries[:20],
        "retrieved_events": selected,
        "event_count": len(events),
    }


def _build_prompt(rag_context: dict, clusters: list[dict]) -> str:
    return f"""
You are a senior Windows DFIR lead writing a formal executive-ready incident report in polished markdown.

Style requirements:
- Write in a professional forensic tone, not a chatbot tone.
- Be concise, precise, and evidence-led.
- Do not include filler phrases, generic disclaimers, or placeholders like "[Your Name]".
- Do not invent hosts, users, malware names, timelines, or business impact beyond the supplied data.
- Every concrete claim must include citations in the form [event_id @ timestamp].
- Prefer crisp paragraphs and short tables over long prose.
- Use only the retrieved evidence records and cluster summaries below. Treat them as your RAG context.
- If the context does not prove a claim, omit that claim.

Required sections:
1. # Windows DFIR Investigation Report
2. ## Executive Summary
   - one polished paragraph describing what happened, the dominant suspicious process/target, and current confidence
3. ## Key Findings
   - 3 to 6 bullets with the strongest findings and citations
4. ## Timeline Highlights
   - a compact markdown table with Time | Artifact | Event | Evidence | Score
5. ## Incident Chains
   - summarize meaningful clusters and the process/action relationship with citations
6. ## Analyst Recommendations
   - prioritized validation and containment actions grounded in the events

RAG Retrieval Queries JSON:
{json.dumps(rag_context["retrieval_queries"], ensure_ascii=True)[:20000]}

Retrieved Evidence JSON:
{json.dumps(rag_context["retrieved_events"], ensure_ascii=True)[:120000]}

Clusters JSON:
{json.dumps(clusters, ensure_ascii=True)[:40000]}
""".strip()


def _fallback_report(events: list[dict], clusters: list[dict]) -> str:
    if not events:
        return "# Windows DFIR Investigation Report\n\nNo ingested events are available yet."

    top_event = events[0]
    cluster_count = len(clusters)
    lines: list[str] = [
        "# Windows DFIR Investigation Report",
        "",
        "## Executive Summary",
        (
            f"Analysis of the current host timeline identified `{top_event['process']}` as the highest-priority activity, "
            f"associated with `{top_event['action']}` against `{top_event['target']}`. The event received a score of "
            f"{top_event['score']:.1f}, and {cluster_count} incident chain(s) were reconstructed from the available "
            f"artifacts {_citation(top_event)}."
        ),
        "",
        "## Key Findings",
    ]

    for event in events[:6]:
        lines.append(
            f"- `{event['process']}` triggered `{event['action']}` on `{event['target']}` with score "
            f"{event['score']:.1f} {_citation(event)}."
        )

    lines.extend([
        "## Timeline Highlights",
        "| Time | Artifact | Event | Evidence | Score |",
        "|---|---|---|---|---|",
    ])
    for event in sorted(events[:15], key=lambda row: row["timestamp"]):
        lines.append(
            f"| {event['timestamp']} | {event['artifact_type']} | `{event['process']}` {event['action']} | "
            f"{event['target']} {_citation(event)} | {event['score']:.1f} |"
        )

    lines.extend(["", "## Incident Chains"])
    if clusters:
        for cluster in clusters[:10]:
            lines.append(
                f"- **Cluster {cluster['cluster_id']} - {cluster['label']}**: average score {cluster['score']:.1f}. "
                f"{cluster['summary']}"
            )
    else:
        lines.append("- No multi-event incident chains were formed yet from the current event graph.")

    lines.extend(
        [
            "",
            "## Analyst Recommendations",
            "- Validate the highest-scoring execution and persistence events first, prioritizing Prefetch, Registry Run keys, Startup LNK paths, and Shimcache entries tied to the same process lineage.",
            "- Pivot from browser download artifacts to nearby execution traces to confirm the download-to-launch sequence and preserve the cited source files as evidence.",
            "- Use the event provenance and parser raw JSON fields to confirm each finding before containment, eradication, or formal reporting.",
        ]
    )
    return "\n".join(lines)


def _citation(event: dict) -> str:
    return f"[{event['event_id']} @ {event['timestamp']}]"


def _report_to_dict(report: InvestigationReport) -> dict:
    return {
        "id": report.id,
        "title": report.title,
        "generated_by": report.generated_by,
        "created_at": report.created_at.astimezone().isoformat(),
        "content_markdown": report.content_markdown,
    }
