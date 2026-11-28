from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from soc_alert_analyst.pipeline import process_pending
from soc_alert_analyst.reporting.render import report_to_markdown
from soc_alert_analyst.schemas import AnalysisStatus


@pytest.mark.asyncio
async def test_full_pipeline_and_idempotency(pipeline, raw_alert, tmp_path):
    stored, created = await pipeline.ingest(raw_alert)
    assert created is True
    duplicate, created = await pipeline.ingest(raw_alert)
    assert duplicate.id == stored.id
    assert created is False
    report = await pipeline.analyze(stored)
    assert report.analysis.verdict.value in {"true_positive", "likely_true_positive"}
    assert report.analysis.requires_human_confirmation is True
    assert report.alert.raw_payload["message"] == "suspicious encodedcommand"
    assert len(report.enrichment.items) >= 4
    reused = await pipeline.analyze(duplicate)
    assert reused.id == report.id
    assert (await pipeline.repository.get_alert(stored.id)).status == AnalysisStatus.completed
    markdown = report_to_markdown(report)
    assert "SOC Alert Analyst" in markdown
    assert report.analysis.verdict.value in markdown
    audit = (tmp_path / "audit.jsonl").read_text()
    assert "alert_ingested" in audit
    assert "llm_exchange" in audit
    assert "report_saved" in audit


@pytest.mark.asyncio
async def test_file_ingestion_and_pending(pipeline, raw_alert, tmp_path):
    path = tmp_path / "alerts.json"
    path.write_text(json.dumps({"alerts": [raw_alert]}))
    alerts = await pipeline.ingest_file(path)
    reports = await process_pending(pipeline)
    assert len(alerts) == len(reports) == 1
    # A second invocation is idempotent and does not repeat the analysis.
    assert await process_pending(pipeline) == []


@pytest.mark.asyncio
async def test_history(pipeline, raw_alert):
    stored, _ = await pipeline.ingest(raw_alert)
    await pipeline.analyze(stored)
    other = dict(
        raw_alert,
        id="test-history",
        timestamp=datetime.now(UTC).isoformat(),
    )
    stored2, _ = await pipeline.ingest(other)
    enrichment = await pipeline.enrichment.enrich(stored2.alert, stored2.id)
    history = next(item for item in enrichment.items if item.name == "history")
    assert history.data["count"] == 1
