from __future__ import annotations

import asyncio

import pytest

from soc_alert_analyst.pipeline import AlertQueue
from soc_alert_analyst.schemas import safe_fallback_analysis


@pytest.mark.asyncio
async def test_concurrent_ingest_is_idempotent(pipeline, raw_alert):
    results = await asyncio.gather(*(pipeline.ingest(raw_alert) for _ in range(5)))
    assert len({stored.id for stored, _ in results}) == 1
    assert sum(created for _, created in results) == 1


@pytest.mark.asyncio
async def test_queue_processes_new_alerts(pipeline, raw_alert):
    stored, _ = await pipeline.ingest(raw_alert)
    queue = AlertQueue(pipeline, workers=2, max_size=10)
    await queue.start()
    await queue.submit(stored.id)
    await queue.stop()
    assert await pipeline.repository.get_report(stored.id)


@pytest.mark.asyncio
async def test_queue_survives_missing_alert(pipeline):
    queue = AlertQueue(pipeline, workers=1, max_size=2)
    await queue.start()
    await queue.submit(999999)
    await queue.stop()
    assert not queue._running


async def test_sqlalchemy_url():
    from soc_alert_analyst.storage import sqlalchemy_url

    assert sqlalchemy_url("sqlite:///x.db") == "sqlite+aiosqlite:///x.db"
    assert sqlalchemy_url("postgresql://u:p@host/db") == "postgresql+psycopg://u:p@host/db"


@pytest.mark.asyncio
async def test_repository_missing_and_report_masking(pipeline, alert):
    from soc_alert_analyst.schemas import Report

    assert await pipeline.repository.get_alert(999) is None
    assert await pipeline.repository.get_report(999) is None
    stored, _ = await pipeline.ingest(alert.raw_payload)
    report = Report(
        alert_id=stored.id,
        alert=stored.alert,
        analysis=safe_fallback_analysis("test password=secret"),
        llm_provider="mock",
        llm_model="test",
        llm_error="password=secret",
        prompt_version="1.0.0",
    )
    saved = await pipeline.repository.save_report(report)
    assert saved.llm_error is not None
    assert "password=secret" not in saved.llm_error
    assert saved.id


@pytest.mark.asyncio
async def test_alert_secret_masked_in_repository(pipeline, raw_alert):
    raw_alert["api_token"] = "repository-secret"
    stored, _ = await pipeline.ingest(raw_alert)
    assert stored.alert.raw_payload["api_token"] == "[REDACTED]"


@pytest.mark.asyncio
async def test_concurrent_analysis_reuses_one_report(pipeline, raw_alert):
    stored, _ = await pipeline.ingest(raw_alert)
    reports = await asyncio.gather(*(pipeline.analyze(stored) for _ in range(3)))
    assert len({item.id for item in reports}) == 1
    assert pipeline.provider.calls == 1
