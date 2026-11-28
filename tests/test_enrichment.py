from __future__ import annotations

import asyncio

import pytest

from soc_alert_analyst.audit.audit import AuditLogger
from soc_alert_analyst.enrichment.base import Enricher, EnrichmentManager, TTLCache
from soc_alert_analyst.enrichment.history import KnownActivityEnricher
from soc_alert_analyst.enrichment.inventory import AssetEnricher, UserEnricher
from soc_alert_analyst.enrichment.reputation import ReputationEnricher


class StubEnricher(Enricher):
    name = "stub"

    def __init__(self, result=None, error=None, delay=0):
        super().__init__()
        self.result = result if result is not None else {"ok": True}
        self.error = error
        self.delay = delay
        self.calls = 0

    async def enrich(self, alert):
        self.calls += 1
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.error:
            raise self.error
        return self.result


@pytest.mark.asyncio
async def test_inventory_enrichers(alert, settings):
    asset = AssetEnricher(settings.enrichment.asset_inventory)
    user = UserEnricher(settings.enrichment.user_inventory)
    assert (await asset.enrich(alert))["role"] == "Public web application"
    assert (await user.enrich(alert))["department"] == "Finance"
    alert.asset = "unknown"
    assert (await asset.enrich(alert))["found"] is False


@pytest.mark.asyncio
async def test_one_failure_does_not_break_others(alert, tmp_path):
    manager = EnrichmentManager(
        [StubEnricher(), StubEnricher(error=RuntimeError("unavailable"))],
        timeout_seconds=0.1,
        retries=0,
        audit=AuditLogger(tmp_path / "audit.jsonl"),
    )
    manager.enrichers[1].name = "broken"
    result = await manager.enrich(alert)
    assert [item.status for item in result.items] == ["success", "error"]
    assert len(result.data_gaps) == 1
    assert "unavailable" in (tmp_path / "audit.jsonl").read_text()


@pytest.mark.asyncio
async def test_timeout_and_retry(alert):
    plugin = StubEnricher(delay=1)
    manager = EnrichmentManager([plugin], timeout_seconds=0.02, retries=1)
    result = await manager.enrich(alert)
    assert result.items[0].status == "timeout"
    assert result.items[0].attempts == 2
    assert plugin.calls == 2


@pytest.mark.asyncio
async def test_cache(alert):
    plugin = StubEnricher()
    manager = EnrichmentManager([plugin], retries=0)
    first = await manager.enrich(alert)
    second = await manager.enrich(alert)
    assert first.items[0].cached is False
    assert second.items[0].cached is True
    assert plugin.calls == 1


@pytest.mark.asyncio
async def test_empty_and_disabled(alert):
    empty = StubEnricher(result={})
    disabled = StubEnricher()
    disabled.name = "disabled"
    disabled.enabled = False
    result = await EnrichmentManager([empty, disabled]).enrich(alert)
    assert [item.status for item in result.items] == ["empty", "disabled"]
    assert len(result.data_gaps) == 2


@pytest.mark.asyncio
async def test_ttl_cache_expires():
    cache = TTLCache(ttl_seconds=1)
    await cache.set("key", {"value": 1})
    assert await cache.get("key") == {"value": 1}
    cache._entries["key"].expires_at = 0
    assert await cache.get("key") is None


@pytest.mark.asyncio
async def test_reputation_disabled_without_keys(alert, monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    plugin = ReputationEnricher()
    result = await EnrichmentManager([plugin]).enrich(alert)
    assert result.items[0].status == "disabled"


def test_known_activity(alert, settings):
    alert.src_ip = "10.10.5.20"
    alert.rule_id = "2502"
    result = KnownActivityEnricher(settings).matcher.match(alert)
    assert result["matched"] is True
    assert result["activities"][0]["name"] == "approved-vulnerability-scanner"
