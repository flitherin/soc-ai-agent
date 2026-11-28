from __future__ import annotations

import json

import httpx
import pytest

from soc_alert_analyst.enrichment.inventory import load_inventory
from soc_alert_analyst.enrichment.reputation import ReputationEnricher
from soc_alert_analyst.exceptions import ValidationError
from soc_alert_analyst.ingestion.sources import JsonFileAlertSource


async def collect(path):
    return [item async for item in JsonFileAlertSource(path).fetch()]


@pytest.mark.asyncio
async def test_json_source_shapes(tmp_path, raw_alert):
    path = tmp_path / "alerts.json"
    path.write_text(json.dumps({"alerts": [raw_alert]}))
    assert (await collect(path))[0]["id"] == "test-001"
    path.write_text(json.dumps(raw_alert))
    assert len(await collect(path)) == 1
    path.write_text("[]")
    assert await collect(path) == []


@pytest.mark.asyncio
async def test_json_source_errors(tmp_path):
    path = tmp_path / "invalid.json"
    path.write_text("not-json")
    with pytest.raises(ValidationError):
        await collect(path)
    path.write_text("[1]")
    with pytest.raises(ValidationError):
        await collect(path)
    with pytest.raises(ValidationError):
        await collect(tmp_path / "missing.json")


def test_csv_inventory(tmp_path):
    path = tmp_path / "assets.csv"
    path.write_text("asset,criticality,owner\nweb01,high,SOC\n")
    assert load_inventory(path, "assets")["web01"]["criticality"] == "high"


@pytest.mark.asyncio
async def test_reputation_mocked(alert, monkeypatch):
    alert.src_ip = "203.0.113.10"
    alert.dst_ip = "203.0.113.11"
    alert.file_hash = "a" * 64
    alert.domain = "example.com"
    monkeypatch.setenv("VT_API_KEY", "vt-test")
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "abuse-test")

    def handler(request: httpx.Request) -> httpx.Response:
        if "virustotal" in str(request.url):
            return httpx.Response(
                200,
                json={
                    "data": {
                        "attributes": {"reputation": -1, "last_analysis_stats": {"malicious": 1}}
                    }
                },
            )
        assert request.url.params["ipAddress"] == "203.0.113.10"
        return httpx.Response(200, json={"data": {"abuseConfidenceScore": 10, "totalReports": 2}})

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    plugin = ReputationEnricher()
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kwargs: client)
    result = await plugin.enrich(alert)
    assert result["file_hash"]["reputation"] == -1
    assert result["dst_ip"]["last_analysis_stats"]["malicious"] == 1
    assert result["domain"]["reputation"] == -1
    assert result["src_ip_abuseipdb"]["abuse_confidence_score"] == 10
    await client.aclose()
