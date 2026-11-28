from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
import pytest_asyncio

from soc_alert_analyst.config.settings import load_settings
from soc_alert_analyst.pipeline import Pipeline
from soc_alert_analyst.schemas import Alert


@pytest.fixture
def raw_alert() -> dict[str, Any]:
    return {
        "id": "test-001",
        "timestamp": "2026-11-26T12:00:00Z",
        "rule_name": "Suspicious PowerShell",
        "rule_id": "100100",
        "severity": 10,
        "asset": "web01",
        "user": "alice",
        "src_ip": "203.0.113.50",
        "process": "powershell.exe -enc test",
        "message": "suspicious encodedcommand",
        "mitre_techniques": [{"id": "T1059.001", "name": "PowerShell"}],
    }


@pytest.fixture
def alert(raw_alert: dict[str, Any]) -> Alert:
    from soc_alert_analyst.normalizer.normalizer import AlertNormalizer

    return AlertNormalizer().normalize(raw_alert)


@pytest.fixture
def settings(tmp_path: Path):
    result = load_settings(Path(__file__).parents[1] / "config/config.yaml")
    result.database.url = f"sqlite:///{tmp_path / 'test.db'}"
    result.audit_file = str(tmp_path / "audit.jsonl")
    result.enrichment.reputation_enabled = False
    result.enrichment.timeout_seconds = 0.15
    result.enrichment.retries = 0
    result.llm.daily_request_limit = 1000
    return result


@pytest_asyncio.fixture
async def pipeline(settings) -> AsyncIterator[Pipeline]:
    async with Pipeline(settings) as service:
        yield service
