from __future__ import annotations

import json
from abc import ABC, abstractmethod
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx

from soc_alert_analyst.exceptions import ValidationError


class AlertSource(ABC):
    """Read-only source contract. Sources only yield raw JSON dictionaries."""

    @abstractmethod
    async def fetch(self) -> AsyncIterator[dict[str, Any]]:
        if False:
            yield {}

    def supports_related_logs(self) -> bool:
        return False

    async def related_logs(
        self, alert: dict[str, Any], window_minutes: int = 30
    ) -> list[dict[str, Any]]:
        raise NotImplementedError("Источник не поддерживает поиск связанных логов")


class JsonFileAlertSource(AlertSource):
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    async def fetch(self) -> AsyncIterator[dict[str, Any]]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValidationError(f"Не удалось загрузить {self.path}: {exc}") from exc
        if isinstance(data, dict):
            for key in ("alerts", "hits", "events"):
                if isinstance(data.get(key), list):
                    data = data[key]
                    break
            else:
                data = [data]
        if not isinstance(data, list):
            raise ValidationError("JSON должен содержать объект, массив или {'alerts': [...]}")
        for index, raw in enumerate(data):
            if not isinstance(raw, dict):
                raise ValidationError(f"Элемент {index} не является JSON-объектом")
            yield raw


class WazuhAlertSource(AlertSource):
    """Read-only Wazuh indexer API adapter; never writes to Wazuh."""

    def __init__(
        self,
        endpoint: str,
        username: str,
        password: str,
        index: str = "wazuh-alerts-*",
        verify_tls: bool = True,
        lookback_minutes: int = 60,
    ) -> None:
        self.endpoint = endpoint.rstrip("/")
        self.username = username
        self.password = password
        self.index = index
        self.verify_tls = verify_tls
        self.lookback_minutes = lookback_minutes
        self._last_timestamp: str | None = None

    async def _search(self, query: dict[str, Any]) -> list[dict[str, Any]]:
        async with httpx.AsyncClient(
            auth=(self.username, self.password), verify=self.verify_tls, timeout=30
        ) as client:
            response = await client.post(f"{self.endpoint}/{self.index}/_search", json=query)
            response.raise_for_status()
        return response.json().get("hits", {}).get("hits", [])

    async def fetch(self) -> AsyncIterator[dict[str, Any]]:
        since = (
            self._last_timestamp
            or (datetime.now(UTC) - timedelta(minutes=self.lookback_minutes)).isoformat()
        )
        query = {
            "size": 1000,
            "sort": [{"@timestamp": "asc"}],
            "query": {"range": {"@timestamp": {"gt": since}}},
        }
        hits = await self._search(query)
        for hit in hits:
            self._last_timestamp = hit.get("_source", {}).get("@timestamp", self._last_timestamp)
            yield hit

    def supports_related_logs(self) -> bool:
        return True

    async def related_logs(
        self, alert: dict[str, Any], window_minutes: int = 30
    ) -> list[dict[str, Any]]:
        timestamp = alert.get("timestamp")
        if not timestamp:
            return []
        center = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
        window = {
            "gte": (center - timedelta(minutes=window_minutes)).isoformat(),
            "lte": (center + timedelta(minutes=window_minutes)).isoformat(),
        }
        should = [
            {"term": {field: value}}
            for field, value in (
                ("agent.name", alert.get("asset")),
                ("data.srcip", alert.get("src_ip")),
            )
            if value
        ]
        query = {
            "size": 100,
            "query": {
                "bool": {
                    "filter": [{"range": {"@timestamp": window}}],
                    "should": should,
                    "minimum_should_match": 1 if should else 0,
                }
            },
        }
        return [hit.get("_source", hit) for hit in await self._search(query)]
