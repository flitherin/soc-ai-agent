from __future__ import annotations

from typing import Any

from soc_alert_analyst.config.settings import AppSettings
from soc_alert_analyst.enrichment.base import Enricher
from soc_alert_analyst.enrichment.context import KnownActivityMatcher
from soc_alert_analyst.ingestion.sources import AlertSource
from soc_alert_analyst.schemas import Alert
from soc_alert_analyst.storage import Repository


class HistoryEnricher(Enricher):
    name = "history"

    def __init__(self, repository: Repository, days: int = 30) -> None:
        super().__init__()
        self.repository = repository
        self.days = days

    def cache_key(self, alert: Alert) -> str:
        return f"{alert.rule_id}:{alert.asset}:{alert.user}:{alert.timestamp:%Y-%m-%dT%H}"

    async def enrich(self, alert: Alert) -> dict[str, Any]:
        matches = await self.repository.similar_alerts(alert, days=self.days)
        return {"days": self.days, "count": len(matches), "similar_alerts": matches}


class KnownActivityEnricher(Enricher):
    name = "known_activity"

    def __init__(self, settings: AppSettings) -> None:
        super().__init__()
        self.matcher = KnownActivityMatcher(settings)

    def cache_key(self, alert: Alert) -> str:
        return f"{alert.src_ip}:{alert.rule_id}:{alert.process}:{alert.asset}:{alert.timestamp:%Y-%m-%dT%H}"

    async def enrich(self, alert: Alert) -> dict[str, Any]:
        return self.matcher.match(alert)


class RelatedLogsEnricher(Enricher):
    name = "related_logs"

    def __init__(self, source: AlertSource | None, window_minutes: int = 30) -> None:
        super().__init__()
        self.source = source
        self.window_minutes = window_minutes
        self.enabled = bool(source and source.supports_related_logs())

    async def enrich(self, alert: Alert) -> dict[str, Any]:
        if not self.source:
            return {}
        logs = await self.source.related_logs(alert.model_dump(mode="json"), self.window_minutes)
        return {"window_minutes": self.window_minutes, "count": len(logs), "logs": logs[:100]}
