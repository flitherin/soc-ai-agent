from __future__ import annotations

from soc_alert_analyst.config.settings import AppSettings
from soc_alert_analyst.enrichment.base import Enricher
from soc_alert_analyst.enrichment.history import (
    HistoryEnricher,
    KnownActivityEnricher,
    RelatedLogsEnricher,
)
from soc_alert_analyst.enrichment.inventory import AssetEnricher, UserEnricher
from soc_alert_analyst.enrichment.reputation import ReputationEnricher
from soc_alert_analyst.ingestion.sources import AlertSource
from soc_alert_analyst.storage import Repository


def build_enrichers(
    settings: AppSettings, repository: Repository, siem_source: AlertSource | None = None
) -> list[Enricher]:
    if not settings.enrichment.enabled:
        return []
    enrichers: list[Enricher] = [
        AssetEnricher(settings.enrichment.asset_inventory),
        UserEnricher(settings.enrichment.user_inventory),
        HistoryEnricher(repository, settings.enrichment.history_days),
        KnownActivityEnricher(settings),
        ReputationEnricher(settings.enrichment.reputation_enabled),
    ]
    if settings.enrichment.related_logs_enabled:
        enrichers.append(RelatedLogsEnricher(siem_source))
    return enrichers
