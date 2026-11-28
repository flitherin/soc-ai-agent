from __future__ import annotations

import asyncio
import logging
import os
from pathlib import Path
from typing import Any
from weakref import WeakValueDictionary

from soc_alert_analyst.analyzer.analyzer import AlertAnalyzer
from soc_alert_analyst.analyzer.providers import create_provider
from soc_alert_analyst.audit.audit import AuditLogger
from soc_alert_analyst.config.settings import AppSettings
from soc_alert_analyst.enrichment.base import EnrichmentManager
from soc_alert_analyst.enrichment.factory import build_enrichers
from soc_alert_analyst.ingestion.sources import AlertSource, WazuhAlertSource
from soc_alert_analyst.normalizer.normalizer import AlertNormalizer
from soc_alert_analyst.schemas import AnalysisStatus, Report, StoredAlert
from soc_alert_analyst.storage import Repository

logger = logging.getLogger(__name__)


class Pipeline:
    def __init__(self, settings: AppSettings, siem_source: AlertSource | None = None) -> None:
        self.settings = settings
        self.repository = Repository(settings.database.url)
        self.normalizer = AlertNormalizer()
        self.audit = AuditLogger(settings.audit_file)
        self.siem_source = siem_source
        self._analysis_locks: WeakValueDictionary[int, asyncio.Lock] = WeakValueDictionary()
        self._analysis_locks_guard = asyncio.Lock()
        self.enrichment = EnrichmentManager(
            build_enrichers(settings, self.repository, siem_source),
            timeout_seconds=settings.enrichment.timeout_seconds,
            retries=settings.enrichment.retries,
            cache_ttl_seconds=settings.enrichment.cache_ttl_seconds,
            audit=self.audit,
        )
        self.provider = create_provider(settings.llm)
        self.analyzer = AlertAnalyzer(self.provider, settings, self.audit, self.repository)

    async def initialize(self) -> None:
        await self.repository.initialize()

    async def close(self) -> None:
        await self.repository.close()

    async def __aenter__(self) -> Pipeline:
        await self.initialize()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    async def ingest(
        self, raw: dict[str, Any], source: str | None = None
    ) -> tuple[StoredAlert, bool]:
        alert = self.normalizer.normalize(raw, source)
        stored, created = await self.repository.add_alert(alert)
        if created:
            await self.audit.log(
                "alert_ingested", stored.id, external_id=alert.id, alert=alert.sanitized_dict()
            )
        else:
            await self.audit.log("alert_deduplicated", stored.id, external_id=alert.id)
        return stored, created

    async def ingest_file(self, path: str | Path) -> list[StoredAlert]:
        from soc_alert_analyst.ingestion.sources import JsonFileAlertSource

        results = []
        async for raw in JsonFileAlertSource(path).fetch():
            stored, _ = await self.ingest(raw)
            results.append(stored)
        return results

    async def analyze(self, stored: StoredAlert, force: bool = False) -> Report:
        async with self._analysis_locks_guard:
            lock = self._analysis_locks.get(stored.id)
            if lock is None:
                lock = asyncio.Lock()
                self._analysis_locks[stored.id] = lock
        async with lock:
            return await self._analyze_locked(stored, force)

    async def _analyze_locked(self, stored: StoredAlert, force: bool) -> Report:
        existing = await self.repository.get_report(stored.id)
        if existing and not force:
            await self.audit.log("report_reused", stored.id)
            return existing
        await self.repository.set_status(stored.id, AnalysisStatus.processing)
        try:
            enrichment = await self.enrichment.enrich(stored.alert, stored.id)
            analysis, flags, error = await self.analyzer.analyze(
                stored.alert, enrichment, stored.id
            )
            report = Report(
                alert_id=stored.id,
                alert=stored.alert,
                enrichment=enrichment,
                analysis=analysis,
                llm_provider=self.settings.llm.provider,
                llm_model=self.settings.llm.model,
                prompt_version=self.analyzer.prompt_version,
                llm_error=error,
                deterministic_flags=flags,
            )
            saved = await self.repository.save_report(report)
            await self.audit.log(
                "report_saved",
                stored.id,
                report_id=saved.id,
                verdict=saved.analysis.verdict.value,
                severity=saved.analysis.severity.value,
                report=saved.model_dump(mode="json"),
            )
            return saved
        except Exception as exc:
            await self.repository.set_status(stored.id, AnalysisStatus.failed, str(exc)[:1000])
            await self.audit.log(
                "analysis_failed", stored.id, error=str(exc), error_type=type(exc).__name__
            )
            raise


class AlertQueue:
    """Bounded concurrent queue; each alert is isolated from slow/failing jobs."""

    def __init__(self, pipeline: Pipeline, workers: int = 2, max_size: int = 1000) -> None:
        self.pipeline = pipeline
        self.workers = workers
        self.queue: asyncio.Queue[int | None] = asyncio.Queue(maxsize=max_size)
        self.tasks: list[asyncio.Task[None]] = []
        self._running = False

    async def start(self) -> None:
        if self._running:
            return
        self._running = True
        self.tasks = [asyncio.create_task(self._worker(index)) for index in range(self.workers)]

    async def stop(self) -> None:
        if not self._running:
            return
        await self.queue.join()
        for _ in self.tasks:
            await self.queue.put(None)
        await asyncio.gather(*self.tasks, return_exceptions=True)
        self.tasks.clear()
        self._running = False

    async def submit(self, alert_id: int) -> None:
        await self.queue.put(alert_id)

    async def _worker(self, worker_id: int) -> None:
        while True:
            alert_id = await self.queue.get()
            try:
                if alert_id is None:
                    return
                stored = await self.pipeline.repository.get_alert(alert_id)
                if stored:
                    await self.pipeline.analyze(stored)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception(
                    "queue_job_failed", extra={"worker": worker_id, "alert_id": alert_id}
                )
            finally:
                self.queue.task_done()


async def process_pending(pipeline: Pipeline, workers: int = 2) -> list[Report]:
    """CLI-friendly finite queue: no worker leaks and exceptions remain visible."""
    pending = [
        item
        for item in await pipeline.repository.list_recoverable_alerts()
        if not await pipeline.repository.get_report(item.id)
    ]
    semaphore = asyncio.Semaphore(workers)

    async def run(item: StoredAlert) -> Report:
        async with semaphore:
            return await pipeline.analyze(item)

    return await asyncio.gather(*(run(item) for item in pending))


def build_siem_source_from_env() -> WazuhAlertSource | None:
    endpoint = os.getenv("WAZUH_ENDPOINT")
    username = os.getenv("WAZUH_USERNAME")
    password = os.getenv("WAZUH_PASSWORD")
    if not (endpoint and username and password):
        return None
    return WazuhAlertSource(
        endpoint=endpoint,
        username=username,
        password=password,
        index=os.getenv("WAZUH_INDEX", "wazuh-alerts-*"),
        verify_tls=os.getenv("WAZUH_VERIFY_TLS", "true").lower() not in {"0", "false", "no"},
    )


async def poll_siem(pipeline: Pipeline, source: AlertSource) -> int:
    count = 0
    async for raw in source.fetch():
        await pipeline.ingest(raw, source="wazuh")
        count += 1
    return count
