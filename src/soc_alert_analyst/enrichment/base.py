from __future__ import annotations

import asyncio
import hashlib
import logging
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

from soc_alert_analyst.audit.audit import AuditLogger
from soc_alert_analyst.schemas import Alert, EnrichmentItem, EnrichmentResult
from soc_alert_analyst.security import mask_sensitive

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class _CacheEntry:
    expires_at: float
    data: dict[str, Any]


class TTLCache:
    def __init__(self, ttl_seconds: int = 300, max_size: int = 10_000) -> None:
        self.ttl_seconds = ttl_seconds
        self.max_size = max_size
        self._entries: dict[str, _CacheEntry] = {}
        self._lock = asyncio.Lock()

    async def get(self, key: str) -> dict[str, Any] | None:
        async with self._lock:
            entry = self._entries.get(key)
            if not entry:
                return None
            if entry.expires_at <= time.monotonic():
                self._entries.pop(key, None)
                return None
            return entry.data.copy()

    async def set(self, key: str, data: dict[str, Any]) -> None:
        if self.ttl_seconds <= 0:
            return
        async with self._lock:
            if len(self._entries) >= self.max_size:
                oldest = next(iter(self._entries))
                self._entries.pop(oldest, None)
            self._entries[key] = _CacheEntry(time.monotonic() + self.ttl_seconds, data.copy())


class Enricher(ABC):
    """Extension point. Adding a plugin does not change the pipeline core."""

    name = "enricher"

    def __init__(self) -> None:
        self.enabled = True

    @abstractmethod
    async def enrich(self, alert: Alert) -> dict[str, Any]:
        raise NotImplementedError

    def cache_key(self, alert: Alert) -> str:
        return alert.fingerprint


class EnrichmentManager:
    def __init__(
        self,
        enrichers: list[Enricher],
        timeout_seconds: float = 5,
        retries: int = 1,
        cache_ttl_seconds: int = 300,
        audit: AuditLogger | None = None,
    ) -> None:
        self.enrichers = enrichers
        self.timeout_seconds = timeout_seconds
        self.retries = retries
        self.cache = TTLCache(cache_ttl_seconds)
        self.audit = audit

    async def enrich(self, alert: Alert, alert_db_id: int | None = None) -> EnrichmentResult:
        tasks = [self._run(enricher, alert, alert_db_id) for enricher in self.enrichers]
        items = await asyncio.gather(*tasks)
        gaps = []
        for item in items:
            if item.status in {"error", "timeout", "disabled"}:
                reason = f": {item.error}" if item.error else ""
                gaps.append(f"Обогатитель {item.name} недоступен ({item.status}){reason}")
            elif item.status == "empty":
                gaps.append(f"Обогатитель {item.name} не вернул данных")
        return EnrichmentResult(items=items, data_gaps=gaps)

    async def _run(
        self, enricher: Enricher, alert: Alert, alert_db_id: int | None
    ) -> EnrichmentItem:
        started = time.perf_counter()
        if not enricher.enabled:
            item = EnrichmentItem(
                name=enricher.name,
                status="disabled",
                error="Плагин отключён или необходимый ключ не настроен",
            )
            await self._audit(alert_db_id, item, None)
            return item
        raw_key = f"{enricher.name}:{enricher.cache_key(alert)}"
        key = hashlib.sha256(raw_key.encode()).hexdigest()
        cached = await self.cache.get(key)
        if cached is not None:
            item = EnrichmentItem(
                name=enricher.name,
                status="success" if cached else "empty",
                data=cached,
                cached=True,
                attempts=0,
                duration_ms=(time.perf_counter() - started) * 1000,
            )
            await self._audit(alert_db_id, item, None)
            return item

        error = "unknown error"
        attempts = 0
        timed_out = False
        for attempt in range(self.retries + 1):
            attempts = attempt + 1
            try:
                async with asyncio.timeout(self.timeout_seconds):
                    data = await enricher.enrich(alert)
                if not isinstance(data, dict):
                    raise TypeError("Enricher must return a dictionary")
                data = mask_sensitive(data)
                await self.cache.set(key, data)
                item = EnrichmentItem(
                    name=enricher.name,
                    status="success" if data else "empty",
                    data=data,
                    attempts=attempts,
                    duration_ms=(time.perf_counter() - started) * 1000,
                )
                await self._audit(alert_db_id, item, data)
                return item
            except TimeoutError:
                timed_out = True
                error_type = "TimeoutError"
                error = f"Превышен таймаут {self.timeout_seconds} с"
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # Plugin isolation is a core requirement.
                timed_out = False
                error_type = type(exc).__name__
                error = mask_sensitive(f"{error_type}: {str(exc)[:500]}")
            logger.warning(
                "enricher_failed",
                extra={
                    "enricher": enricher.name,
                    "attempt": attempts,
                    "error_type": error_type,
                },
            )
            if attempt < self.retries:
                await asyncio.sleep(min(0.1 * 2**attempt, 1))
        item = EnrichmentItem(
            name=enricher.name,
            status="timeout" if timed_out else "error",
            error=mask_sensitive(error),
            attempts=attempts,
            duration_ms=(time.perf_counter() - started) * 1000,
        )
        await self._audit(alert_db_id, item, None)
        return item

    async def _audit(
        self, alert_db_id: int | None, item: EnrichmentItem, result: dict[str, Any] | None
    ) -> None:
        if self.audit:
            await self.audit.log(
                "enricher_call",
                alert_db_id,
                enricher=item.name,
                status=item.status,
                duration_ms=item.duration_ms,
                cached=item.cached,
                attempts=item.attempts,
                error=item.error,
                result=result or {},
            )
