from __future__ import annotations

import asyncio
import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from soc_alert_analyst.security import mask_sensitive

logger = logging.getLogger(__name__)


class AuditLogger:
    """Append-only JSONL audit trail with recursive secret masking."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._lock = asyncio.Lock()

    async def log(self, event: str, alert_id: int | None = None, **data: Any) -> None:
        entry = {
            "timestamp": datetime.now(UTC).isoformat(),
            "event": event,
            "alert_db_id": alert_id,
            **mask_sensitive(data),
        }
        line = json.dumps(entry, ensure_ascii=False, default=str)
        async with self._lock:
            try:
                await asyncio.to_thread(self._append, line)
            except OSError:
                # Audit failures are visible; analysis can still be reviewed via API/DB.
                logger.exception("audit_write_failed", extra={"audit_file": str(self.path)})

    def _append(self, line: str) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as stream:
            stream.write(line + "\n")
