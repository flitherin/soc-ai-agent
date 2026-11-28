from __future__ import annotations

import csv
from pathlib import Path
from typing import Any

import yaml

from soc_alert_analyst.enrichment.base import Enricher
from soc_alert_analyst.schemas import Alert


def load_inventory(path: str | Path, root_key: str) -> dict[str, dict[str, Any]]:
    file_path = Path(path)
    if not file_path.exists():
        return {}
    if file_path.suffix.lower() == ".csv":
        with file_path.open(encoding="utf-8", newline="") as stream:
            rows = list(csv.DictReader(stream))
        key_field = "asset" if root_key == "assets" else "user"
        return {str(row.pop(key_field)): row for row in rows if row.get(key_field)}
    data = yaml.safe_load(file_path.read_text(encoding="utf-8")) or {}
    entries = data.get(root_key, data)
    return entries if isinstance(entries, dict) else {}


class AssetEnricher(Enricher):
    name = "asset"

    def __init__(self, path: str | Path) -> None:
        super().__init__()
        self.inventory = load_inventory(path, "assets")

    def cache_key(self, alert: Alert) -> str:
        return (alert.asset or "unknown").lower()

    async def enrich(self, alert: Alert) -> dict[str, Any]:
        if not alert.asset:
            return {}
        info = self.inventory.get(alert.asset) or self.inventory.get(alert.asset.lower())
        if not info:
            return {"found": False, "asset": alert.asset}
        return {"found": True, "asset": alert.asset, **info}


class UserEnricher(Enricher):
    name = "user"

    def __init__(self, path: str | Path) -> None:
        super().__init__()
        self.inventory = load_inventory(path, "users")

    def cache_key(self, alert: Alert) -> str:
        return (alert.user or "unknown").lower()

    async def enrich(self, alert: Alert) -> dict[str, Any]:
        if not alert.user:
            return {}
        info = self.inventory.get(alert.user) or self.inventory.get(alert.user.lower())
        if not info:
            return {"found": False, "user": alert.user}
        return {"found": True, "user": alert.user, **info}
