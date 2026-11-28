from __future__ import annotations

import os
from typing import Any

import httpx

from soc_alert_analyst.enrichment.base import Enricher
from soc_alert_analyst.schemas import Alert


class ReputationEnricher(Enricher):
    """Optional read-only VirusTotal/AbuseIPDB lookups.

    Without keys this plugin reports `disabled`; it never creates a network call.
    Only file hashes, domains and IP indicators are sent; raw alert payloads stay local.
    """

    name = "reputation"

    def __init__(self, enabled: bool = True) -> None:
        super().__init__()
        self.vt_key = os.getenv("VT_API_KEY")
        self.abuse_key = os.getenv("ABUSEIPDB_API_KEY")
        self.enabled = enabled and bool(self.vt_key or self.abuse_key)

    def cache_key(self, alert: Alert) -> str:
        return f"{alert.src_ip}:{alert.dst_ip}:{alert.domain}:{alert.file_hash}"

    async def enrich(self, alert: Alert) -> dict[str, Any]:
        results: dict[str, Any] = {}
        async with httpx.AsyncClient(timeout=10) as client:
            if self.vt_key:
                if alert.file_hash:
                    results["file_hash"] = await self._virustotal(client, "files", alert.file_hash)
                # External destination IP/domain only; internal alert payload stays local.
                if alert.dst_ip:
                    results["dst_ip"] = await self._virustotal(client, "ip_addresses", alert.dst_ip)
                if alert.domain:
                    results["domain"] = await self._virustotal(client, "domains", alert.domain)
            if self.abuse_key and alert.src_ip:
                results["src_ip_abuseipdb"] = await self._abuseipdb(client, alert.src_ip)
        return results

    async def _virustotal(
        self, client: httpx.AsyncClient, category: str, value: str
    ) -> dict[str, Any]:
        response = await client.get(
            f"https://www.virustotal.com/api/v3/{category}/{value}",
            headers={"x-apikey": self.vt_key or ""},
        )
        response.raise_for_status()
        attributes = response.json().get("data", {}).get("attributes", {})
        return {
            "provider": "VirusTotal",
            "last_analysis_stats": attributes.get("last_analysis_stats", {}),
            "reputation": attributes.get("reputation"),
        }

    async def _abuseipdb(self, client: httpx.AsyncClient, address: str) -> dict[str, Any]:
        response = await client.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": self.abuse_key or "", "Accept": "application/json"},
            params={"ipAddress": address, "maxAgeInDays": 90},
        )
        response.raise_for_status()
        data = response.json().get("data", {})
        return {
            "provider": "AbuseIPDB",
            "abuse_confidence_score": data.get("abuseConfidenceScore"),
            "total_reports": data.get("totalReports"),
            "is_tor": data.get("isTor"),
            "country_code": data.get("countryCode"),
        }
