from __future__ import annotations

import ipaddress
from datetime import datetime
from typing import Any

from soc_alert_analyst.config.settings import AppSettings
from soc_alert_analyst.schemas import Alert


class KnownActivityMatcher:
    """Trusted-context comparison used by enrichment, not an LLM instruction."""

    def __init__(self, settings: AppSettings) -> None:
        self.settings = settings

    def match(self, alert: Alert) -> dict[str, Any]:
        matches = []
        for activity in self.settings.known_activities:
            if activity.src_ips and alert.src_ip not in activity.src_ips:
                continue
            if activity.rule_ids and alert.rule_id not in activity.rule_ids:
                continue
            if activity.processes and alert.process not in activity.processes:
                continue
            # An activity without any selectors would match everything and is unsafe.
            if not (activity.src_ips or activity.rule_ids or activity.processes):
                continue
            matches.append(activity.model_dump())
        vpn = False
        if alert.src_ip:
            try:
                address = ipaddress.ip_address(alert.src_ip)
                vpn = any(
                    address in ipaddress.ip_network(net) for net in self.settings.vpn_networks
                )
            except ValueError:
                pass
        maintenance = []
        hour = alert.timestamp.hour
        for window in self.settings.maintenance_windows:
            in_hours = (
                window.start_hour <= hour < window.end_hour
                if window.start_hour < window.end_hour
                else hour >= window.start_hour or hour < window.end_hour
            )
            if in_hours and (not window.assets or alert.asset in window.assets):
                maintenance.append(window.name)
        return {
            "matched": bool(matches),
            "activities": matches,
            "src_ip_in_vpn_range": vpn,
            "maintenance_windows": maintenance,
            "evaluated_at": datetime.now().astimezone().isoformat(),
        }
