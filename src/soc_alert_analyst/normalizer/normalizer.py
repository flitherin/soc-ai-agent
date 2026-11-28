"""Canonicalization of common JSON/Wazuh/Elastic/Splunk alert shapes."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pydantic import ValidationError as PydanticValidationError

from soc_alert_analyst.exceptions import ValidationError
from soc_alert_analyst.schemas import Alert, MitreTechnique


def _first(data: dict[str, Any], paths: list[str], default: Any = None) -> Any:
    for path in paths:
        value: Any = data
        for part in path.split("."):
            if not isinstance(value, dict) or part not in value:
                break
            value = value[part]
        else:
            if value is not None and value != "":
                return value
    return default


def _string(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, (dict, list)):
        return None
    return str(value)


def _timestamp(value: Any) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=UTC)
    if isinstance(value, str):
        text = value.strip()
        if text.isdigit():
            return datetime.fromtimestamp(int(text), tz=UTC)
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValidationError(f"Некорректный timestamp: {value}") from exc
        return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed
    raise ValidationError("timestamp должен быть ISO-строкой или Unix timestamp")


def _mitre(data: dict[str, Any], raw: Any) -> list[MitreTechnique]:
    if raw is None:
        raw = _first(data, ["mitre_techniques", "mitre", "rule.mitre", "threat.technique"], [])
    items = raw if isinstance(raw, list) else [raw]
    result: list[MitreTechnique] = []
    for item in items:
        if isinstance(item, str):
            technique_id, _, name = item.partition(":")
            technique_id = technique_id.strip()
            if technique_id.upper().startswith("T") and technique_id[1:].split(".")[0].isdigit():
                result.append(
                    MitreTechnique(id=technique_id.upper(), name=name.strip() or technique_id)
                )
        elif isinstance(item, dict):
            technique_id = _string(_first(item, ["id", "technique_id", "external_id"]))
            if technique_id:
                name = _string(_first(item, ["name", "technique_name"])) or technique_id
                try:
                    result.append(MitreTechnique(id=technique_id.upper(), name=name))
                except PydanticValidationError:
                    continue
    return result


class AlertNormalizer:
    """Normalize source JSON without discarding its original payload."""

    def normalize(self, raw: dict[str, Any], source: str | None = None) -> Alert:
        if not isinstance(raw, dict):
            raise ValidationError("Алерт должен быть JSON-объектом")
        # Elastic may return a search hit and Splunk may wrap the actual event.
        if isinstance(raw.get("_source"), dict):
            raw = {**raw["_source"], "_original_hit_id": raw.get("_id")}
        elif isinstance(raw.get("result"), dict) and not _first(raw, ["rule", "rule_name"]):
            raw = {**raw["result"], "source": raw.get("source", raw.get("sourcetype"))}

        external_id = _string(
            _first(raw, ["id", "alert_id", "_id", "_original_hit_id", "event.id", "sid"])
        )
        rule_id = _string(
            _first(raw, ["rule_id", "rule.id", "ruleId", "signature_id", "event.code"])
        )
        rule_name = _string(
            _first(
                raw, ["rule_name", "rule.description", "rule.name", "title", "signature", "name"]
            )
        )
        source_name = source or _string(
            _first(raw, ["source_type", "alert_source", "integration", "data_stream.dataset"])
        )
        # Wazuh has a location field; plain JSON commonly uses source as SIEM name.
        if (
            not source_name
            and isinstance(raw.get("source"), str)
            and raw["source"]
            in {
                "wazuh",
                "elastic",
                "splunk",
                "json",
            }
        ):
            source_name = raw["source"]
        if not source_name:
            source_name = "json"
        if not external_id:
            raise ValidationError("Отсутствует обязательное поле id (или alert_id/_id)")
        if not rule_id:
            raise ValidationError("Отсутствует обязательное поле rule_id (или rule.id)")
        if not rule_name:
            raise ValidationError("Отсутствует обязательное поле rule_name (или rule.description)")

        severity = _first(
            raw,
            [
                "severity_raw",
                "severity",
                "rule.level",
                "rule.severity",
                "priority",
                "event.severity",
            ],
            "unknown",
        )
        timestamp = _timestamp(
            _first(raw, ["timestamp", "@timestamp", "time", "_time", "event.created"])
        )
        try:
            alert = Alert(
                id=external_id,
                timestamp=timestamp,
                rule_name=rule_name,
                rule_id=rule_id,
                source=source_name,
                severity_raw=severity,
                asset=_string(
                    _first(raw, ["asset", "hostname", "agent.name", "host.name", "dest", "host"])
                ),
                user=_string(
                    _first(
                        raw,
                        [
                            "username",
                            "user.name",
                            "user.id",
                            "data.srcuser",
                            "account",
                            "user",
                        ],
                    )
                ),
                src_ip=_string(
                    _first(raw, ["src_ip", "source.ip", "src", "client.ip", "data.srcip"])
                ),
                dst_ip=_string(
                    _first(raw, ["dst_ip", "destination.ip", "dest_ip", "dst", "data.dstip"])
                ),
                domain=_string(
                    _first(
                        raw,
                        [
                            "domain",
                            "domain_name",
                            "dns.question.name",
                            "destination.domain",
                            "url.domain",
                            "data.domain",
                        ],
                    )
                ),
                process=_string(
                    _first(raw, ["process", "process.name", "process.executable", "Image"])
                ),
                file_hash=_string(
                    _first(
                        raw,
                        ["file_hash", "hash", "file.hash.sha256", "process.hash.sha256", "sha256"],
                    )
                ),
                raw_payload=raw,
                mitre_techniques=_mitre(raw, raw.get("mitre_techniques")),
            )
        except PydanticValidationError as exc:
            raise ValidationError(f"Некорректная схема алерта: {exc}") from exc
        alert.fingerprint = alert.calculate_fingerprint()
        return alert
