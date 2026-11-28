"""YAML configuration with environment-variable overrides.

Secrets are intentionally not configuration fields: API and LLM keys are read
from environment variables by their respective provider at runtime.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from soc_alert_analyst.exceptions import ConfigurationError


class DatabaseSettings(BaseModel):
    url: str = "sqlite:///./data/soc_analyst.db"


class LLMSettings(BaseModel):
    provider: Literal["mock", "ollama", "openai", "anthropic"] = "mock"
    model: str = "llama3.1:8b"
    endpoint: str | None = None
    timeout_seconds: float = Field(default=60, gt=0)
    max_tokens_per_alert: int = Field(default=8192, ge=256)
    daily_request_limit: int = Field(default=1000, ge=1)
    temperature: float = Field(default=0, ge=0, le=2)


class EnrichmentSettings(BaseModel):
    enabled: bool = True
    asset_inventory: str = "./config/assets.yaml"
    user_inventory: str = "./config/users.yaml"
    history_days: int = Field(default=30, ge=1)
    timeout_seconds: float = Field(default=5, gt=0)
    retries: int = Field(default=1, ge=0, le=5)
    cache_ttl_seconds: int = Field(default=300, ge=0)
    reputation_enabled: bool = True
    related_logs_enabled: bool = False


class QueueSettings(BaseModel):
    workers: int = Field(default=2, ge=1, le=64)
    max_size: int = Field(default=1000, ge=1)


class APISettings(BaseModel):
    host: str = "0.0.0.0"
    port: int = Field(default=8000, ge=1, le=65535)
    max_request_bytes: int = Field(default=1_048_576, ge=1024)
    rate_limit: str = "60/minute"


class KnownActivity(BaseModel):
    name: str
    src_ips: list[str] = Field(default_factory=list)
    rule_ids: list[str] = Field(default_factory=list)
    processes: list[str] = Field(default_factory=list)
    description: str = ""


class MaintenanceWindow(BaseModel):
    name: str
    start_hour: int = Field(ge=0, le=23)
    end_hour: int = Field(ge=0, le=24)
    assets: list[str] = Field(default_factory=list)


class AppSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    database: DatabaseSettings = Field(default_factory=DatabaseSettings)
    llm: LLMSettings = Field(default_factory=LLMSettings)
    enrichment: EnrichmentSettings = Field(default_factory=EnrichmentSettings)
    queue: QueueSettings = Field(default_factory=QueueSettings)
    api: APISettings = Field(default_factory=APISettings)
    critical_assets: list[str] = Field(default_factory=list)
    vpn_networks: list[str] = Field(default_factory=list)
    known_activities: list[KnownActivity] = Field(default_factory=list)
    maintenance_windows: list[MaintenanceWindow] = Field(default_factory=list)
    log_level: str = "INFO"
    audit_file: str = "./data/audit.jsonl"
    prompt_file: str = "./prompts/analyzer_system.md"
    siem_poll_seconds: int = Field(default=300, ge=0)


def _environment_overrides(prefix: str = "SOC_") -> dict[str, Any]:
    """Map SOC_DATABASE__URL etc. onto nested YAML keys."""
    result: dict[str, Any] = {}
    for key, value in os.environ.items():
        if not key.startswith(prefix) or key in {
            "SOC_CONFIG",
            "SOC_API_TOKEN",
            "SOC_API_PASSWORD",
            "SOC_API_USERNAME",
            "SOC_LLM_API_KEY",
        }:
            continue
        path = key[len(prefix) :].lower().split("__")
        if any(not part for part in path):
            continue
        cursor = result
        for part in path[:-1]:
            cursor = cursor.setdefault(part, {})
        cursor[path[-1]] = value
    return result


def _merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def load_settings(config_path: str | Path | None = None) -> AppSettings:
    path = Path(config_path or os.getenv("SOC_CONFIG", "./config/config.yaml"))
    data: dict[str, Any] = {}
    if path.exists():
        try:
            loaded = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError) as exc:
            raise ConfigurationError(f"Не удалось прочитать конфигурацию {path}: {exc}") from exc
        if not isinstance(loaded, dict):
            raise ConfigurationError("Корень YAML-конфигурации должен быть объектом")
        data = loaded
    try:
        return AppSettings.model_validate(_merge(data, _environment_overrides()))
    except ValueError as exc:
        raise ConfigurationError(f"Некорректная конфигурация: {exc}") from exc
