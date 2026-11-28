from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from soc_alert_analyst.security import mask_sensitive

SENSITIVE_PLACEHOLDER = "[REDACTED]"


class Severity(StrEnum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    informational = "informational"


class Verdict(StrEnum):
    true_positive = "true_positive"
    likely_true_positive = "likely_true_positive"
    undetermined = "undetermined"
    likely_false_positive = "likely_false_positive"
    false_positive = "false_positive"


class Confidence(StrEnum):
    high = "high"
    medium = "medium"
    low = "low"


class Evidence(BaseModel):
    fact: str = Field(max_length=4000)
    source: str = Field(max_length=1000)


class MitreTechnique(BaseModel):
    id: str = Field(pattern=r"^T\d{4}(?:\.\d{3})?$", max_length=100)
    name: str = Field(max_length=500)


class Recommendation(BaseModel):
    action: str = Field(max_length=4000)
    owner: str = Field(max_length=500)
    urgency: str = Field(max_length=100)


class Hypothesis(BaseModel):
    name: str = Field(max_length=1000)
    supporting: list[str] = Field(default_factory=list, max_length=50)
    refuting: list[str] = Field(default_factory=list, max_length=50)


class Alert(BaseModel):
    """Canonical alert schema used by all sources and enrichers."""

    model_config = ConfigDict(extra="forbid")

    id: str
    timestamp: datetime
    rule_name: str
    rule_id: str
    source: str
    severity_raw: str | int
    asset: str | None = None
    user: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    domain: str | None = None
    process: str | None = None
    file_hash: str | None = None
    raw_payload: dict[str, Any]
    mitre_techniques: list[MitreTechnique] = Field(default_factory=list)
    fingerprint: str = ""

    @field_validator("timestamp")
    @classmethod
    def ensure_timezone(cls, value: datetime) -> datetime:
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)

    def calculate_fingerprint(self) -> str:
        key_data = {
            "source": self.source,
            "external_id": self.id,
            "timestamp": self.timestamp.isoformat(),
            "rule_id": self.rule_id,
            "asset": self.asset,
            "user": self.user,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "process": self.process,
            "file_hash": self.file_hash,
        }
        serialized = json.dumps(key_data, sort_keys=True, ensure_ascii=False, default=str)
        return hashlib.sha256(serialized.encode()).hexdigest()

    def sanitized_dict(self) -> dict[str, Any]:
        return mask_sensitive(self.model_dump(mode="json", exclude={"fingerprint"}))


class EnrichmentItem(BaseModel):
    name: str
    status: Literal["success", "disabled", "error", "timeout", "empty"]
    data: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None
    duration_ms: float = 0
    cached: bool = False
    attempts: int = 0


class EnrichmentResult(BaseModel):
    items: list[EnrichmentItem] = Field(default_factory=list)
    data_gaps: list[str] = Field(default_factory=list)
    suspicious_input_indicators: list[str] = Field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {item.name: item.model_dump(mode="json") for item in self.items}


class AnalysisResult(BaseModel):
    """Strict response contract returned by an LLM."""

    model_config = ConfigDict(extra="forbid")

    summary: str = Field(max_length=4000)
    verdict: Verdict
    confidence: Confidence
    confidence_reason: str = Field(max_length=4000)
    severity: Severity
    evidence_for_attack: list[Evidence] = Field(default_factory=list, max_length=100)
    evidence_against: list[Evidence] = Field(default_factory=list, max_length=100)
    mitre_techniques: list[MitreTechnique] = Field(default_factory=list, max_length=100)
    data_gaps: list[str] = Field(default_factory=list, max_length=100)
    recommendations: list[Recommendation] = Field(default_factory=list, max_length=100)
    requires_human_confirmation: bool
    hypotheses: list[Hypothesis] = Field(default_factory=list, max_length=50)


class AnalysisStatus(StrEnum):
    pending = "pending"
    processing = "processing"
    completed = "completed"
    failed = "failed"


class Report(BaseModel):
    id: int | None = None
    alert_id: int
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    alert: Alert
    enrichment: EnrichmentResult = Field(default_factory=EnrichmentResult)
    analysis: AnalysisResult
    status: AnalysisStatus = AnalysisStatus.completed
    llm_provider: str
    llm_model: str
    prompt_version: str
    llm_error: str | None = None
    deterministic_flags: list[str] = Field(default_factory=list)


class StoredAlert(BaseModel):
    id: int
    fingerprint: str
    status: AnalysisStatus
    alert: Alert
    created_at: datetime
    updated_at: datetime
    error: str | None = None


def safe_fallback_analysis(reason: str) -> AnalysisResult:
    reason = re.sub(r"[\r\n]+", " ", reason)[:1000]
    return AnalysisResult(
        summary="Автоматический анализ не завершён; требуется ручная проверка алерта.",
        verdict=Verdict.undetermined,
        confidence=Confidence.low,
        confidence_reason="Модель не вернула корректный результат после всех попыток.",
        severity=Severity.high,
        evidence_for_attack=[],
        evidence_against=[],
        mitre_techniques=[],
        data_gaps=[f"Ответ LLM недоступен или невалиден: {reason}"],
        recommendations=[
            Recommendation(
                action="Проверить алерт вручную по исходным данным и контексту SIEM.",
                owner="SOC analyst",
                urgency="high",
            )
        ],
        requires_human_confirmation=True,
        hypotheses=[],
    )


def redact_free_text(value: str) -> str:
    return mask_sensitive(value) if isinstance(value, str) else str(value)


__all__ = [name for name in globals() if not name.startswith("_")]
