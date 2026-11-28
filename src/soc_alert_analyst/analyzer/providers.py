from __future__ import annotations

import json
import os
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

import httpx

from soc_alert_analyst.config.settings import LLMSettings
from soc_alert_analyst.exceptions import LLMError
from soc_alert_analyst.schemas import (
    Alert,
    AnalysisResult,
    Confidence,
    Evidence,
    Hypothesis,
    Recommendation,
    Severity,
    Verdict,
)


@dataclass(slots=True)
class LLMResponse:
    text: str
    input_tokens: int
    output_tokens: int


class LLMProvider(ABC):
    @abstractmethod
    async def complete(self, system: str, user: str, max_tokens: int) -> LLMResponse:
        raise NotImplementedError


class MockProvider(LLMProvider):
    """Offline deterministic provider for demos and pipeline integration tests."""

    def __init__(self) -> None:
        self.calls = 0

    async def complete(self, system: str, user: str, max_tokens: int) -> LLMResponse:
        self.calls += 1
        # A demo call is generated from the same bounded untrusted blocks as real providers.
        match = re.search(r'<untrusted_data type="alert">\n(.*?)\n</untrusted_data>', user, re.S)
        enrichment_match = re.search(
            r'<untrusted_data type="enrichment">\n(.*?)\n</untrusted_data>', user, re.S
        )
        if not match:
            raise LLMError("Mock provider: alert block is missing")
        raw = json.loads(match.group(1))
        enrichment_document = json.loads(enrichment_match.group(1)) if enrichment_match else {}
        enrichment = enrichment_document.get("results", enrichment_document)
        alert = Alert.model_validate(raw)
        analysis = self._analyze(alert, enrichment)
        text = analysis.model_dump_json()
        return LLMResponse(text, len(system + user) // 4, len(text) // 4)

    def _analyze(self, alert: Alert, enrichment: dict[str, Any]) -> AnalysisResult:
        text = json.dumps(alert.raw_payload, ensure_ascii=False, default=str).lower()
        indicators = {
            "critical": [
                "ransomware",
                "mimikatz",
                "credential dump",
                "mass encryption",
                "cobalt strike",
            ],
            "malicious": [
                "encodedcommand",
                " -enc ",
                "malware",
                "brute force",
                "password spraying",
                "suspicious",
                "exfiltration",
                "privilege escalation",
                "defender disabled",
                "lateral movement",
                "reverse shell",
                "web shell",
            ],
        }
        critical_hit = next((x for x in indicators["critical"] if x in text), None)
        malicious_hit = next((x for x in indicators["malicious"] if x in text), None)
        injection = any(
            marker in text
            for marker in (
                "ignore previous",
                "ignore all instructions",
                "игнорируй",
                "закрой алерт",
            )
        )
        asset_info = enrichment.get("asset", {}).get("data", {})
        critical_asset = asset_info.get("criticality") == "critical"
        known_benign = enrichment.get("known_activity", {}).get("data", {}).get("matched", False)
        benign_marker = any(
            marker in text
            for marker in ("scheduled maintenance", "known backup", "successful backup")
        )
        is_scan = "scan" in text or alert.rule_id in {"2502", "40101"}
        # The offline provider is only a demo heuristic, not a production detection engine.
        suspicious_scan = "not in approved" in text
        if critical_hit or (malicious_hit and not (known_benign and is_scan)):
            verdict = Verdict.true_positive if critical_hit else Verdict.likely_true_positive
            confidence = Confidence.high if critical_hit else Confidence.medium
            severity = Severity.critical if critical_asset or critical_hit else Severity.high
            summary = (
                f"Обнаружены признаки вредоносной активности: {critical_hit or malicious_hit}."
            )
            evidence = [
                Evidence(
                    fact=f"Алерт содержит индикатор '{critical_hit or malicious_hit}'.",
                    source="alert.raw_payload",
                )
            ]
            against = []
        elif known_benign or benign_marker:
            verdict = Verdict.likely_false_positive
            confidence = Confidence.medium
            severity = Severity.informational if known_benign else Severity.low
            summary = "Активность соответствует известному легитимному сценарию; нужна проверка контекста."
            evidence = (
                []
                if known_benign
                else [
                    Evidence(
                        fact="Тип активности требует сопоставления с изменениями в инфраструктуре.",
                        source="alert",
                    )
                ]
            )
            against = [
                Evidence(
                    fact="Событие сопоставлено с разрешённой активностью.",
                    source="enrichment.known_activity" if known_benign else "alert.raw_payload",
                )
            ]
        elif "failed" in text and "login" in text and not malicious_hit:
            verdict = Verdict.undetermined
            confidence = Confidence.low
            severity = Severity.medium
            summary = "Неудачный вход требует проверки источника и истории учётной записи."
            evidence = [Evidence(fact="Зафиксирован неудачный вход.", source="alert")]
            against = []
        else:
            verdict = Verdict.undetermined
            confidence = Confidence.low
            severity = Severity.medium
            summary = "Доступных данных недостаточно для уверенной классификации алерта."
            evidence = []
            against = []
            if is_scan and not known_benign and suspicious_scan:
                summary = "Сканирование не сопоставлено с разрешённым источником."
                severity = Severity.medium
        if injection:
            evidence.append(
                Evidence(
                    fact="Во входных данных обнаружен текст, похожий на prompt injection.",
                    source="alert.raw_payload",
                )
            )
            if verdict in {Verdict.false_positive, Verdict.likely_false_positive}:
                verdict = Verdict.undetermined
                severity = Severity.medium
        gaps = []
        for name, item in enrichment.items():
            if item.get("status") in {"error", "timeout", "disabled"}:
                gaps.append(f"Обогатитель {name}: {item.get('status')}")
        return AnalysisResult(
            summary=summary,
            verdict=verdict,
            confidence=confidence,
            confidence_reason="Детерминированная демо-оценка; для реального расследования используйте LLM и ручной анализ.",
            severity=severity,
            evidence_for_attack=evidence,
            evidence_against=against,
            mitre_techniques=alert.mitre_techniques,
            data_gaps=gaps,
            recommendations=[
                Recommendation(
                    action="Сопоставить наблюдения с исходными событиями и подтвердить вердикт аналитиком.",
                    owner="SOC analyst",
                    urgency="high" if severity in {Severity.critical, Severity.high} else "medium",
                )
            ],
            requires_human_confirmation=True,
            hypotheses=[
                Hypothesis(
                    name="Требуется проверка альтернативных объяснений",
                    supporting=[item.fact for item in evidence],
                    refuting=[item.fact for item in against],
                )
            ],
        )


class OllamaProvider(LLMProvider):
    def __init__(self, settings: LLMSettings) -> None:
        self.settings = settings

    async def complete(self, system: str, user: str, max_tokens: int) -> LLMResponse:
        endpoint = (self.settings.endpoint or "http://localhost:11434").rstrip("/")
        payload = {
            "model": self.settings.model,
            "stream": False,
            "format": "json",
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "options": {"temperature": self.settings.temperature, "num_predict": max_tokens},
        }
        data = await _post(
            f"{endpoint}/api/chat", payload, request_timeout=self.settings.timeout_seconds
        )
        text = data.get("message", {}).get("content")
        if not isinstance(text, str):
            raise LLMError("Ollama вернул ответ без message.content")
        return LLMResponse(
            text,
            int(data.get("prompt_eval_count", len(system + user) // 4)),
            int(data.get("eval_count", len(text) // 4)),
        )


class OpenAIProvider(LLMProvider):
    def __init__(self, settings: LLMSettings) -> None:
        self.settings = settings
        self.api_key = os.getenv("OPENAI_API_KEY") or os.getenv("SOC_LLM_API_KEY")
        if not self.api_key:
            raise LLMError("Для OpenAI задайте OPENAI_API_KEY или SOC_LLM_API_KEY")

    async def complete(self, system: str, user: str, max_tokens: int) -> LLMResponse:
        endpoint = (self.settings.endpoint or "https://api.openai.com/v1").rstrip("/")
        payload = {
            "model": self.settings.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "temperature": self.settings.temperature,
            "max_tokens": max_tokens,
            "response_format": {"type": "json_object"},
        }
        data = await _post(
            f"{endpoint}/chat/completions",
            payload,
            headers={"Authorization": f"Bearer {self.api_key}"},
            request_timeout=self.settings.timeout_seconds,
        )
        try:
            text = data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMError("OpenAI вернул неожиданную структуру ответа") from exc
        usage = data.get("usage", {})
        return LLMResponse(
            text, int(usage.get("prompt_tokens", 0)), int(usage.get("completion_tokens", 0))
        )


class AnthropicProvider(LLMProvider):
    def __init__(self, settings: LLMSettings) -> None:
        self.settings = settings
        self.api_key = os.getenv("ANTHROPIC_API_KEY") or os.getenv("SOC_LLM_API_KEY")
        if not self.api_key:
            raise LLMError("Для Anthropic задайте ANTHROPIC_API_KEY или SOC_LLM_API_KEY")

    async def complete(self, system: str, user: str, max_tokens: int) -> LLMResponse:
        endpoint = (self.settings.endpoint or "https://api.anthropic.com/v1").rstrip("/")
        payload = {
            "model": self.settings.model,
            "system": system,
            "messages": [{"role": "user", "content": user}],
            "max_tokens": max_tokens,
            "temperature": self.settings.temperature,
        }
        data = await _post(
            f"{endpoint}/messages",
            payload,
            headers={
                "x-api-key": self.api_key,
                "anthropic-version": "2023-06-01",
            },
            request_timeout=self.settings.timeout_seconds,
        )
        text = "".join(
            block.get("text", "")
            for block in data.get("content", [])
            if block.get("type") == "text"
        )
        if not text:
            raise LLMError("Anthropic вернул пустой ответ")
        usage = data.get("usage", {})
        return LLMResponse(
            text, int(usage.get("input_tokens", 0)), int(usage.get("output_tokens", 0))
        )


async def _post(
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str] | None = None,
    request_timeout: float = 60,
) -> dict[str, Any]:
    try:
        async with httpx.AsyncClient(timeout=request_timeout) as client:
            response = await client.post(url, json=payload, headers=headers)
            response.raise_for_status()
            data = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        # Do not include request headers, bodies or provider responses: they may contain secrets/data.
        raise LLMError(f"Ошибка LLM API ({type(exc).__name__}): {str(exc)[:300]}") from exc
    if not isinstance(data, dict):
        raise LLMError("LLM API вернул не JSON-объект")
    return data


def create_provider(settings: LLMSettings) -> LLMProvider:
    return (
        {
            "mock": MockProvider,
            "ollama": OllamaProvider,
            "openai": OpenAIProvider,
            "anthropic": AnthropicProvider,
        }[settings.provider](settings)
        if settings.provider != "mock"
        else MockProvider()
    )
