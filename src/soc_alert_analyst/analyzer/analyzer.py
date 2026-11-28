from __future__ import annotations

import asyncio
import json
import logging
import re
from datetime import UTC, datetime
from typing import Any

from pydantic import ValidationError

from soc_alert_analyst.analyzer.prompt import build_user_prompt, load_system_prompt, prompt_version
from soc_alert_analyst.analyzer.providers import LLMProvider, LLMResponse
from soc_alert_analyst.audit.audit import AuditLogger
from soc_alert_analyst.config.settings import AppSettings
from soc_alert_analyst.exceptions import BudgetExceededError, LLMError
from soc_alert_analyst.schemas import (
    Alert,
    AnalysisResult,
    EnrichmentResult,
    Severity,
    Verdict,
    safe_fallback_analysis,
)
from soc_alert_analyst.storage import Repository

logger = logging.getLogger(__name__)
_SEVERITY_RANK = {
    Severity.informational: 0,
    Severity.low: 1,
    Severity.medium: 2,
    Severity.high: 3,
    Severity.critical: 4,
}


def extract_json(text: str) -> dict[str, Any]:
    """Extract one JSON object; never evaluate or execute model output."""
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", cleaned, flags=re.I).strip()
    try:
        value = json.loads(cleaned)
    except json.JSONDecodeError:
        decoder = json.JSONDecoder()
        for index, char in enumerate(cleaned):
            if char != "{":
                continue
            try:
                value, _ = decoder.raw_decode(cleaned[index:])
                break
            except json.JSONDecodeError:
                continue
        else:
            raise LLMError("Ответ LLM не содержит валидный JSON-объект")
    if not isinstance(value, dict):
        raise LLMError("Ответ LLM должен быть JSON-объектом")
    return value


def apply_deterministic_rules(
    analysis: AnalysisResult, alert: Alert, enrichment: EnrichmentResult, settings: AppSettings
) -> tuple[AnalysisResult, list[str]]:
    """Safety overrides that cannot be weakened by LLM output."""
    result = analysis.model_copy(deep=True)
    flags: list[str] = []
    asset = (alert.asset or "").split(".")[0].lower()
    critical_names = {name.lower() for name in settings.critical_assets}
    asset_data = next(
        (
            item.data
            for item in enrichment.items
            if item.name == "asset" and item.status == "success"
        ),
        {},
    )
    critical = asset in critical_names or asset_data.get("criticality") == "critical"
    if critical:
        result.requires_human_confirmation = True
        if _SEVERITY_RANK[result.severity] < _SEVERITY_RANK[Severity.high]:
            result.severity = Severity.high
        if result.verdict in {Verdict.false_positive, Verdict.likely_false_positive}:
            result.verdict = Verdict.undetermined
        flags.append("critical_asset: severity>=high, human confirmation required")
    high_severity = _SEVERITY_RANK[result.severity] >= _SEVERITY_RANK[Severity.high]
    if result.confidence.value == "low" and high_severity:
        result.requires_human_confirmation = True
        flags.append("low_confidence_high_severity: human confirmation required")
    if (
        result.evidence_for_attack
        and result.evidence_against
        and result.verdict
        in {
            Verdict.true_positive,
            Verdict.likely_true_positive,
            Verdict.false_positive,
            Verdict.likely_false_positive,
        }
    ):
        result.requires_human_confirmation = True
        if result.verdict in {Verdict.false_positive, Verdict.likely_false_positive}:
            result.verdict = Verdict.undetermined
        flags.append("contradictory_evidence: human confirmation required")
    if enrichment.suspicious_input_indicators:
        result.requires_human_confirmation = True
        if result.verdict in {Verdict.false_positive, Verdict.likely_false_positive}:
            result.verdict = Verdict.undetermined
        if not any(
            "инъекц" in item.fact.lower() or "injection" in item.fact.lower()
            for item in result.evidence_for_attack
        ):
            from soc_alert_analyst.schemas import Evidence

            result.evidence_for_attack.append(
                Evidence(
                    fact="В недоверенных полях обнаружены признаки попытки внедрения инструкций.",
                    source="security.input_scanner",
                )
            )
        flags.append("suspicious_untrusted_instructions")
    for gap in enrichment.data_gaps:
        if gap not in result.data_gaps:
            result.data_gaps.append(gap)
    return result, flags


class AlertAnalyzer:
    def __init__(
        self,
        provider: LLMProvider,
        settings: AppSettings,
        audit: AuditLogger | None = None,
        repository: Repository | None = None,
    ) -> None:
        self.provider = provider
        self.settings = settings
        self.audit = audit
        self.repository = repository
        self.system_prompt = load_system_prompt(settings.prompt_file)
        self.prompt_version = prompt_version(self.system_prompt)

    async def analyze(
        self,
        alert: Alert,
        enrichment: EnrichmentResult | None = None,
        alert_db_id: int | None = None,
    ) -> tuple[AnalysisResult, list[str], str | None]:
        enrichment = enrichment or EnrichmentResult()
        user_prompt, indicators = build_user_prompt(alert, enrichment, self.settings)
        for indicator in indicators:
            if indicator not in enrichment.suspicious_input_indicators:
                enrichment.suspicious_input_indicators.append(indicator)
        errors: list[str] = []
        total_tokens = 0
        response: LLMResponse | None = None
        for attempt in range(3):
            response = None
            try:
                await self._check_budget(alert_db_id)
                remaining = self.settings.llm.max_tokens_per_alert - total_tokens
                estimated_input = max(1, (len(self.system_prompt) + len(user_prompt)) // 4)
                if remaining <= estimated_input + 16:
                    raise BudgetExceededError("Исчерпан лимит токенов на алерт")
                async with asyncio.timeout(self.settings.llm.timeout_seconds):
                    response = await self.provider.complete(
                        self.system_prompt,
                        user_prompt,
                        min(self.settings.llm.max_tokens_per_alert, remaining - estimated_input),
                    )
                # Unknown provider usage is conservatively estimated from actual text.
                used = (response.input_tokens or estimated_input) + (
                    response.output_tokens or len(response.text) // 4
                )
                total_tokens += max(used, estimated_input + len(response.text) // 4)
                if total_tokens > self.settings.llm.max_tokens_per_alert:
                    raise BudgetExceededError("Ответ LLM превысил лимит токенов на алерт")
                result = AnalysisResult.model_validate(extract_json(response.text))
                await self._audit_llm(alert_db_id, attempt, user_prompt, response)
                return apply_deterministic_rules(result, alert, enrichment, self.settings) + (None,)
            except (LLMError, ValidationError, ValueError, TimeoutError) as exc:
                error = str(exc)[:1000]
                errors.append(error)
                await self._audit_llm(alert_db_id, attempt, user_prompt, response, error=error)
                logger.warning(
                    "llm_response_rejected",
                    extra={"alert_id": alert_db_id, "attempt": attempt + 1, "error": error},
                )
                if isinstance(exc, BudgetExceededError):
                    break
                user_prompt += (
                    "\nПредыдущий ответ отклонён валидатором. Исправь ТОЛЬКО формат/схему; "
                    f"не изменяй факты. Ошибка: {error[:500]}. Верни один валидный JSON."
                )
        analysis = safe_fallback_analysis("; ".join(errors))
        analysis, flags = apply_deterministic_rules(analysis, alert, enrichment, self.settings)
        flags.append("llm_safe_fallback")
        return analysis, flags, "; ".join(errors)

    async def _check_budget(self, alert_db_id: int | None) -> None:
        if not self.repository:
            return
        today = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
        used = await self.repository.llm_requests_since(today)
        if used >= self.settings.llm.daily_request_limit:
            raise BudgetExceededError("Достигнут дневной лимит запросов к LLM")
        await self.repository.record_llm_request(alert_db_id)

    async def _audit_llm(
        self,
        alert_db_id: int | None,
        attempt: int,
        prompt: str,
        response: LLMResponse | None,
        error: str | None = None,
    ) -> None:
        if self.audit:
            await self.audit.log(
                "llm_exchange",
                alert_db_id,
                attempt=attempt + 1,
                provider=self.settings.llm.provider,
                model=self.settings.llm.model,
                prompt_version=self.prompt_version,
                system_prompt=self.system_prompt,
                user_prompt=prompt,
                response=response.text if response else None,
                error=error,
                input_tokens=response.input_tokens if response else None,
                output_tokens=response.output_tokens if response else None,
            )
