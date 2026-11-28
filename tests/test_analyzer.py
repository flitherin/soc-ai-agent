from __future__ import annotations

import json

import pytest

from soc_alert_analyst.analyzer.analyzer import (
    AlertAnalyzer,
    apply_deterministic_rules,
    extract_json,
)
from soc_alert_analyst.analyzer.providers import LLMResponse
from soc_alert_analyst.exceptions import LLMError
from soc_alert_analyst.schemas import (
    AnalysisResult,
    Confidence,
    EnrichmentResult,
    Evidence,
    Severity,
    Verdict,
)


def valid_analysis(**overrides):
    data = AnalysisResult(
        summary="summary",
        verdict=Verdict.likely_false_positive,
        confidence=Confidence.medium,
        confidence_reason="reason",
        severity=Severity.low,
        evidence_for_attack=[],
        evidence_against=[Evidence(fact="known activity", source="enrichment.known_activity")],
        mitre_techniques=[],
        data_gaps=[],
        recommendations=[],
        requires_human_confirmation=False,
        hypotheses=[],
    )
    return data.model_copy(update=overrides)


def test_extract_json_from_markdown():
    assert extract_json('```json\n{"verdict": "undetermined"}\n```')["verdict"] == "undetermined"
    assert extract_json('text {"verdict": "undetermined"} trailing')["verdict"] == "undetermined"
    with pytest.raises(LLMError):
        extract_json("not json")


def test_critical_asset_escalation(alert, settings):
    alert.asset = "dc01"
    result, flags = apply_deterministic_rules(valid_analysis(), alert, EnrichmentResult(), settings)
    assert result.severity == Severity.high
    assert result.verdict == Verdict.undetermined
    assert result.requires_human_confirmation is True
    assert "critical_asset: severity>=high, human confirmation required" in flags


def test_low_confidence_high_severity(alert, settings):
    result, flags = apply_deterministic_rules(
        valid_analysis(confidence=Confidence.low, severity=Severity.high),
        alert,
        EnrichmentResult(),
        settings,
    )
    assert result.requires_human_confirmation is True
    assert any("low_confidence" in flag for flag in flags)


def test_contradictory_evidence(alert, settings):
    analysis = valid_analysis(
        evidence_for_attack=[Evidence(fact="malicious command", source="alert")],
    )
    result, flags = apply_deterministic_rules(analysis, alert, EnrichmentResult(), settings)
    assert result.verdict == Verdict.undetermined
    assert result.requires_human_confirmation is True
    assert any("contradictory" in flag for flag in flags)


class InvalidProvider:
    def __init__(self):
        self.calls = 0

    async def complete(self, system, user, max_tokens):
        self.calls += 1
        return LLMResponse('{"summary": "invalid"}', 100, 10)


class RetryProvider:
    def __init__(self):
        self.calls = 0

    async def complete(self, system, user, max_tokens):
        self.calls += 1
        if self.calls == 1:
            return LLMResponse("bad json", 10, 10)
        return LLMResponse(valid_analysis().model_dump_json(), 10, 10)


@pytest.mark.asyncio
async def test_invalid_response_retries_then_safe_fallback(alert, settings):
    provider = InvalidProvider()
    analyzer = AlertAnalyzer(provider, settings)
    result, flags, error = await analyzer.analyze(alert)
    assert provider.calls == 3
    assert result.verdict == Verdict.undetermined
    assert result.requires_human_confirmation is True
    assert "llm_safe_fallback" in flags
    assert error


@pytest.mark.asyncio
async def test_valid_retry(alert, settings):
    provider = RetryProvider()
    result, flags, error = await AlertAnalyzer(provider, settings).analyze(alert)
    assert provider.calls == 2
    assert result.verdict == Verdict.likely_false_positive
    assert error is None


@pytest.mark.asyncio
async def test_daily_budget(alert, settings, pipeline):
    settings.llm.daily_request_limit = 1
    analyzer = AlertAnalyzer(RetryProvider(), settings, repository=pipeline.repository)
    result, flags, error = await analyzer.analyze(alert)
    assert "llm_safe_fallback" in flags
    assert "Достигнут" in error


@pytest.mark.asyncio
async def test_invalid_llm_attempts_are_audited(alert, settings, tmp_path):
    from soc_alert_analyst.audit.audit import AuditLogger

    audit = AuditLogger(tmp_path / "failed-llm-audit.jsonl")
    analyzer = AlertAnalyzer(InvalidProvider(), settings, audit=audit)
    result, _, _ = await analyzer.analyze(alert, alert_db_id=42)
    entries = [
        json.loads(line) for line in (tmp_path / "failed-llm-audit.jsonl").read_text().splitlines()
    ]
    exchanges = [entry for entry in entries if entry["event"] == "llm_exchange"]
    assert len(exchanges) == 3
    assert all(entry["alert_db_id"] == 42 for entry in exchanges)
    assert all(entry["error"] for entry in exchanges)
    assert result.requires_human_confirmation is True
