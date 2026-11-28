from __future__ import annotations

import json
from typing import Any

from soc_alert_analyst.schemas import Report


def report_to_markdown(report: Report) -> str:
    analysis = report.analysis
    alert = report.alert

    def cell(value: Any) -> str:
        return str(value if value is not None else "—").replace("|", "\\|").replace("\n", " ")

    lines = [
        f"# SOC Alert Analyst: {alert.rule_name}",
        "",
        f"- **ID отчёта:** {report.id or '—'}",
        f"- **ID алерта:** `{cell(alert.id)}`",
        f"- **Время:** {alert.timestamp.isoformat()}",
        f"- **Актив / пользователь:** {cell(alert.asset)} / {cell(alert.user)}",
        f"- **Источник:** {cell(alert.source)}",
        f"- **Вердикт:** **{analysis.verdict.value}**",
        f"- **Серьёзность:** **{analysis.severity.value}**",
        f"- **Уверенность:** {analysis.confidence.value} — {analysis.confidence_reason}",
        f"- **Нужно подтверждение человека:** {'да' if analysis.requires_human_confirmation else 'нет'}",
        "",
        "## Резюме",
        analysis.summary,
        "",
        "## Доказательства атаки",
    ]
    lines.extend(
        [f"- {item.fact} *(источник: {item.source})*" for item in analysis.evidence_for_attack]
        or ["- Не указаны"]
    )
    lines.extend(["", "## Доказательства против"])
    lines.extend(
        [f"- {item.fact} *(источник: {item.source})*" for item in analysis.evidence_against]
        or ["- Не указаны"]
    )
    lines.extend(["", "## MITRE ATT&CK"])
    lines.extend(
        [f"- `{item.id}` — {item.name}" for item in analysis.mitre_techniques] or ["- Не указаны"]
    )
    lines.extend(["", "## Гипотезы"])
    for hypothesis in analysis.hypotheses:
        lines.append(f"### {hypothesis.name}")
        lines.extend([f"- Поддерживает: {item}" for item in hypothesis.supporting])
        lines.extend([f"- Опровергает: {item}" for item in hypothesis.refuting])
    if not analysis.hypotheses:
        lines.append("- Не указаны")
    lines.extend(["", "## Пробелы в данных"])
    lines.extend([f"- {gap}" for gap in analysis.data_gaps] or ["- Не выявлены"])
    lines.extend(["", "## Рекомендации"])
    lines.extend(
        [f"- **[{item.urgency}] {item.owner}:** {item.action}" for item in analysis.recommendations]
        or ["- Не указаны"]
    )
    lines.extend(
        [
            "",
            "## Обогащение",
            "| Плагин | Статус | Время, мс | Кэш | Ошибка |",
            "|---|---|---:|---|---|",
        ]
    )
    for item in report.enrichment.items:
        lines.append(
            f"| {cell(item.name)} | {item.status} | {item.duration_ms:.1f} | "
            f"{'да' if item.cached else 'нет'} | {cell(item.error)} |"
        )
    lines.extend(
        [
            "",
            "## Служебная информация",
            f"- LLM: `{report.llm_provider}/{report.llm_model}`",
            f"- Версия промпта: `{report.prompt_version}`",
            f"- Детерминированные правила: {', '.join(report.deterministic_flags) or 'не сработали'}",
            f"- Ошибка LLM: {report.llm_error or 'нет'}",
            "",
            "> Инструмент только помогает аналитику и не выполняет действий в защищаемых системах.",
            "",
            "## Нормализованный алерт",
            "```json",
            json.dumps(alert.sanitized_dict(), ensure_ascii=False, indent=2),
            "```",
            "",
        ]
    )
    return "\n".join(lines)
