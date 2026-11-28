#!/usr/bin/env python3
"""Evaluate exact verdict/severity agreement without external services."""
from __future__ import annotations

import argparse
import asyncio
import json
import tempfile
from pathlib import Path
from typing import Any

from soc_alert_analyst.config.settings import load_settings
from soc_alert_analyst.pipeline import Pipeline

ROOT = Path(__file__).resolve().parents[1]


async def evaluate(
    directory: Path, database: str | None = None, provider: str = "mock", model: str | None = None
) -> dict[str, Any]:
    settings = load_settings(ROOT / "config/config.yaml")
    settings.llm.provider = provider
    if model:
        settings.llm.model = model
    settings.enrichment.reputation_enabled = False
    with tempfile.TemporaryDirectory(prefix="soc-eval-") as temporary:
        settings.database.url = database or f"sqlite:///{Path(temporary) / 'eval.db'}"
        settings.audit_file = str(Path(temporary) / "audit.jsonl")
        results = []
        async with Pipeline(settings) as pipeline:
            for path in sorted(directory.glob("*.json")):
                raw = json.loads(path.read_text(encoding="utf-8"))
                expected = raw.pop("_expected", None)
                if not expected:
                    raise ValueError(f"{path}: добавьте _expected.verdict и _expected.severity")
                stored, _ = await pipeline.ingest(raw, source="eval")
                report = await pipeline.analyze(stored)
                actual = {
                    "verdict": report.analysis.verdict.value,
                    "severity": report.analysis.severity.value,
                }
                results.append(
                    {
                        "file": path.name,
                        "category": expected.get("category", "unknown"),
                        "expected": expected,
                        "actual": actual,
                        "verdict_match": actual["verdict"] == expected["verdict"],
                        "severity_match": actual["severity"] == expected["severity"],
                        "human_confirmation": report.analysis.requires_human_confirmation,
                    }
                )
    count = len(results)
    if not count:
        raise ValueError(f"В {directory} нет JSON-файлов")
    return {
        "provider": (
            "offline deterministic mock (не оценка реальной LLM)"
            if provider == "mock"
            else f"{provider}/{settings.llm.model}"
        ),
        "total": count,
        "verdict_accuracy": sum(item["verdict_match"] for item in results) / count,
        "severity_accuracy": sum(item["severity_match"] for item in results) / count,
        "exact_accuracy": sum(item["verdict_match"] and item["severity_match"] for item in results)
        / count,
        "results": results,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Оценка SOC Alert Analyst на размеченном наборе")
    parser.add_argument("--input", type=Path, default=ROOT / "evals")
    parser.add_argument("--database", help="Необязательный постоянный SQLAlchemy URL")
    parser.add_argument(
        "--fail-below", type=float, default=0, help="Порог exact accuracy от 0 до 1"
    )
    parser.add_argument(
        "--provider",
        choices=["mock", "ollama", "openai", "anthropic"],
        default="mock",
        help="Провайдер; mock по умолчанию работает без сети",
    )
    parser.add_argument("--model", help="Переопределить имя модели из конфигурации")
    args = parser.parse_args()
    score = asyncio.run(evaluate(args.input, args.database, args.provider, args.model))
    print(json.dumps(score, ensure_ascii=False, indent=2))
    if score["exact_accuracy"] < args.fail_below:
        raise SystemExit(1)
