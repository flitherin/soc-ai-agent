#!/usr/bin/env python3
"""Run a completely offline demo: python3 scripts/demo.py"""
from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path

from soc_alert_analyst.config.settings import load_settings
from soc_alert_analyst.logging_config import configure_logging
from soc_alert_analyst.pipeline import Pipeline, process_pending
from soc_alert_analyst.reporting.render import report_to_markdown
from soc_alert_analyst.security import mask_sensitive

ROOT = Path(__file__).resolve().parents[1]


async def main(input_path: Path, output_dir: Path, database: str) -> None:
    settings = load_settings(ROOT / "config/config.yaml")
    settings.llm.provider = "mock"
    settings.llm.model = "offline-demo"
    settings.database.url = database
    settings.enrichment.reputation_enabled = False
    settings.audit_file = str(output_dir / "audit.jsonl")
    configure_logging(settings.log_level)
    output_dir.mkdir(parents=True, exist_ok=True)
    async with Pipeline(settings) as pipeline:
        alerts = await pipeline.ingest_file(input_path)
        # process_pending performs analysis; always export all requested alerts below.
        await process_pending(pipeline, settings.queue.workers)
        # Export every requested alert, including reports reused after an earlier run.
        reports = [
            report for item in alerts if (report := await pipeline.repository.get_report(item.id))
        ]
        for stored_report in reports:
            # Also protect exports when reusing a DB created by an older version.
            report = stored_report.model_copy(deep=True)
            report.alert.raw_payload = mask_sensitive(report.alert.raw_payload)
            report.analysis = report.analysis.model_validate(
                mask_sensitive(report.analysis.model_dump(mode="json"))
            )
            report.llm_error = mask_sensitive(report.llm_error)
            (output_dir / f"report-{report.alert_id}.json").write_text(
                report.model_dump_json(indent=2), encoding="utf-8"
            )
            (output_dir / f"report-{report.alert_id}.md").write_text(
                report_to_markdown(report), encoding="utf-8"
            )
        print(
            json.dumps(
                [
                    {
                        "alert_id": report.alert_id,
                        "external_id": report.alert.id,
                        "verdict": report.analysis.verdict.value,
                        "severity": report.analysis.severity.value,
                        "human_confirmation": report.analysis.requires_human_confirmation,
                        "report": str(output_dir / f"report-{report.alert_id}.md"),
                    }
                    for report in reports
                ],
                ensure_ascii=False,
                indent=2,
            )
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SOC Alert Analyst offline demo")
    parser.add_argument("--input", type=Path, default=ROOT / "examples/alerts.json")
    parser.add_argument("--output", type=Path, default=ROOT / "examples/reports")
    parser.add_argument("--database", default="sqlite:///./data/demo.db")
    args = parser.parse_args()
    asyncio.run(main(args.input, args.output, args.database))
