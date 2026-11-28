from __future__ import annotations

import asyncio
import json
from pathlib import Path

import typer

from soc_alert_analyst import __version__
from soc_alert_analyst.config.settings import load_settings
from soc_alert_analyst.logging_config import configure_logging
from soc_alert_analyst.pipeline import Pipeline, process_pending
from soc_alert_analyst.reporting.render import report_to_markdown

app = typer.Typer(
    help="SOC Alert Analyst — read-only обогащение и анализ алертов.",
    no_args_is_help=True,
    pretty_exceptions_show_locals=False,
)


def _pipeline(config: Path | None) -> Pipeline:
    settings = load_settings(config)
    configure_logging(settings.log_level)
    return Pipeline(settings)


@app.command()
def ingest(
    path: Path = typer.Argument(
        ..., exists=True, dir_okay=False, help="JSON-объект или массив алертов"
    ),
    config: Path | None = typer.Option(None, "--config", "-c", help="YAML-конфигурация"),
) -> None:
    """Загрузить алерты из JSON без запуска LLM."""

    async def run() -> None:
        async with _pipeline(config) as pipeline:
            alerts = await pipeline.ingest_file(path)
            typer.echo(
                json.dumps(
                    [item.model_dump(mode="json") for item in alerts], ensure_ascii=False, indent=2
                )
            )

    asyncio.run(run())


@app.command()
def analyze(
    path: Path | None = typer.Option(None, "--input", "-i", help="Загрузить JSON перед анализом"),
    output: Path | None = typer.Option(
        None, "--output", "-o", help="Каталог JSON/Markdown-отчётов"
    ),
    workers: int | None = typer.Option(None, min=1, max=64, help="Параллельных анализов"),
    config: Path | None = typer.Option(None, "--config", "-c"),
) -> None:
    """Проанализировать новые алерты из файла и/или ожидающие в БД."""

    async def run() -> None:
        async with _pipeline(config) as pipeline:
            if path:
                await pipeline.ingest_file(path)
            reports = await process_pending(pipeline, workers or pipeline.settings.queue.workers)
            if output:
                output.mkdir(parents=True, exist_ok=True)
                for report in reports:
                    (output / f"report-{report.alert_id}.json").write_text(
                        report.model_dump_json(indent=2), encoding="utf-8"
                    )
                    (output / f"report-{report.alert_id}.md").write_text(
                        report_to_markdown(report), encoding="utf-8"
                    )
            typer.echo(
                json.dumps(
                    [item.model_dump(mode="json") for item in reports], ensure_ascii=False, indent=2
                )
            )

    asyncio.run(run())


@app.command("list")
def list_alerts(
    limit: int = typer.Option(100, min=1, max=1000),
    config: Path | None = typer.Option(None, "--config", "-c"),
) -> None:
    """Показать последние алерты."""

    async def run() -> None:
        async with _pipeline(config) as pipeline:
            alerts = await pipeline.repository.list_alerts(limit)
            typer.echo(
                json.dumps(
                    [item.model_dump(mode="json") for item in alerts], ensure_ascii=False, indent=2
                )
            )

    asyncio.run(run())


@app.command()
def report(
    alert_id: int = typer.Argument(..., help="Внутренний числовой ID алерта"),
    format: str = typer.Option("json", "--format", "-f", help="json или markdown"),
    output: Path | None = typer.Option(None, "--output", "-o", help="Сохранить в файл"),
    config: Path | None = typer.Option(None, "--config", "-c"),
) -> None:
    """Получить сохранённый отчёт."""

    async def run() -> None:
        async with _pipeline(config) as pipeline:
            result = await pipeline.repository.get_report(alert_id)
            if not result:
                raise typer.BadParameter(f"Отчёт для алерта {alert_id} не найден")
            content = (
                result.model_dump_json(indent=2) if format == "json" else report_to_markdown(result)
            )
            if output:
                output.write_text(content, encoding="utf-8")
            typer.echo(content)

    asyncio.run(run())


@app.command()
def serve(
    host: str | None = typer.Option(None),
    port: int | None = typer.Option(None, min=1, max=65535),
    config: Path | None = typer.Option(None, "--config", "-c"),
) -> None:
    """Запустить REST API и веб-интерфейс."""
    import os

    import uvicorn

    if config:
        os.environ["SOC_CONFIG"] = str(config)
    selected = load_settings(config)
    uvicorn.run(
        "soc_alert_analyst.main:app", host=host or selected.api.host, port=port or selected.api.port
    )


@app.command()
def version() -> None:
    typer.echo(__version__)
