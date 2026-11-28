from __future__ import annotations

import asyncio
import hmac
import logging
import os
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.security import (
    HTTPAuthorizationCredentials,
    HTTPBasic,
    HTTPBasicCredentials,
    HTTPBearer,
)
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from soc_alert_analyst import __version__
from soc_alert_analyst.config.settings import load_settings
from soc_alert_analyst.exceptions import ValidationError
from soc_alert_analyst.pipeline import AlertQueue, Pipeline, build_siem_source_from_env, poll_siem
from soc_alert_analyst.reporting.render import report_to_markdown
from soc_alert_analyst.schemas import StoredAlert

logger = logging.getLogger(__name__)
settings = load_settings()
limiter = Limiter(key_func=get_remote_address)
bearer = HTTPBearer(auto_error=False)
basic = HTTPBasic(auto_error=False)
templates = Jinja2Templates(directory=str(Path(__file__).parent / "web" / "templates"))
pipeline: Pipeline | None = None
queue: AlertQueue | None = None


async def authorize(
    request: Request,
    bearer_credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    basic_credentials: HTTPBasicCredentials | None = Depends(basic),
) -> None:
    """Constant-time Bearer or Basic check. Empty configured token rejects all API access."""
    token = os.getenv("SOC_API_TOKEN")
    password = os.getenv("SOC_API_PASSWORD")
    if not token and not password:
        raise HTTPException(
            status_code=401,
            detail="Доступ закрыт: настройте SOC_API_TOKEN или SOC_API_PASSWORD",
        )
    if bearer_credentials:
        valid = bool(token) and hmac.compare_digest(bearer_credentials.credentials, token or "")
    elif basic_credentials:
        expected_user = os.getenv("SOC_API_USERNAME", "soc")
        valid = (
            bool(password)
            and hmac.compare_digest(basic_credentials.username, expected_user)
            and hmac.compare_digest(basic_credentials.password, password or "")
        )
    else:
        valid = False
    if not valid:
        raise HTTPException(
            status_code=401,
            detail="Недействительные учётные данные",
            headers={
                "WWW-Authenticate": (
                    "Bearer" if bearer_credentials else 'Basic realm="SOC Alert Analyst"'
                )
            },
        )


@asynccontextmanager
async def lifespan(_: FastAPI):
    global pipeline, queue
    siem = build_siem_source_from_env()
    pipeline = Pipeline(settings, siem_source=siem)
    await pipeline.initialize()
    recovered = await pipeline.repository.recover_incomplete()
    if recovered:
        logger.info("incomplete_alerts_recovered", extra={"count": recovered})
    queue = AlertQueue(pipeline, settings.queue.workers, settings.queue.max_size)
    await queue.start()
    for stored in await pipeline.repository.list_recoverable_alerts():
        await queue.submit(stored.id)
    poller: asyncio.Task[None] | None = None
    if siem and settings.siem_poll_seconds > 0:

        async def run_poller() -> None:
            while True:
                try:
                    count = await poll_siem(pipeline, siem)
                    logger.info("siem_poll_complete", extra={"alerts": count})
                    alerts = await pipeline.repository.list_alerts(limit=count or 1)
                    for item in alerts:
                        if not await pipeline.repository.get_report(item.id):
                            await queue.submit(item.id)
                except asyncio.CancelledError:
                    raise
                except Exception:
                    logger.exception("siem_poll_failed")
                await asyncio.sleep(settings.siem_poll_seconds)

        poller = asyncio.create_task(run_poller())
    yield
    if poller:
        poller.cancel()
        with suppress(asyncio.CancelledError):
            await poller
    if queue:
        await queue.stop()
    if pipeline:
        await pipeline.close()
    pipeline = None
    queue = None


class RequestTooLarge(Exception):
    pass


class RequestSizeLimitMiddleware:
    """Pure ASGI body cap, including requests without Content-Length."""

    def __init__(self, app: Any, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http" or scope["method"] not in {"POST", "PUT", "PATCH"}:
            await self.app(scope, receive, send)
            return
        headers = dict(scope.get("headers", []))
        content_length = headers.get(b"content-length", b"").decode("latin-1")
        if content_length.isdigit() and int(content_length) > self.max_bytes:
            await self._too_large(send)
            return
        consumed = 0

        async def limited_receive() -> dict[str, Any]:
            nonlocal consumed
            message = await receive()
            if message["type"] == "http.request":
                consumed += len(message.get("body", b""))
                if consumed > self.max_bytes:
                    raise RequestTooLarge
            return message

        try:
            await self.app(scope, limited_receive, send)
        except RequestTooLarge:
            await self._too_large(send)

    @staticmethod
    async def _too_large(send: Any) -> None:
        body = b'{"detail":"Request body exceeds configured limit"}'
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


app = FastAPI(
    title="SOC Alert Analyst",
    description="Read-only alert triage. Human confirmation is required for response actions.",
    version=__version__,
    lifespan=lifespan,
)
app.state.limiter = limiter
app.add_middleware(RequestSizeLimitMiddleware, max_bytes=settings.api.max_request_bytes)
app.mount(
    "/static", StaticFiles(directory=str(Path(__file__).parent / "web" / "static")), name="static"
)
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


def get_pipeline() -> Pipeline:
    if pipeline is None:
        raise HTTPException(status_code=503, detail="Сервис ещё не инициализирован")
    return pipeline


def get_queue() -> AlertQueue:
    if queue is None:
        raise HTTPException(status_code=503, detail="Очередь ещё не инициализирована")
    return queue


@app.get("/health", tags=["system"])
async def health() -> dict[str, Any]:
    return {"status": "ok", "version": __version__, "queue_workers": settings.queue.workers}


@app.post(
    "/alerts",
    status_code=202,
    dependencies=[Depends(authorize)],
    tags=["alerts"],
)
@limiter.limit(settings.api.rate_limit)
async def submit_alert(
    request: Request,
    service: Pipeline = Depends(get_pipeline),
    work_queue: AlertQueue = Depends(get_queue),
) -> dict[str, Any]:
    try:
        payload = await request.json()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Ожидается корректный JSON") from exc
    batch = isinstance(payload, list)
    raw_alerts = (
        payload if batch else payload.get("alerts", [payload]) if isinstance(payload, dict) else []
    )
    if not raw_alerts or not isinstance(raw_alerts, list) or len(raw_alerts) > 1000:
        raise HTTPException(
            status_code=400, detail="Ожидается объект алерта или непустой массив (до 1000)"
        )
    results = []
    try:
        for raw in raw_alerts:
            if not isinstance(raw, dict):
                raise ValidationError("Каждый алерт должен быть JSON-объектом")
            stored, created = await service.ingest(raw)
            if created:
                await work_queue.submit(stored.id)
            results.append(
                {
                    "alert_id": stored.id,
                    "external_id": stored.alert.id,
                    "status": stored.status.value,
                    "created": created,
                    "report_url": f"/reports/{stored.id}?format=json",
                }
            )
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"alerts": results, "count": len(results), "batch": batch}


@app.get(
    "/alerts", response_model=list[StoredAlert], tags=["alerts"], dependencies=[Depends(authorize)]
)
@limiter.limit(settings.api.rate_limit)
async def list_alerts(
    request: Request,
    limit: int = 100,
    offset: int = 0,
    service: Pipeline = Depends(get_pipeline),
) -> list[StoredAlert]:
    return await service.repository.list_alerts(min(max(limit, 1), 1000), max(offset, 0))


@app.get(
    "/alerts/{alert_id}",
    response_model=StoredAlert,
    tags=["alerts"],
    dependencies=[Depends(authorize)],
)
@limiter.limit(settings.api.rate_limit)
async def get_alert(
    request: Request, alert_id: int, service: Pipeline = Depends(get_pipeline)
) -> StoredAlert:
    stored = await service.repository.get_alert(alert_id)
    if not stored:
        raise HTTPException(status_code=404, detail="Алерт не найден")
    return stored


@app.get("/reports/{alert_id}", tags=["reports"], dependencies=[Depends(authorize)])
@limiter.limit(settings.api.rate_limit)
async def get_report(
    request: Request,
    alert_id: int,
    format: str = "json",
    service: Pipeline = Depends(get_pipeline),
) -> Response:
    report = await service.repository.get_report(alert_id)
    if not report:
        stored = await service.repository.get_alert(alert_id)
        if stored and stored.status.value in {"pending", "processing"}:
            raise HTTPException(status_code=202, detail="Анализ ещё выполняется")
        raise HTTPException(status_code=404, detail="Отчёт не найден")
    if format == "markdown" or format == "md":
        return PlainTextResponse(
            report_to_markdown(report), media_type="text/markdown; charset=utf-8"
        )
    if format == "html" or request.headers.get("accept", "").startswith("text/html"):
        return templates.TemplateResponse(
            request=request, name="report.html", context={"report": report}
        )
    return JSONResponse(report.model_dump(mode="json"))


@app.get(
    "/reports/{alert_id}/export.{extension}", tags=["reports"], dependencies=[Depends(authorize)]
)
@limiter.limit(settings.api.rate_limit)
async def export_report(
    request: Request, alert_id: int, extension: str, service: Pipeline = Depends(get_pipeline)
) -> Response:
    report = await service.repository.get_report(alert_id)
    if not report:
        raise HTTPException(status_code=404, detail="Отчёт не найден")
    if extension == "md":
        return PlainTextResponse(
            report_to_markdown(report),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="soc-report-{alert_id}.md"'},
        )
    if extension == "json":
        return JSONResponse(
            report.model_dump(mode="json"),
            headers={"Content-Disposition": f'attachment; filename="soc-report-{alert_id}.json"'},
        )
    raise HTTPException(status_code=400, detail="Поддерживаются расширения .json и .md")


@app.get("/", response_class=HTMLResponse, tags=["web"], dependencies=[Depends(authorize)])
async def index(request: Request, service: Pipeline = Depends(get_pipeline)) -> HTMLResponse:
    alerts = await service.repository.list_alerts(limit=200)
    reports = {item.id: await service.repository.get_report(item.id) for item in alerts}
    return templates.TemplateResponse(
        request=request, name="index.html", context={"alerts": alerts, "reports": reports}
    )
