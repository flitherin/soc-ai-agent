# SOC Alert Analyst

Сервис read-only triage для SOC: принимает алерты, нормализует их, обогащает контекстом, передаёт ограниченные и маскированные данные LLM и сохраняет структурированный отчёт с доказательствами и рекомендациями. **Инструмент не изолирует хосты, не блокирует учётные записи и ничего не изменяет во внешних системах.** Окончательное решение принимает аналитик.

## Демо за 3 команды (Python 3.11+)

```bash
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/python scripts/demo.py
```

Отчёты появятся в `examples/reports/report-{ID}.json` и `.md`; демонстрационный аудит — в `examples/reports/audit.jsonl`. Демо работает **без SIEM, LLM-ключей и внешних вызовов**, использует детерминированный `mock`, SQLite `data/demo.db`. Повторный запуск дедуплицирует алерты. Если нужно начать заново, остановите сервис и удалите только созданную демо-БД `data/demo.db`.

Готовые примеры входных данных — `examples/alerts.json`; примеры сгенерированных отчётов — `examples/reports/report-3.json` и `.md`.

## Быстрый запуск сервиса

```bash
export SOC_API_TOKEN='replace-with-a-long-random-token'
soc-analyst serve
# В другом терминале:
curl -H "Authorization: Bearer $SOC_API_TOKEN" -H 'Content-Type: application/json' \
  --data @examples/alerts.json http://127.0.0.1:8000/alerts
```

- Веб-интерфейс: `http://127.0.0.1:8000/`; OpenAPI: `/docs`; health: `/health`.
- Для браузера используйте Basic Auth: `SOC_API_USERNAME` (по умолчанию `soc`) и `SOC_API_PASSWORD`. Bearer также поддерживается. Без секрета доступ к алертам/отчётам закрыт; `/docs`, OpenAPI и `/health` не содержат данных расследований.
- `GET /reports/{alert_db_id}?format=json|markdown`, скачивание: `/reports/{alert_db_id}/export.json|md`.
- Запрос может быть одиночным объектом, массивом либо `{"alerts": [...]}` (не более 1000 за запрос). Внутренний `alert_id` возвращается в ответе `202 Accepted`.
- Для production размещайте сервис за HTTPS reverse proxy: Bearer и Basic без TLS не защищены при передаче.

### Docker Compose

```bash
cp .env.example .env
# Задайте SOC_API_TOKEN в .env, остальные секреты оставьте пустыми для mock.
docker compose up --build
```

Контейнер запускается от непривилегированного пользователя; SQLite сохраняется в volume `soc-data`. Порт опубликован только на `127.0.0.1`. В этой среде Docker CLI недоступен, поэтому образ не собирался здесь; приложение, тесты и упаковка Python проверены непосредственно.

## CLI

```bash
soc-analyst ingest examples/alerts.json
soc-analyst analyze -i examples/alerts.json -o examples/reports --workers 2
soc-analyst list --limit 20
soc-analyst report 1 --format markdown -o examples/reports/report-1.md
soc-analyst serve --host 127.0.0.1 --port 8000
```

`analyze` без `--input` обрабатывает ожидающие записи в БД. Повторный запуск не повторяет готовый анализ. Для всех команд доступен `--config PATH`.

## Конфигурация

Основной файл с комментариями: `config/config.yaml`; инвентари: `config/assets.yaml`, `config/users.yaml`. CSV с теми же полями поддерживается: колонка `asset` или `user` содержит ключ записи.

Приоритет: переменные окружения → YAML → значения по умолчанию. Путь: `SOC_CONFIG=./config/config.yaml`. Вложенные поля задаются двойным подчёркиванием:

```bash
export SOC_DATABASE__URL='sqlite:///./data/soc_analyst.db'
export SOC_LLM__PROVIDER='ollama'
export SOC_LLM__MODEL='llama3.1:8b'
export SOC_LLM__ENDPOINT='http://localhost:11434'
```

| Группа | Назначение |
|---|---|
| `database.url` | SQLite по умолчанию. PostgreSQL: установить `.[postgresql]`, URL `postgresql://...` |
| `llm.provider` | `mock`, `ollama`, `openai`, `anthropic` |
| `llm.max_tokens_per_alert` | Совокупный консервативный лимит с учётом запроса и ретраев |
| `llm.daily_request_limit` | Число LLM-вызовов за UTC-сутки |
| `llm.timeout_seconds` | Общий таймаут каждой попытки LLM |
| `queue.workers`, `max_size` | Параллельность и ограниченная очередь |
| `api.max_request_bytes`, `rate_limit` | Лимит тела и SlowAPI (в памяти процесса) |
| `enrichment.*` | Таймаут, ретраи, TTL-кэш, история, файлы инвентаря |
| `critical_assets`, `known_activities`, `vpn_networks`, `maintenance_windows` | Доверенный контекст и правила эскалации |
| `siem_poll_seconds` | Период опроса Wazuh; `0` — отключён |

Секреты читаются **только из окружения** (Docker/secret manager может подставлять их туда): `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, общий `SOC_LLM_API_KEY`, `VT_API_KEY`, `ABUSEIPDB_API_KEY`, `WAZUH_*`. `.env` не загружается автоматически приложением — Compose либо shell должны экспортировать значения. Не храните заполненный `.env` в системе контроля версий.

### LLM

- **Ollama (локально):** `provider: ollama`, `endpoint: http://localhost:11434`, `model: llama3.1:8b`.
- **OpenAI:** `provider: openai`, например `model: gpt-4o-mini`, `OPENAI_API_KEY`.
- **Anthropic:** `provider: anthropic`, например `model: claude-sonnet-4-5`, `ANTHROPIC_API_KEY`.
- **Mock:** только демонстрация/тестирование, не реальный ИИ и не детектор угроз.

Версия системного промпта и правила анализа — `prompts/analyzer_system.md`. Каждый ответ проверяется Pydantic: ровно 2 повтора после первой ошибки (3 попытки всего), затем безопасный отчёт `undetermined`, `severity=high`, `requires_human_confirmation=true`. Ответ модели никогда не исполняется.

### Wazuh

Адаптер использует read-only поиск Wazuh Indexer (`/{index}/_search`), без запросов на изменение состояния. Задайте:

```bash
export WAZUH_ENDPOINT='https://wazuh-indexer:9200'
export WAZUH_USERNAME='read-only-user'
export WAZUH_PASSWORD='...'
export WAZUH_INDEX='wazuh-alerts-*'
export WAZUH_VERIFY_TLS='true'
export SOC_SIEM_POLL_SECONDS=300
# Для связанных событий ±30 минут:
export SOC_ENRICHMENT__RELATED_LOGS_ENABLED=true
```

Выдайте SIEM-учётной записи минимальные права чтения только нужных индексов. Elastic/Splunk JSON нормализуется при REST/файловой загрузке, но отдельных периодических адаптеров для них в этой версии нет.

### Режим без внешних вызовов

Используйте `llm.provider=mock` (демо) или `ollama` на внутреннем хосте, `enrichment.reputation_enabled=false`, `related_logs_enabled=false`; не задавайте облачные ключи. Обычный mock/Ollama не требует внешних API. Сетевая изоляция контейнера/хоста остаётся обязанностью инфраструктуры.

## Архитектура

```text
JSON / REST / Wazuh AlertSource
             ↓
         normalizer → canonical Alert + SHA-256 fingerprint
             ↓
       bounded async queue / CLI workers
             ↓
   EnrichmentManager (parallel plugins, timeout/retry/TTL cache)
             ↓
  redaction + bounded <untrusted_data> → LLMProvider → Pydantic
             ↓
 deterministic safety rules → Report → SQLite/PostgreSQL
             ↓
             REST + CLI + HTML + JSON/Markdown
```

| Модуль | Ответственность |
|---|---|
| `ingestion` | `AlertSource`, JSON-файлы, Wazuh polling/related logs |
| `normalizer` | Единая схема и идемпотентность по ключевым полям |
| `enrichment` | Инвентари, репутация, история, легитимный контекст, связанные логи |
| `analyzer` | Промпт, 4 провайдера, JSON validation/retries/fallback, бюджеты, safety overrides |
| `reporting` | Хранение отчёта и Markdown; API/CLI/HTML используют общую модель |
| `config` | YAML + ENV; критичные активы и известная активность |
| `audit` | Append-only JSONL: алерт, обогатители, LLM prompt/response, отчёт, версии и ошибки |
| `pipeline` | Композиция модулей и bounded очередь |

Сырые алерты и отчёты в БД маскируются по стандартным ключам секретов перед сохранением; prompt и аудит маскируются отдельно. Исходные внешние ID и время входят в SHA-256 fingerprint, поэтому изменение события с новым ID/временем считается новым алертом.

### Добавить источник

1. Наследовать `ingestion.sources.AlertSource` и реализовать `async fetch()`, возвращающий `dict` через `yield`.
2. При необходимости реализовать `supports_related_logs()` и `related_logs()`.
3. Зарегистрировать экземпляр в фабрике/композиции запуска (`build_siem_source_from_env` или передать `Pipeline(..., siem_source=source)`). Ядро, нормализатор и анализатор менять не требуется; специфичные поля можно добавить только в mapping нормализатора.

### Добавить обогатитель

```python
class GeoIPEnricher(Enricher):
    name = "geoip"
    async def enrich(self, alert: Alert) -> dict:
        return {"src_ip": alert.src_ip, "country": "..."}
```

Добавьте экземпляр в список `build_enrichers()` (либо передайте свой список `EnrichmentManager`). Менеджер автоматически добавит таймауты, ретраи, кэш, аудит и изоляцию ошибок; ядро анализа не меняется. `cache_key()` можно переопределить для контекстно-зависимых данных.

## Тесты и оценка качества

```bash
pytest -q
ruff check src tests scripts
black --check src tests scripts
pytest --cov=soc_alert_analyst --cov-report=term-missing
python3 scripts/evaluate.py --fail-below 0.7
```

Включены тесты нормализации, обогатителей с моками, сбоев/таймаутов, схемы/ретраев LLM, эскалации, полного pipeline, API, идемпотентности и prompt injection (включая русский язык). Для CI минимальный порог ключевой логики: `pytest --cov=soc_alert_analyst --cov-fail-under=80`.

`evals/` содержит 12 синтетических истинных/ложных/спорных кейсов с `_expected.verdict` и `_expected.severity`. Скрипт считает точное совпадение вердикта, серьёзности и обоих полей. **100% на mock-наборе означает лишь воспроизводимость встроенных демонстрационных эвристик, а не качество реальной LLM.** Для реальной оценки замените файлы историческими алертами в поддерживаемом JSON-формате, разметьте `_expected`, задайте `--provider ollama|openai|anthropic --model NAME` и соответствующие ключи/endpoint, затем прогоняйте отдельный защищённый набор. По умолчанию `--provider mock` остаётся офлайн. Не отправляйте реальные секреты/ПДн без разрешения; masker не заменяет политику обезличивания.

## Допущения

- Выбраны Python/FastAPI/SQLAlchemy/SQLite и Wazuh Indexer как первый SIEM; JSON — универсальный источник.
- Демо-LLM — локальный mock; по умолчанию не делается внешних вызовов.
- Отсутствие timestamp допускается и заменяется временем приёма UTC; внешний ID, ID и имя правила обязательны.
- REST предназначен для машинных клиентов, CLI работает с локальной БД, HTML — минимальный read-only интерфейс без формы отправки.
- SQLite подходит для одного экземпляра/демо; PostgreSQL поддерживается URL и драйвером, но миграции/кластерная очередь не включены.
- API закрыт без секрета; `/health` и документация публичны внутри выбранной сети. Нет RBAC и многопользовательских ролей.
- Стандартный маскировщик ориентирован на пароли, токены, ключи и Authorization; доменные секреты требуют дополнительных правил.
- Каждое строковое поле для LLM ограничено 8000 символами, а сериализованный блок — 100 КБ. При превышении большие строки укорачиваются, затем `raw_payload`/другие поля могут быть опущены с явной отметкой `payload size limit reached`; JSON не обрезается посередине. HTTP-тело ограничивается потоково, включая chunked-запросы.

## Ограничения и риски

- LLM может ошибаться, галлюцинировать и пропускать инъекции несмотря на защиту. Нужны человек, исходные логи и независимая проверка; детерминированные правила не доказывают атаку.
- Репутационные сервисы получают индикаторы наружу при включении. Отключайте их для чувствительных сред и учитывайте их условия/лимиты.
- TTL-кэш и rate limit локальны для процесса; SQLite не предназначен для большого кластера. Встроенная очередь не сохраняется в отдельном брокере; при старте API и CLI незавершённые/неудачные задания без отчёта восстанавливаются. Для конкурентно работающих нескольких экземпляров нужны PostgreSQL и внешняя очередь с блокировками.
- Конкурентный лимит дневных LLM-запросов не является распределённой транзакционной квотой. Для жёсткого финансового лимита используйте также лимиты аккаунта провайдера.
- Poll Wazuh использует cursor по времени последнего результата в памяти и страницу до 1000; для масштабного production нужны checkpoint и pagination.
- HTML/CLI не являются полноценной SOC-платформой: нет поиска, комментариев, workflow назначения и SSO. Нет механизмов active response по замыслу.
- В Docker Compose используется локальный volume; резервное копирование, TLS, ротация секретов, retention аудита и защита БД настраиваются эксплуатирующей стороной.
