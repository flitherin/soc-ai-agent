# SOC Alert Analyst: Successful backup completed

- **ID отчёта:** 5
- **ID алерта:** `demo-backup-005`
- **Время:** 2026-11-26T02:00:00+00:00
- **Актив / пользователь:** web01 / svc-backup
- **Источник:** json
- **Вердикт:** **likely_false_positive**
- **Серьёзность:** **informational**
- **Уверенность:** medium — Детерминированная демо-оценка; для реального расследования используйте LLM и ручной анализ.
- **Нужно подтверждение человека:** да

## Резюме
Активность соответствует известному легитимному сценарию; нужна проверка контекста.

## Доказательства атаки
- Не указаны

## Доказательства против
- Событие сопоставлено с разрешённой активностью. *(источник: enrichment.known_activity)*

## MITRE ATT&CK
- Не указаны

## Гипотезы
### Требуется проверка альтернативных объяснений
- Опровергает: Событие сопоставлено с разрешённой активностью.

## Пробелы в данных
- Обогатитель reputation: disabled
- Обогатитель reputation недоступен (disabled): Плагин отключён или необходимый ключ не настроен

## Рекомендации
- **[medium] SOC analyst:** Сопоставить наблюдения с исходными событиями и подтвердить вердикт аналитиком.

## Обогащение
| Плагин | Статус | Время, мс | Кэш | Ошибка |
|---|---|---:|---|---|
| asset | success | 0.0 | да | — |
| user | success | 0.1 | нет | — |
| history | success | 17.9 | нет | — |
| known_activity | success | 0.2 | нет | — |
| reputation | disabled | 0.0 | нет | Плагин отключён или необходимый ключ не настроен |

## Служебная информация
- LLM: `mock/offline-demo`
- Версия промпта: `1.0.0`
- Детерминированные правила: не сработали
- Ошибка LLM: нет

> Инструмент только помогает аналитику и не выполняет действий в защищаемых системах.

## Нормализованный алерт
```json
{
  "id": "demo-backup-005",
  "timestamp": "2026-11-26T02:00:00Z",
  "rule_name": "Successful backup completed",
  "rule_id": "7000",
  "source": "json",
  "severity_raw": "informational",
  "asset": "web01",
  "user": "svc-backup",
  "src_ip": null,
  "dst_ip": null,
  "domain": null,
  "process": "/usr/bin/backup-agent",
  "file_hash": null,
  "raw_payload": {
    "id": "demo-backup-005",
    "timestamp": "2026-11-26T02:00:00Z",
    "rule_name": "Successful backup completed",
    "rule_id": "7000",
    "severity": "informational",
    "asset": "web01",
    "user": "svc-backup",
    "process": "/usr/bin/backup-agent",
    "message": "successful backup",
    "mitre_techniques": []
  },
  "mitre_techniques": []
}
```
