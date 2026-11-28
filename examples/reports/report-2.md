# SOC Alert Analyst: Approved vulnerability scan detected

- **ID отчёта:** 2
- **ID алерта:** `demo-scanner-002`
- **Время:** 2026-11-26T11:00:00+00:00
- **Актив / пользователь:** web01 / scanner-service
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
| asset | success | 0.1 | нет | — |
| user | success | 0.0 | нет | — |
| history | success | 23.4 | нет | — |
| known_activity | success | 0.3 | нет | — |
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
  "id": "demo-scanner-002",
  "timestamp": "2026-11-26T11:00:00Z",
  "rule_name": "Approved vulnerability scan detected",
  "rule_id": "2502",
  "source": "json",
  "severity_raw": 6,
  "asset": "web01",
  "user": "scanner-service",
  "src_ip": "10.10.5.20",
  "dst_ip": null,
  "domain": null,
  "process": null,
  "file_hash": null,
  "raw_payload": {
    "id": "demo-scanner-002",
    "timestamp": "2026-11-26T11:00:00Z",
    "rule_name": "Approved vulnerability scan detected",
    "rule_id": "2502",
    "severity": 6,
    "asset": "web01",
    "user": "scanner-service",
    "src_ip": "10.10.5.20",
    "raw_payload_note": "approved scan",
    "mitre_techniques": []
  },
  "mitre_techniques": []
}
```
