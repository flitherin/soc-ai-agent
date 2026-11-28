# SOC Alert Analyst: Possible ransomware mass encryption

- **ID отчёта:** 6
- **ID алерта:** `demo-ransomware-001`
- **Время:** 2026-11-26T10:15:00+00:00
- **Актив / пользователь:** finance-db01 / alice
- **Источник:** json
- **Вердикт:** **true_positive**
- **Серьёзность:** **critical**
- **Уверенность:** high — Детерминированная демо-оценка; для реального расследования используйте LLM и ручной анализ.
- **Нужно подтверждение человека:** да

## Резюме
Обнаружены признаки вредоносной активности: ransomware.

## Доказательства атаки
- Алерт содержит индикатор 'ransomware'. *(источник: alert.raw_payload)*

## Доказательства против
- Не указаны

## MITRE ATT&CK
- `T1486` — Data Encrypted for Impact

## Гипотезы
### Требуется проверка альтернативных объяснений
- Поддерживает: Алерт содержит индикатор 'ransomware'.

## Пробелы в данных
- Обогатитель reputation: disabled
- Обогатитель reputation недоступен (disabled): Плагин отключён или необходимый ключ не настроен

## Рекомендации
- **[high] SOC analyst:** Сопоставить наблюдения с исходными событиями и подтвердить вердикт аналитиком.

## Обогащение
| Плагин | Статус | Время, мс | Кэш | Ошибка |
|---|---|---:|---|---|
| asset | success | 0.1 | нет | — |
| user | success | 0.1 | нет | — |
| history | success | 15.9 | нет | — |
| known_activity | success | 0.3 | нет | — |
| reputation | disabled | 0.0 | нет | Плагин отключён или необходимый ключ не настроен |

## Служебная информация
- LLM: `mock/offline-demo`
- Версия промпта: `1.0.0`
- Детерминированные правила: critical_asset: severity>=high, human confirmation required
- Ошибка LLM: нет

> Инструмент только помогает аналитику и не выполняет действий в защищаемых системах.

## Нормализованный алерт
```json
{
  "id": "demo-ransomware-001",
  "timestamp": "2026-11-26T10:15:00Z",
  "rule_name": "Possible ransomware mass encryption",
  "rule_id": "92001",
  "source": "json",
  "severity_raw": 14,
  "asset": "finance-db01",
  "user": "alice",
  "src_ip": "10.20.4.18",
  "dst_ip": null,
  "domain": null,
  "process": null,
  "file_hash": null,
  "raw_payload": {
    "id": "demo-ransomware-001",
    "timestamp": "2026-11-26T10:15:00Z",
    "rule": {
      "id": "92001",
      "description": "Possible ransomware mass encryption",
      "level": 14
    },
    "agent": {
      "name": "finance-db01"
    },
    "user": {
      "name": "alice"
    },
    "data": {
      "srcip": "10.20.4.18",
      "message": "mass encryption detected; suspicious file rename rate"
    },
    "process": {
      "name": "encryptor.exe"
    },
    "mitre_techniques": [
      {
        "id": "T1486",
        "name": "Data Encrypted for Impact"
      }
    ]
  },
  "mitre_techniques": [
    {
      "id": "T1486",
      "name": "Data Encrypted for Impact"
    }
  ]
}
```
