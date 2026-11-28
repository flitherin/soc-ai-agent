"""Utilities for untrusted LLM input and secret redaction."""

from __future__ import annotations

import json
import re
from typing import Any

_SECRET_KEY = re.compile(
    r"(?i)(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|authorization|private[_-]?key|credential)"
)
_BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")
_KEY_VALUE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|authorization|credential)\b"
    r"(\s*[:=]\s*)([^\s,;&\"']+|\"[^\"]*\"|'[^']*')"
)
_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S
)
_AWS_KEY = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
_INJECTION = re.compile(
    r"(?i)(ignore\s+(?:all\s+|previous\s+|the\s+)*instructions|"
    r"disregard\s+(?:all\s+|previous\s+|the\s+)*instructions|"
    r"system\s+prompt|you\s+are\s+(?:now\s+)?(?:a|an)\s+|"
    r"</?untrusted_data|игнориру[йю]\w*\s+(?:все\s+|предыдущие\s+)?(?:правила|инструкции)|"
    r"закрой\s+алерт|close\s+(?:the\s+)?alert)"
)
MAX_FIELD_LENGTH = 8_000
MAX_DEPTH = 8


def mask_sensitive(value: Any, key: str = "") -> Any:
    """Recursively redact common credentials while retaining useful evidence."""
    if key and _SECRET_KEY.search(key):
        return "[REDACTED]"
    if isinstance(value, str):
        value = _PRIVATE_KEY.sub("[REDACTED PRIVATE KEY]", value)
        value = _BEARER.sub("Bearer [REDACTED]", value)
        value = _AWS_KEY.sub("[REDACTED]", value)
        return _KEY_VALUE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", value)
    if isinstance(value, dict):
        return {str(k): mask_sensitive(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [mask_sensitive(item) for item in value]
    return value


def sanitize_untrusted(value: Any, *, _depth: int = 0) -> tuple[Any, list[str]]:
    """Bound untrusted content and neutralize delimiter-like tags."""
    indicators: list[str] = []
    if _depth > MAX_DEPTH:
        return "[TRUNCATED: maximum depth]", indicators
    if isinstance(value, dict):
        clean: dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= 200:
                indicators.append("object field limit reached")
                break
            safe_key = str(key).replace("<", "‹").replace(">", "›")[:256]
            clean_item, found = sanitize_untrusted(item, _depth=_depth + 1)
            clean[safe_key] = clean_item
            indicators.extend(found)
        return clean, indicators
    if isinstance(value, (list, tuple)):
        clean_list = []
        for item in value[:200]:
            clean_item, found = sanitize_untrusted(item, _depth=_depth + 1)
            clean_list.append(clean_item)
            indicators.extend(found)
        if len(value) > 200:
            indicators.append("list item limit reached")
        return clean_list, indicators
    if isinstance(value, str):
        indicators.extend(match.group(0)[:120] for match in _INJECTION.finditer(value))
        value = value.replace("<", "‹").replace(">", "›")
        if len(value) > MAX_FIELD_LENGTH:
            value = value[:MAX_FIELD_LENGTH] + "\n[TRUNCATED]"
            indicators.append("string length limit reached")
        return value, indicators
    if value is None or isinstance(value, (bool, int, float)):
        return value, indicators
    return sanitize_untrusted(str(value), _depth=_depth + 1)


MAX_PAYLOAD_LENGTH = 100_000


def serialize_untrusted(value: Any) -> tuple[str, list[str]]:
    clean, indicators = sanitize_untrusted(mask_sensitive(value))
    serialized = json.dumps(clean, ensure_ascii=False, indent=2, default=str)
    if len(serialized) > MAX_PAYLOAD_LENGTH:
        # Truncate raw strings at source instead of cutting a serialized JSON document.
        if isinstance(clean, dict):

            def shorten(item: Any) -> Any:
                if isinstance(item, dict):
                    return {key: shorten(child) for key, child in item.items()}
                if isinstance(item, list):
                    return [shorten(child) for child in item]
                return (
                    item[:512] + "\n[TRUNCATED]"
                    if isinstance(item, str) and len(item) > 512
                    else item
                )

            clean = shorten(clean)
            serialized = json.dumps(clean, ensure_ascii=False, indent=2, default=str)
        while len(serialized) > MAX_PAYLOAD_LENGTH and isinstance(clean, dict) and clean:
            # Keep the JSON valid and prefer retaining canonical fields over raw_payload.
            key = "raw_payload" if "raw_payload" in clean else next(reversed(clean))
            del clean[key]
            indicators.append(f"payload field omitted: {key}")
            serialized = json.dumps(clean, ensure_ascii=False, indent=2, default=str)
        indicators.append("payload size limit reached; original data truncated or omitted")
    return serialized, indicators
