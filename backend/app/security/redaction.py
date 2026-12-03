"""Masking and minimization of query results before they leave the backend.

Applied to every row sent to an LLM provider, and (by default) to rows shown
in the UI. Field names matching sensitive patterns are masked entirely;
values are scanned for credentials, tokens and personal identifiers.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from app.config import DataProtectionSettings

MASK = "[REDACTED]"


def _luhn_ok(digits: str) -> bool:
    total, parity = 0, len(digits) % 2
    for i, ch in enumerate(digits):
        d = int(ch)
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


_VALUE_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}")),
    ("bearer", re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")),
    (
        "secret_kv",
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)"
            r"(\"?\s*[=:]\s*\"?)([^\s\"'&,;]+)"
        ),
    ),
    ("aws_key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("phone_id", re.compile(r"(?<!\d)(?:\+62|62|0)8\d{7,11}(?!\d)")),
]
_NIK = re.compile(r"(?<!\d)\d{16}(?!\d)")
_CARD = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


@dataclass
class RedactionStats:
    fields_masked: int = 0
    values_masked: int = 0
    rows_dropped: int = 0
    values_truncated: int = 0
    rules: dict[str, int] = field(default_factory=dict)

    def as_dict(self) -> dict[str, int]:
        return {
            "fields_masked": self.fields_masked,
            "values_masked": self.values_masked,
            "rows_dropped": self.rows_dropped,
            "values_truncated": self.values_truncated,
        }


class Redactor:
    def __init__(self, settings: DataProtectionSettings) -> None:
        self._s = settings
        self._field_patterns = [re.compile(p, re.IGNORECASE) for p in settings.sensitive_field_patterns]

    def is_sensitive_field(self, name: str) -> bool:
        return any(p.search(name) for p in self._field_patterns)

    def redact_text(self, text: str, stats: RedactionStats | None = None) -> str:
        stats = stats if stats is not None else RedactionStats()
        out = text
        for rule, pattern in _VALUE_RULES:
            if rule == "secret_kv":
                out, n = pattern.subn(lambda m: f"{m.group(1)}{m.group(2)}{MASK}", out)
            else:
                out, n = pattern.subn(MASK, out)
            if n:
                stats.values_masked += n
                stats.rules[rule] = stats.rules.get(rule, 0) + n

        def _card(m: re.Match[str]) -> str:
            digits = re.sub(r"\D", "", m.group(0))
            if 13 <= len(digits) <= 19 and _luhn_ok(digits):
                stats.values_masked += 1
                stats.rules["card"] = stats.rules.get("card", 0) + 1
                return MASK
            return m.group(0)

        out = _CARD.sub(_card, out)
        out, n = _NIK.subn(MASK, out)  # 16-digit national ID (NIK)
        if n:
            stats.values_masked += n
            stats.rules["nik"] = stats.rules.get("nik", 0) + n
        if self._s.mask_ipv4:
            out, n = _IPV4.subn(MASK, out)
            stats.values_masked += n
        return out

    def _redact_value(self, value: Any, stats: RedactionStats, max_chars: int | None) -> Any:
        if isinstance(value, bool) or value is None:
            return value
        if isinstance(value, int):
            # Long integers may be card numbers or national IDs stored numerically.
            if abs(value) >= 10**12:
                masked = self.redact_text(str(value), stats)
                return value if masked == str(value) else MASK
            return value
        if isinstance(value, float):
            return value
        if isinstance(value, (dict, list)):
            import json

            value = json.dumps(value, ensure_ascii=False, default=str)
        text = self.redact_text(str(value), stats)
        if max_chars is not None and len(text) > max_chars:
            stats.values_truncated += 1
            text = text[:max_chars] + "…[truncated]"
        return text

    def redact_rows(
        self,
        rows: list[dict[str, Any]],
        max_rows: int | None = None,
        max_chars: int | None = None,
    ) -> tuple[list[dict[str, Any]], RedactionStats]:
        stats = RedactionStats()
        kept = rows if max_rows is None else rows[:max_rows]
        stats.rows_dropped = len(rows) - len(kept)
        out: list[dict[str, Any]] = []
        for row in kept:
            new: dict[str, Any] = {}
            for key, value in row.items():
                if self.is_sensitive_field(key) and value not in (None, ""):
                    new[key] = MASK
                    stats.fields_masked += 1
                else:
                    new[key] = self._redact_value(value, stats, max_chars)
            out.append(new)
        return out, stats
