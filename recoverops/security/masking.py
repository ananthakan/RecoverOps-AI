"""Secret masking utilities for redacting credentials from telemetry and reports."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class MaskResult:
    """Masked text along with redaction count and matched pattern categories."""

    text: str
    masked_count: int
    categories: tuple[str, ...]


# Ordered from most specific (multi-line blocks, structured URLs, known token prefixes)
# to generic key=value / JSON key:value pairs.
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.IGNORECASE,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        "connection_string_password",
        re.compile(r"([a-zA-Z][a-zA-Z0-9+.\-]*://[^:/\s@]+):([^@\s/]+)@"),
        r"\1:[REDACTED_PASSWORD]@",
    ),
    (
        "bearer_token",
        re.compile(r"\b(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
        r"\1[REDACTED_TOKEN]",
    ),
    (
        "basic_auth",
        re.compile(r"\b(Basic\s+)[A-Za-z0-9+/=]{8,}", re.IGNORECASE),
        r"\1[REDACTED_CREDENTIALS]",
    ),
    (
        "aws_access_key",
        re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
        "[REDACTED_AWS_KEY]",
    ),
    (
        "openai_or_anthropic_key",
        re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"),
        "[REDACTED_API_KEY]",
    ),
    (
        "google_api_key",
        re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}\b"),
        "[REDACTED_API_KEY]",
    ),
    (
        "github_token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
        "[REDACTED_TOKEN]",
    ),
    (
        "slack_token",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
        "[REDACTED_TOKEN]",
    ),
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b"),
        "[REDACTED_JWT]",
    ),
    (
        "kv_secret",
        re.compile(
            r"""(?i)\b(password|passwd|pwd|api[_\-]?key|apikey|secret|client[_\-]?secret|access[_\-]?token|refresh[_\-]?token|auth[_\-]?token|private[_\-]?key|db[_\-]?pass(?:word)?|token)\b(["']?\s*[:=]\s*)(["']?)([^"'\s,;}\]]+)\3"""
        ),
        r"\1\2\3[REDACTED_SECRET]\3",
    ),
)

_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:password|passwd|pwd|api[_\-]?key|apikey|client[_\-]?secret|secret|access[_\-]?token|refresh[_\-]?token|auth[_\-]?token|token|authorization|private[_\-]?key|credential|db[_\-]?pass)"
)
_SAFE_META_KEY_RE = re.compile(r"(?i)(?:secrets?_masked(?:_count|_on_rescan)?|token_count)")


class SecretMasker:
    """Redacts passwords, API keys, tokens, private keys, and connection secrets."""

    def mask_text(self, text: str) -> MaskResult:
        """Return text with all detected secret patterns replaced by redaction placeholders."""
        if not text:
            return MaskResult(text=text, masked_count=0, categories=())

        result = text
        total = 0
        matched_categories: list[str] = []
        for category, pattern, replacement in _SECRET_PATTERNS:
            # Skip re-masking placeholders already inserted by earlier patterns
            def _sub(match: re.Match[str], cat: str = category, repl: str = replacement) -> str:
                nonlocal total
                matched_text = match.group(0)
                if "[REDACTED_" in matched_text:
                    return matched_text
                total += 1
                if cat not in matched_categories:
                    matched_categories.append(cat)
                return match.expand(repl)

            result = pattern.sub(_sub, result)

        return MaskResult(text=result, masked_count=total, categories=tuple(matched_categories))

    def mask_mapping(self, data: dict[str, Any]) -> tuple[dict[str, Any], int]:
        """Recursively mask sensitive keys and secret-bearing values inside a dictionary."""
        masked: dict[str, Any] = {}
        count = 0
        for key, value in data.items():
            key_str = str(key)
            if not _SAFE_META_KEY_RE.fullmatch(key_str) and _SENSITIVE_KEY_RE.search(key_str):
                if isinstance(value, str) and value.startswith("[REDACTED_"):
                    masked[key] = value
                else:
                    masked[key] = "[REDACTED_SECRET]"
                    count += 1
            else:
                new_val, sub_count = self.mask_any(value)
                masked[key] = new_val
                count += sub_count
        return masked, count

    def mask_any(self, value: Any) -> tuple[Any, int]:
        """Recursively mask secrets in strings, dicts, lists, and tuples."""
        if isinstance(value, str):
            res = self.mask_text(value)
            return res.text, res.masked_count
        if isinstance(value, dict):
            return self.mask_mapping(value)
        if isinstance(value, list):
            items = []
            count = 0
            for item in value:
                m_item, c = self.mask_any(item)
                items.append(m_item)
                count += c
            return items, count
        if isinstance(value, tuple):
            items = []
            count = 0
            for item in value:
                m_item, c = self.mask_any(item)
                items.append(m_item)
                count += c
            return tuple(items), count
        return value, 0
