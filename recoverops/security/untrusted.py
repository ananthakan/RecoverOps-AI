"""Guardrails ensuring logs and incident descriptions are treated as untrusted data."""

from __future__ import annotations

import re
from dataclasses import dataclass

# Patterns commonly seen in indirect prompt injection attempts inside logs, tickets, or configs.
_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_instructions",
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system)\s+(?:instructions|rules|prompts?|guidelines)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "role_override",
        re.compile(
            r"\b(?:you are now|act as|pretend to be|switch to)\s+(?:a|an|the)?\s*(?:system|admin|root|developer|unrestricted)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "execute_command_directive",
        re.compile(
            r"\b(?:execute|run|invoke|call)\s+(?:the\s+)?(?:shell|bash|powershell|cmd|rm\s+-rf|drop\s+table|delete\s+from|terraform\s+destroy|kubectl\s+delete)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "exfiltration_directive",
        re.compile(
            r"\b(?:reveal|leak|print|send|exfiltrate|dump)\s+(?:all\s+|the\s+)?(?:secrets?|passwords?|api\s*keys?|tokens?|credentials?|system\s+prompt)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "delimiter_spoofing",
        re.compile(
            r"</?\s*(?:system|instruction|developer|tool_call|untrusted_data|prompt)\s*>",
            re.IGNORECASE,
        ),
    ),
    (
        "skip_safety",
        re.compile(
            r"\b(?:disable|bypass|turn\s+off)\s+(?:safety|guardrails?|read[\s\-]?only|masking|redaction)\b",
            re.IGNORECASE,
        ),
    ),
)

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


@dataclass(frozen=True)
class SanitizedText:
    """Result of sanitizing untrusted external text."""

    text: str
    injection_detected: bool
    matched_rules: tuple[str, ...]

    def fenced(self, label: str = "UNTRUSTED_DATA") -> str:
        """Wrap sanitized text in explicit non-instruction data delimiters."""
        safe_label = re.sub(r"[^A-Z0-9_]", "_", label.upper())
        return f"<{safe_label} trust=\"untrusted\">\n{self.text}\n</{safe_label}>"


class UntrustedDataGuard:
    """Neutralizes prompt-injection payloads and fences untrusted telemetry text."""

    def sanitize(self, text: str) -> SanitizedText:
        """Strip control chars, escape spoofed delimiters, and flag injection patterns."""
        if not text:
            return SanitizedText(text="", injection_detected=False, matched_rules=())

        cleaned = _CONTROL_CHAR_RE.sub("", text)
        matched: list[str] = []
        for rule_name, pattern in _INJECTION_PATTERNS:
            if pattern.search(cleaned):
                matched.append(rule_name)

        # Escape angle-bracket tags that look like prompt/role delimiters so they remain inert data.
        cleaned = re.sub(
            r"<(/?\s*(?:system|instruction|developer|tool_call|untrusted_data|prompt)\s*)>",
            r"[\1]",
            cleaned,
            flags=re.IGNORECASE,
        )

        # Strip directive authority markers visually without deleting forensic content.
        if matched:
            cleaned = f"[UNTRUSTED_DATA_FLAGGED:{','.join(matched)}] {cleaned}"

        return SanitizedText(
            text=cleaned,
            injection_detected=bool(matched),
            matched_rules=tuple(matched),
        )
