"""Secret detection and masking for tool arguments and outputs."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

# Ordered from most specific to most generic so specific labels win.
_BUILTIN_PATTERNS: tuple[tuple[str, str], ...] = (
    ("PEM_PRIVATE_KEY", r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    ("ANTHROPIC_KEY", r"\bsk-ant-[A-Za-z0-9_\-]{16,}"),
    ("OPENAI_KEY", r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}"),
    ("GITHUB_TOKEN", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"),
    ("GITHUB_PAT", r"\bgithub_pat_[A-Za-z0-9_]{22,}"),
    ("AWS_ACCESS_KEY", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("SLACK_TOKEN", r"\bxox[baprs]-[A-Za-z0-9\-]{10,}"),
    ("GOOGLE_API_KEY", r"\bAIza[0-9A-Za-z_\-]{30,}"),
    ("BEARER_TOKEN", r"(?i)\b(bearer\s+)[A-Za-z0-9._\-]{16,}"),
    (
        "GENERIC_SECRET_ASSIGN",
        r"(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|client[_-]?secret)\s*([=:])\s*['\"]?([^\s'\",;]{6,})['\"]?",
    ),
)


@dataclass(frozen=True)
class RedactionSummary:
    text: str
    count: int
    labels: tuple[str, ...]


class SecretRedactor:
    """Masks likely credentials before tool outputs or logs are exposed."""

    def __init__(self, enabled: bool = True, extra_patterns: list[str] | None = None) -> None:
        self.enabled = enabled
        self._rules: list[tuple[str, re.Pattern[str]]] = [
            (label, re.compile(pattern)) for label, pattern in _BUILTIN_PATTERNS
        ]
        for idx, pat in enumerate(extra_patterns or [], start=1):
            self._rules.append((f"CUSTOM_{idx}", re.compile(pat)))

    def redact_text(self, text: str) -> RedactionSummary:
        if not self.enabled or not text:
            return RedactionSummary(text=text, count=0, labels=())

        total = 0
        matched_labels: list[str] = []
        current = text

        for label, regex in self._rules:
            if label == "BEARER_TOKEN":
                current, hits = regex.subn(rf"\1[REDACTED:{label}]", current)
            elif label == "GENERIC_SECRET_ASSIGN":
                current, hits = regex.subn(rf"\1\2[REDACTED:{label}]", current)
            else:
                current, hits = regex.subn(f"[REDACTED:{label}]", current)
            if hits:
                total += hits
                matched_labels.append(label)

        return RedactionSummary(text=current, count=total, labels=tuple(matched_labels))

    def redact_value(self, value: Any) -> Any:
        """Recursively redact strings inside dicts, lists, and tuples."""
        if not self.enabled:
            return value
        if isinstance(value, str):
            return self.redact_text(value).text
        if isinstance(value, dict):
            return {k: self.redact_value(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.redact_value(item) for item in value]
        if isinstance(value, tuple):
            return tuple(self.redact_value(item) for item in value)
        return value
