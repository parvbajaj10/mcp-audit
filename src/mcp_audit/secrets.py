"""Secret detection tuned for MCP configs: few patterns, low false-positive rate."""

from __future__ import annotations

import math
import re
from collections import Counter

# Order matters: more specific patterns first (sk-ant- would also match sk-).
PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Private key", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{50,}\b")),
    ("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b")),
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("OpenAI API key", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,}")),
    ("Stripe live key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
]

SENSITIVE_NAME = re.compile(
    r"(?i)(token|secret|passw(?:or)?d|pwd|api[_-]?key|access[_-]?key|private[_-]?key|"
    r"credential|auth|cookie|session)"
)

# Values that are references to a secret, not the secret itself.
_REFERENCE = re.compile(
    r"""^(
        \$\{?[A-Za-z_][A-Za-z0-9_:.\-]*\}?   # $NAME, ${NAME}, ${env:NAME}
      | \$\{input:[^}]+\}                    # VS Code input prompt
      | \{\{.*\}\}                           # templating
      | <[^>]+>                              # <your-token>
      | %[A-Za-z_]+%                         # %WINDOWS_VAR%
      | (your|my|insert|replace)[_\- ].*     # your_token_here
      | x{3,} | \*{3,} | changeme | placeholder | redacted | none | null | true | false
    )$""",
    re.IGNORECASE | re.VERBOSE,
)

_NOT_A_SECRET_NAME = re.compile(r"(?i)(_|^)(path|file|dir|url|uri|endpoint|host|name|id|type|mode|ttl|expiry|header)$")


def _looks_like_location(value: str) -> bool:
    return value.startswith(("/", "./", "../", "~")) or "://" in value or bool(re.match(r"^[A-Za-z]:\\", value))


_AUTH_PREFIX = re.compile(r"^(?:bearer|token|basic)\s+", re.IGNORECASE)


def is_reference(value: str) -> bool:
    value = _AUTH_PREFIX.sub("", value.strip())
    if not value:
        return True
    if "${" in value or "{{" in value:
        return True
    return bool(_REFERENCE.match(value))


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    total = len(value)
    return -sum(c / total * math.log2(c / total) for c in counts.values())


def detect(value: str, name: str | None = None) -> str | None:
    """Return a label for the secret found in ``value``, or None.

    Pattern matches always count. The entropy fallback only applies when the
    variable or header *name* says it holds a secret, which keeps paths and
    URLs from tripping it.
    """
    if not isinstance(value, str) or is_reference(value):
        return None
    for label, pattern in PATTERNS:
        if pattern.search(value):
            return label
    if name and SENSITIVE_NAME.search(name) and not _NOT_A_SECRET_NAME.search(name):
        candidate = _AUTH_PREFIX.sub("", value.strip())
        if _looks_like_location(candidate):
            return None
        if len(candidate) >= 16 and " " not in candidate and shannon_entropy(candidate) >= 3.2:
            return "High-entropy value in a credential field"
    return None


def redact(value: str) -> str:
    value = value.strip()
    shown = value[:4] if len(value) > 8 else ""
    return f"{shown}...({len(value)} chars)"
