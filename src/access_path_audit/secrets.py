"""Secret-shape detection. Reports that a value LOOKS like a secret, never the value itself."""
from __future__ import annotations

import math
import re

# Strict shapes: a match is a credential, not a guess. These also guard every output document.
SHAPES = {
    "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "github_token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,})"),
    "slack_token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    "api_key_sk": re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"),
    "google_api_key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}"),
    "stripe_key": re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}"),
    "npm_token": re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    "private_key_block": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY"),
    "bearer_literal": re.compile(r"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{16,}"),
    "url_userinfo": re.compile(r"[a-z][a-z0-9+.-]*://[^/\s:@$<{]+:[^/\s@$<{][^/\s@]*@"),
}

SECRET_NAME = re.compile(
    r"(?i)(token|secret|passw(?:or)?d|passwd|api[-_]?key|apikey|private[-_]?key|credential|authorization|"
    r"auth[-_]?(?:token|key|header)|bearer|access[-_]?key|session[-_]?(?:id|key|token)|cookie|signature)"
)

_REFERENCE = [
    re.compile(r"^\$[A-Za-z_][A-Za-z0-9_]*$"),
    re.compile(r"^\$\{[^}]+\}$"),
    re.compile(r"^\{env:[^}]+\}$"),
    re.compile(r"^%[A-Za-z_][A-Za-z0-9_]*%$"),
    re.compile(r"^<[^<>]*>$"),
    re.compile(r"^\$\([^)]*\)$"),
]
_SCHEME_PREFIX = re.compile(r"(?i)^(?:bearer|basic|token)\s+")
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_ENTROPY_CHARS = re.compile(r"^[A-Za-z0-9+/_=-]+$")


def is_reference(value: str) -> bool:
    """True when the whole value is a variable reference or placeholder, so no literal is stored."""
    stripped = _SCHEME_PREFIX.sub("", value.strip())
    return any(pattern.match(stripped) for pattern in _REFERENCE)


def secret_named(name: str) -> bool:
    return bool(SECRET_NAME.search(name))


def shape_class(value: str) -> str | None:
    """The name of the first strict secret shape in ``value``, else None."""
    for name, pattern in SHAPES.items():
        if pattern.search(value):
            return name
    return None


def entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    total = len(value)
    return -sum(n / total * math.log2(n / total) for n in counts.values())


def high_entropy(value: str) -> bool:
    """A long random-looking token that is not a hex digest, a path or a version."""
    if len(value) < 32 or value.startswith(("/", ".", "~")) or _HEX.match(value):
        return False
    return bool(_ENTROPY_CHARS.match(value)) and entropy(value) >= 4.2
