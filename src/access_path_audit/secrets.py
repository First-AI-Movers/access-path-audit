"""Secret-shape detection. Reports that a value LOOKS like a secret, never the value itself."""
from __future__ import annotations

import math
import functools
import re
import unicodedata
from urllib.parse import unquote

# Strict shapes: a match is a credential, not a guess. These also guard every output document.
SHAPES = {
    "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "github_token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,})"),
    "slack_token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    "api_key_sk": re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"),
    "google_api_key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}"),
    "stripe_key": re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}"),
    "npm_token": re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
    "jwt": re.compile(r"(?<![A-Za-z0-9_-])(?=[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})(?:[A-Za-z0-9_-]*?-)?eyJ[A-Za-z0-9_-]{8,}\."),
    "private_key_block": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY"),
    "bearer_literal": re.compile(r"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{16,}"),
    "url_userinfo": re.compile(r"(?i)[a-z][a-z0-9+.-]{0,20}://[^/\s:@]*:(?!%[A-Za-z_][A-Za-z0-9_]*%@)[^/\s@$<{][^/\s@]*@"),
}

SECRET_NAME = re.compile(
    r"(?i)(token|secret|passw(?:or)?d|passwd|passphrase|_pwd|api[-_]?key|apikey|private[-_]?key|credential|authorization|"
    r"auth[-_]?(?:token|key|header)|bearer|access[-_]?key|session[-_]?(?:id|key|token)|cookie|signature|^-{1,2}pwd$|(?:^|[_-])pass$)"
)

_REFERENCE = [
    re.compile(r"^\$[A-Za-z_][A-Za-z0-9_]*$"),
    re.compile(r"^\$\{[^}]+\}$"),
    re.compile(r"^\{env:[^}]+\}$"),
    re.compile(r"^%[A-Za-z_][A-Za-z0-9_]*%$"),
    re.compile(r"^<[^<>]*>$"),
    re.compile(r"^\$\([^)]*\)$"),
]
_LOGIN = re.compile(r"://[^/\s:@]*:([^/\s?#]+)@")
#: ``${X:-default}``; a hyphen without the colon and with only letters behind it is a part of a name, as in ``${API-KEY}``.
_DEFAULT = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*(?::[-=]|=|-(?!(?:[A-Za-z_-]+|[A-Z0-9_-]+)\}))([^}]+)\}$")
_SCHEME_PREFIX = re.compile(r"(?i)^(?:bearer|basic|token)\s+")
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_ENTROPY_CHARS = re.compile(r"^[A-Za-z0-9+/_=-]+$")


#: Stands in the report for a name that is, contains or looks like a credential.
WITHHELD = "NAME_WITHHELD"
_PEM_LINE = re.compile(r"-----(?:BEGIN|END) [A-Z ]*-----|\\n")
_RANDOM_PART = re.compile(r"(?<![A-Za-z0-9])(?=[A-Za-z]*[0-9]+[A-Za-z]+[0-9])[A-Za-z0-9]{20,}")


def _fold(text: str) -> str:
    return unicodedata.normalize("NFKC", text).casefold()


class _Spellings(set):
    """The stored credentials, with the lengths that occur, so that a name is compared with all of them at once."""

    def __init__(self, items):
        super().__init__(items)
        self.lengths = sorted({len(item) for item in self if len(item) >= 6})

    def inside(self, text: str) -> bool:
        lengths = [n for n in self.lengths if n <= len(text)]
        if len(lengths) * len(text) > len(self):
            return any(len(item) >= 6 and item in text for item in self)
        return any(text[at:at + n] in self for n in lengths for at in range(len(text) - n + 1))


def _words(text: str) -> list[str]:
    """The parts of a value that are a secret on their own. In ``Server=x;Password=y`` that is only ``y``; in ``your token here`` it is no plain word."""
    parts = [re.match(r"([^=:]*)([=:]?)(.*)", part, re.S).groups() for part in re.split(r"[\s;,]+", text)]
    parts = [(label, value if value.strip("=") else "") for label, _, value in parts if label.casefold() not in ("bearer", "basic", "token", "apikey", "digest") or value]
    named = [value for label, value in parts if value and re.search(r"(?i)pwd|pass", label) or value and secret_named(label)]
    words = named or [value or label for label, value in parts if value or len(parts) == 1 or not label.isalpha()]
    return [word for word in words if len(word) >= 6]


def spellings(values) -> _Spellings:
    """Each stored credential as it could be typed again in a name: without ``Bearer``, percent-decoded, the default inside
    ``${X:-default}``, the password inside an address, and each longer word of it."""
    found = set()
    for value in values:
        value = _PEM_LINE.sub(" ", value).strip().strip("\"'")
        for text in (value,) if _LOGIN.search(value) else (value, unquote(value)):
            default = _DEFAULT.match(text.strip())
            login = _LOGIN.search(text)
            words = [login.group(1), unquote(login.group(1))] if login else _words(text)
            if not text.startswith(("/", ".", "~")) and "://" not in text:  # ``x/secret-1``, but not the folders of a path
                words += [part for part in text.split("/") if len(part) >= 8 and any(char.isdigit() for char in part)]
            found |= {_fold(form) for form in (text, _SCHEME_PREFIX.sub("", text.strip()), default.group(1) if default else "", *words) if form}
    return _Spellings(found)


def printable(name: str, values) -> str:
    """``name``, unless it holds one of the credential ``values`` found anywhere in the input, or a part of it looks random.
    A known credential shape is left in, so that the output guard refuses the whole report."""
    lows = {_fold(name), _fold(unquote(name))}
    parts = {part for low in lows for part in re.split(r"[^\w]+|_", low) if len(part) >= 4} | lows  # a "14" somewhere must not hide "srv-14"
    values = values if isinstance(values, _Spellings) else _Spellings(values)
    if any(part in values for part in parts) or any(values.inside(low) for low in lows):
        return WITHHELD
    if not shape_class(name) and (_RANDOM_PART.search(name) or shape_class(unicodedata.normalize("NFKC", unquote(name)))):
        return WITHHELD
    return "".join(char if char.isprintable() and char not in "`|" else "?" for char in name)  # it stands in a table cell


def is_reference(value: str) -> bool:
    """True when the whole value is a variable reference or placeholder, so no literal is stored."""
    stripped = _SCHEME_PREFIX.sub("", value.strip())
    default = _DEFAULT.match(stripped)
    if default:  # ``${X:-secret}`` stores the secret
        return any(pattern.match(default.group(1)) for pattern in _REFERENCE) and not shape_class(default.group(1))
    return any(pattern.match(stripped) for pattern in _REFERENCE)


def secret_named(name: str) -> bool:
    return bool(SECRET_NAME.search(name))


@functools.lru_cache(maxsize=256)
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
