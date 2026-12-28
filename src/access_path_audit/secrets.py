"""Secret-shape detection. Reports that a value LOOKS like a secret, never the value itself."""
from __future__ import annotations

import bisect
import functools
import itertools
import math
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
    # GitLab, SendGrid, DigitalOcean, Shopify, Linear, PyPI, HashiCorp Vault, Telegram: each has a prefix or form of its own.
    "vendor_token": re.compile(
        r"\b(?:glpat-[A-Za-z0-9_-]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|do[opr]_v1_[a-f0-9]{64}|shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}|"
        r"lin_api_[A-Za-z0-9]{32,}|pypi-AgE[A-Za-z0-9_-]{40,}|hv[sb]\.[A-Za-z0-9_-]{20,}|[0-9]{8,10}:AA[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-]))"),
    "jwt": re.compile(r"(?<![A-Za-z0-9_-])(?=[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})(?:[A-Za-z0-9_-]*?-)?eyJ[A-Za-z0-9_-]{8,}\."),
    "private_key_block": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY"),
    "bearer_literal": re.compile(r"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{16,}"),
    # A user name may hold an ``@``; the port in ``//u@host:443?mail=a@b`` is no password. A password that is a reference: see shape_class.
    "url_userinfo": re.compile(r"(?i)[a-z][a-z0-9+.-]{0,20}://(?:[^/\s:@]*:|[^/\s:]*:(?=[^/\s@?#]+@))(?P<password>[^/\s@]+)@"),
}

SECRET_NAME = re.compile(
    r"(?i)(token|secret|passw(?:or)?d|passwd|passphrase|_pwd|api[-_]?key|apikey|private[-_]?key|credential|authorization|"
    r"auth[-_]?(?:token|key|header)|bearer|access[-_]?key|session[-_]?(?:id|key|token)|cookie|signature|^-{1,2}pwd$|(?:^|[_-])pass$)"
)

_REFERENCE = [
    re.compile(r"^\$[A-Za-z_][A-Za-z0-9_]*$"),
    re.compile(r"^\$\{[^}]+\}$"),
    re.compile(r"^\{\{[^{}]+\}\}$"),  # ``{{NAME}}`` of a template
    re.compile(r"^\{(?:env|file):[^}]+\}$"),  # ``{file:...}`` is how opencode reads a value from a file
    re.compile(r"^%[A-Za-z_][A-Za-z0-9_]*%$"),
    re.compile(r"^<[^<>]*>$"),
    re.compile(r"^\$\([^)]*\)$"),
]
_LOGIN = re.compile(r"://[^/\s:]*:([^/\s?#]+)@")
#: ``${X:-default}``; a hyphen without the colon and with only letters behind it is a part of a name, as in ``${API-KEY}``.
_DEFAULT = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*(?::[-=]|=|-(?!(?:[A-Za-z_-]+|[A-Z0-9_-]+)\}))([^}]+)\}$")
#: The same default anywhere inside a text; the default itself may hold one more ``${...}``.
_HELD_DEFAULT = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*(?::[-=]|=|-(?!(?:[A-Za-z_-]+|[A-Z0-9_-]+)\}))((?:[^{}$]|\$(?!\{)|\$\{[^{}]*\})*)\}")
_HELD_REFERENCE = re.compile(r"\{\{[^{}]*\}\}|\$\{[^{}]*\}|\$\([^()]*\)|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|<[^<>]*>|\{[^{}]*\}")
#: The references that have an end of their own, so that several can stand in a row. ``$Summer$Winter`` can be a password.
_CLOSED_REFERENCE = re.compile(r"\{\{[^{}]*\}\}|\$\{[^{}]*\}|\$\([^()]*\)|%[A-Za-z_][A-Za-z0-9_]*%|\{(?:env|file):[^{}]*\}")
_SCHEME_PREFIX = re.compile(r"(?i)^(?:bearer|basic|token|api-?key)\s+")
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_ENTROPY_CHARS = re.compile(r"^[A-Za-z0-9+/_=-]+$")


_HEX_DIGITS = frozenset(b"0123456789abcdefABCDEF")
#: Control characters and what Unicode leaves out when it shows a text: variation selectors, joiners and fillers.
_HIDDEN = re.compile("[\x00-\x1f\x7f-\x9f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u2028-\u202e\u2060-\u206f\u3164"
                     "\ud800-\udfff\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufff8\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0000-\U000e0fff]")
#: Stands in the report for a name that is, contains or looks like a credential.
WITHHELD = "NAME_WITHHELD"
_PEM_LINE = re.compile(r"-----(?:BEGIN|END) [A-Z ]*-----|\\n")
_RANDOM_PART = re.compile(r"(?<![A-Za-z0-9])(?=[A-Za-z]*[0-9]+[A-Za-z]+[0-9])[A-Za-z0-9]{20,}")


def expand_defaults(text: str) -> str:
    """``text`` with each ``${X:-default}`` in it replaced by the default, which is what is stored there."""
    for _ in range(4 if "${" in text else 0):  # a default inside a default
        text, count = _HELD_DEFAULT.subn(lambda found: found.group(1), text)
        if not count:
            break
    return text


def only_references(text: str) -> bool:
    """True when a part of an address holds no literal: nothing but one reference, or several that have an end of their own, and separators."""
    if not any(char in text for char in "$%<{"):  # what every reference starts with
        return not text
    text = rest = expand_defaults(text)
    if not text:
        return True
    for _ in range(4):  # ``$(a $(b))``
        rest, count = _CLOSED_REFERENCE.subn("", rest)
        if not count:
            break
    other, count = _HELD_REFERENCE.subn("", text)
    return rest != text and not rest.strip("-_.:|+") or count == 1 and not other.strip("-_.:|+")


def _decoded(text: str) -> str:
    """``text`` with its percent signs decoded until nothing changes, in one pass: ``%252541`` is ``A``."""
    if "%" not in text:
        return text
    out = bytearray()
    for byte in text.encode("utf-8", "surrogatepass"):
        out.append(byte)
        while len(out) >= 3 and out[-3] == 37 and out[-2] in _HEX_DIGITS and out[-1] in _HEX_DIGITS:
            out[-3:] = bytes([int(out[-2:], 16)])
    return out.decode("utf-8", "replace")


def _visible(text: str, gap: str = "") -> str:
    """``text`` with what cannot be seen, control characters included, replaced by ``gap``."""
    text = _HIDDEN.sub(gap, text)
    return text if text.isascii() else "".join(gap if unicodedata.category(char) == "Cf" else char for char in text)


def _fold(text: str, gap: str = "") -> str:
    """The one form in which a name is compared with a stored credential."""
    for _ in range(3):  # NFKC can make a new percent sign, and what is dropped can join two halves
        folded = unicodedata.normalize("NFKC", _visible(_decoded(text), gap)).casefold()
        if folded == text:
            break
        text = folded
    return text


class _Spellings(set):
    """The stored credentials, with the lengths that occur, so that a name is compared with all of them at once."""

    def __init__(self, items):
        super().__init__(items)
        self.lengths = sorted({len(item) for item in self if len(item) >= 6})
        self.short = {item for item in self if 4 <= len(item) < 6 and not item.isalnum()}  # ``ab-12``: a name splits it
        ordered = sorted(self, key=len)
        self.text, self.sizes = "\0".join(ordered), [len(item) for item in ordered]  # the shorter ones first: one search in all of them
        self.ends = [0, *itertools.accumulate(size + 1 for size in self.sizes)]
        self.eights = bytearray(1 << 20)  # a mark for every 8 characters that occur, so that most names need no search
        for at in range(len(self.text) - 7):
            self.eights[hash(self.text[at:at + 8]) & 0xFFFFF] = 1
        self.mostly = functools.lru_cache(maxsize=None)(self._mostly)  # the name of a file is asked once for each server in it

    def _short_inside(self, text: str) -> bool:
        """A short one counts only where no letter or digit touches it."""
        return any(text[at:at + n] in self.short and not text[at - 1:at].isalnum() and not text[at + n:at + n + 1].isalnum()
                   for n in (4, 5) for at in range(len(text) - n + 1))

    def inside(self, text: str) -> bool:
        if self.short and self._short_inside(text):
            return True
        lengths = [n for n in self.lengths if n <= len(text)]
        if len(lengths) * len(text) > len(self):
            return any(len(item) >= 6 and item in text for item in self)
        return any(text[at:at + n] in self for n in lengths for at in range(len(text) - n + 1))

    def _mostly(self, part: str) -> bool:
        """True when ``part`` is at least half of one of them. It needs 8 characters and a digit, so that ``postgres`` stays a name."""
        if len(part) < 8 or not any(map(str.isdigit, part)) or not all(self.eights[hash(end) & 0xFFFFF] for end in (part[:8], part[-8:])):
            return False
        return self.text.find(part, 0, self.ends[bisect.bisect_right(self.sizes, 2 * len(part))]) >= 0


def unwrapping(value: str) -> list[str]:
    """``value`` as it stands, without the quotes around it, and without the braces inside them, as a connection string writes a password.
    Two signs in a row inside stand for one."""
    forms = [value.strip()]
    if len(forms[-1]) > 1 and forms[-1][0] == forms[-1][-1] in "\"'":
        forms.append(forms[-1][1:-1].replace(forms[-1][0] * 2, forms[-1][0]))
    else:
        forms.append(forms[-1].strip("\"'"))
    if forms[-1].startswith("{") and forms[-1].endswith("}"):
        forms.append(forms[-1][1:-1].replace("}}", "}"))
    return forms


def unwrapped(value: str) -> str:
    return unwrapping(value)[-1]


def _words(text: str) -> list[str]:
    """The parts of a value that are a secret on their own. In ``Server=x;Password=y`` that is only ``y``; in ``your token here`` it is no plain word."""
    parts = [re.match(r"([^=:]*)([=:]?)(.*)", part, re.S).groups() for part in re.split(r"[\s;,]+", text)]
    parts = [(label, value if value.strip("=") else "") for label, _, value in parts if label.casefold() not in ("bearer", "basic", "token", "apikey", "digest") or value]
    named = [value for label, value in parts if value and re.search(r"(?i)pwd|pass", label) or value and secret_named(label)]
    if named:  # it says that it is a password, so a short one counts
        return [word for word in map(unwrapped, named) if len(word) >= 4]
    return [word for word in (value or label for label, value in parts if value or len(parts) == 1 or not label.isalpha()) if len(word) >= 6]


def _bare(text: str) -> str:
    """``text`` without separators: ``ab-1_c`` and ``ab_1-c`` are one password to a reader."""
    return re.sub(r"[\W_]+", "", text)


def spellings(values) -> _Spellings:
    """Each stored credential as it could be typed again in a name: without ``Bearer``, percent-decoded, the default inside
    ``${X:-default}``, the password inside an address, and each longer word of it."""
    found, forms = set(), set()
    for value in values:
        plain = expand_defaults(value)
        forms |= {value, plain}
        if not _LOGIN.search(plain):  # in an address a default can be an ordinary host
            forms |= {expand_defaults(text) for text in _HELD_DEFAULT.findall(value)}
    for value in forms:
        value = _PEM_LINE.sub(" ", value).strip().strip("\"'")
        for text in (value,) if _LOGIN.search(value) else (value, unquote(value)):
            logins = [login.group(1) for login in _LOGIN.finditer(text)]
            defaults = [default.group(1) for default in map(_DEFAULT.match, logins or [text.strip()]) if default]
            words = [form for login in logins for form in (login, unquote(login))] if logins else _words(text)
            if not text.startswith(("/", ".", "~")) and "://" not in text:  # ``x/secret-1``, but not the folders of a path
                words += [part for part in text.split("/") if len(part) >= 8 and any(char.isdigit() for char in part)]
            found |= {_fold(form) for form in (text, _SCHEME_PREFIX.sub("", text.strip()), *defaults, *words)} - {""}
    return _Spellings(found | {bare for bare in map(_bare, found) if len(bare) >= 8})


def printable(name: str, values) -> str:
    """``name``, unless it holds one of the credential ``values`` found anywhere in the input, or a part of it looks random.
    A known credential shape is returned unchanged, so that the output guard refuses the whole report."""
    lows = {_fold(text, gap) for text in (name, name.replace("+", " ")) for gap in ("", " ")}
    lows |= {_bare(low) for low in lows}
    parts = {part for low in lows for part in re.split(r"[^\w]+|_", low) if len(part) >= 4} | lows  # a "14" somewhere must not hide "srv-14"
    values = values if isinstance(values, _Spellings) else _Spellings(values)
    if any(part in values for part in parts) or any(values.inside(low) for low in lows) or any(map(values.mostly, parts)):
        return WITHHELD
    if shape_class(name):
        return name  # a replaced character would hide the shape from the guard
    decoded = unicodedata.normalize("NFKC", _decoded(name))
    if _RANDOM_PART.search(name) or shape_class(_visible(decoded)) or shape_class(_visible(decoded, " ")):
        return WITHHELD
    return cleaned(name)


def starts_with_reference(text: str) -> bool:
    """True when a text begins with a variable or placeholder, so that what it becomes is not known."""
    return bool(_HELD_REFERENCE.match(text))


def cleaned(name: str) -> str:
    """``name`` as it can stand in a table cell."""
    return "".join(char if char.isprintable() and char not in "`|" else "?" for char in name)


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
        if "password" in pattern.groupindex:
            if any(not only_references(found["password"]) for found in pattern.finditer(value)):
                return name
        elif pattern.search(value):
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
