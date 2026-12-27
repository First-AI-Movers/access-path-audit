"""Credential declarations: one JSON file per access path, metadata only (schema ``access-path-declaration/v1``).

A declaration names a path in; it never carries the secret. A declaration with a field named like a value, or a
string that has a secret shape, is refused whole.
"""
from __future__ import annotations

import datetime
import re

from . import secrets

SCHEMA = "access-path-declaration/v1"
TIER_WEIGHT = {"none": 0, "read": 1, "write": 2, "production": 3, "admin": 4}
KNOWN_FIELDS = {"schema", "name", "class", "tier", "issuer", "scope", "owner", "rotated_at", "expires_at",
                "last_used_at", "notes"}
VALUE_FIELDS = re.compile(r"(?i)^(value|secret|token|password|passwd|key|api_?key|private_?key|credential)s?$")
CLASS_RE = re.compile(r"^[a-z][a-z0-9_]{0,40}$")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,120}$")


class DeclarationRefused(Exception):
    """A declaration is unreadable or unsafe to ingest; the whole audit refuses, never a partial pass."""


def parse_date(text, field):
    if text is None:
        return None
    if not isinstance(text, str):
        raise DeclarationRefused(f"DECLARATION_DATE_INVALID:{field}")
    raw = text.strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw):
        try:
            return datetime.date.fromisoformat(raw)
        except ValueError:
            raise DeclarationRefused(f"DECLARATION_DATE_INVALID:{field}") from None
    if re.match(r"^\d{4}-\d{2}-\d{2}[T ]", raw):
        try:
            return datetime.datetime.fromisoformat(raw.replace("Z", "+00:00")).date()
        except ValueError:
            raise DeclarationRefused(f"DECLARATION_DATE_INVALID:{field}") from None
    raise DeclarationRefused(f"DECLARATION_DATE_INVALID:{field}")


def _scan_declaration_node(node, field_label):
    if isinstance(node, dict):
        for key, value in node.items():
            key_str = str(key)
            if VALUE_FIELDS.match(key_str):
                raise DeclarationRefused(f"DECLARATION_CARRIES_VALUE_FIELD:{key_str}")
            child_label = key_str if field_label is None and key_str in KNOWN_FIELDS else (field_label or "unknown-field")
            _scan_declaration_node(value, child_label)
    elif isinstance(node, list):
        for item in node:
            _scan_declaration_node(item, field_label or "unknown-field")
    elif isinstance(node, str) and secrets.shape_class(node):
        raise DeclarationRefused(f"DECLARATION_SECRET_SHAPE:{field_label or 'unknown-field'}")


def age_days(date, today):
    return None if date is None else max((today - date).days, 0)


def declaration_row(source, document, today):
    if not isinstance(document, dict):
        raise DeclarationRefused("DECLARATION_NOT_AN_OBJECT")
    if document.get("schema", SCHEMA) != SCHEMA:
        raise DeclarationRefused("DECLARATION_SCHEMA_UNSUPPORTED")
    _scan_declaration_node(document, None)
    name = document.get("name")
    tier = document.get("tier")
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise DeclarationRefused("DECLARATION_NAME_INVALID")
    if tier not in TIER_WEIGHT:
        raise DeclarationRefused("DECLARATION_TIER_INVALID")
    klass = document.get("class", "credential")
    if not isinstance(klass, str) or not CLASS_RE.match(klass):
        raise DeclarationRefused("DECLARATION_CLASS_INVALID")
    rotated = parse_date(document.get("rotated_at"), "rotated_at")
    expires = parse_date(document.get("expires_at"), "expires_at")
    last_used = parse_date(document.get("last_used_at"), "last_used_at")
    findings = []
    if rotated is None:
        findings.append({"severity": "low", "class": "ROTATION_UNDECLARED", "location": "declaration"})
    if expires is not None and expires < today:
        findings.append({"severity": "medium", "class": "EXPIRED_STILL_DECLARED", "location": "declaration"})
    if tier in ("admin", "production") and last_used is None:
        findings.append({"severity": "medium", "class": "PRIVILEGED_LAST_USED_UNREAD", "location": "declaration",
                         "detail": tier})
    row = {
        "class": klass,
        "id": name,
        "source": source,
        "tier": tier,
        "privilege": TIER_WEIGHT[tier],
        "issuer": document.get("issuer") if isinstance(document.get("issuer"), str) else None,
        "scope": document.get("scope") if isinstance(document.get("scope"), str) else "SCOPE_UNDECLARED",
        "transport": None,
        "launcher": None,
        "host": None,
        "disabled": False,
        "env_references": 0,
        "rotation_age_days": age_days(rotated, today),
        "expires_at": expires.isoformat() if expires else None,
        "idle_days": age_days(last_used, today),
        "last_used": "READ" if last_used else "LAST_USED_UNREAD",
        "owner": document.get("owner") if isinstance(document.get("owner"), str) else None,
    }
    return row, findings
