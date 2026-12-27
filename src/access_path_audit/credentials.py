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
VALUE_FIELDS = re.compile(r"(?i)^(value|secret|token|password|passwd|pwd|passphrase|pin|key|api_?key|private_?key|credential)s?$")
#: The classes a report can name; any other declared class is counted as ``other``.
CLASSES = {"credential", "api_token", "api_key", "access_token", "deploy_key", "ssh_key", "signing_key", "certificate", "oauth_client",
           "service_account", "password", "session", "webhook", "database_login", "cloud_role"}
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[Tt ][0-9:.]+(?:[Zz]|[+-]\d{2}:?\d{2})?)?$")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,120}$")


class DeclarationRefused(Exception):
    """A declaration is unreadable or unsafe to ingest; the whole audit refuses, never a partial pass."""


def parse_date(text, field):
    if text is None:
        return None
    try:
        if not isinstance(text, str) or not DATE_RE.match(text):
            raise ValueError
        return datetime.date.fromisoformat(text[:10])
    except ValueError:
        raise DeclarationRefused(f"DECLARATION_DATE_INVALID:{field}") from None


def age_days(date, today):
    return None if date is None else max((today - date).days, 0)


def _refuse_values(node, field):
    """No field, at any depth, may be named like a value or hold a credential shape."""
    if isinstance(node, dict):
        for key, value in node.items():
            if VALUE_FIELDS.match(key) or secrets.secret_named(key):
                raise DeclarationRefused(f"DECLARATION_CARRIES_VALUE_FIELD:{'value-field' if VALUE_FIELDS.match(key) else 'secret-named-field'}")
            if secrets.shape_class(key):
                raise DeclarationRefused("DECLARATION_SECRET_SHAPE:field-name")
            _refuse_values(value, field or key)
    elif isinstance(node, list):
        for value in node:
            _refuse_values(value, field)
    elif isinstance(node, str) and secrets.shape_class(node):
        raise DeclarationRefused(f"DECLARATION_SECRET_SHAPE:{field if field in KNOWN_FIELDS else 'unknown-field'}")


def declaration_row(source, document, today):
    if not isinstance(document, dict):
        raise DeclarationRefused("DECLARATION_NOT_AN_OBJECT")
    if document.get("schema", SCHEMA) != SCHEMA:
        raise DeclarationRefused("DECLARATION_SCHEMA_UNSUPPORTED")
    _refuse_values(document, None)
    if set(document) - KNOWN_FIELDS:
        raise DeclarationRefused("DECLARATION_UNKNOWN_FIELD")
    name = document.get("name")
    tier = document.get("tier")
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise DeclarationRefused("DECLARATION_NAME_INVALID")
    if not isinstance(tier, str) or tier not in TIER_WEIGHT:
        raise DeclarationRefused("DECLARATION_TIER_INVALID")
    klass = document.get("class", "credential")
    if not isinstance(klass, str):
        raise DeclarationRefused("DECLARATION_CLASS_INVALID")
    for field in ("issuer", "scope", "owner", "notes"):
        texts = document.get(field)
        if not all(isinstance(text, str) for text in (texts if isinstance(texts, list) else ["" if texts is None else texts])):
            raise DeclarationRefused(f"DECLARATION_FIELD_IS_NOT_TEXT:{field}")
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
        "class": klass if klass in CLASSES else "other",
        "id": name,
        "source": source,
        "tier": tier,
        "privilege": TIER_WEIGHT[tier],
        "declared": sorted(field for field in ("issuer", "scope", "owner", "expires_at") if document.get(field)),
        "transport": None,
        "launcher": None,
        "host": None,
        "disabled": False,
        "env_references": 0,
        "rotation_age_days": age_days(rotated, today),
        "idle_days": age_days(last_used, today),
        "last_used": "READ" if last_used else "LAST_USED_UNREAD",
    }
    return row, findings
