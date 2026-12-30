"""Join the rows, rank them, count them, render them, and refuse an output that carries a secret shape."""
from __future__ import annotations

import hashlib
import json
import re
from urllib.parse import quote

from . import mcp, secrets

SCHEMA = "access-path-audit/v1"
SEVERITIES = ("high", "medium", "low", "info")


class OutputRefused(Exception):
    """SECRET_SHAPE_IN_OUTPUT: a produced string looks like a credential; nothing is written."""


def rank(rows):
    """Privilege x idle days where idleness is read, else privilege x rotation age labelled as the proxy it is."""
    for row in rows:
        if row["idle_days"] is not None:
            row["rank_basis"], row["score"] = "IDLE_DAYS", row["privilege"] * row["idle_days"]
        elif row["rotation_age_days"] is not None:
            row["rank_basis"], row["score"] = "ROTATION_AGE_PROXY", row["privilege"] * row["rotation_age_days"]
        else:
            row["rank_basis"], row["score"] = "NO_AGE_EVIDENCE", None
    return sorted(rows, key=lambda r: (
        r["rank_basis"] != "IDLE_DAYS", r["score"] is None, -(r["score"] or 0), -r["privilege"],
        -r["finding_score"], r["class"], r["id"], r["source"]))


def _count(items, key):
    out: dict = {}
    for item in items:
        out[item[key]] = out.get(item[key], 0) + 1
    return dict(sorted(out.items()))


def not_servers(others):
    """``not MCP servers, not audited: formatter 1, hooks 2``. The names are words of ``mcp.OTHER_SECTIONS``, never of the input."""
    counts: dict = {}
    for item in others:
        counts[item["section"]] = counts.get(item["section"], 0) + item["count"]
    return "not MCP servers, not audited: " + ", ".join(f"{name} {count}" for name, count in sorted(counts.items()))


def build(rows_with_findings, files, today, values=(), unread=(), others=()):
    """``rows_with_findings``: iterable of (row, findings). ``files``: dict of read/skipped file counts.
    ``values``: the credential values found anywhere in the input; a name that holds one is withheld.
    ``unread``: the blocks that could start a server and were not read. ``others``: what stands in sections that hold no MCP servers."""
    rows, findings = [], []
    values = secrets.spellings(values)
    for row, row_findings in rows_with_findings:
        row["id"] = secrets.printable(row["id"], values)
        row["source"] = secrets.printable(row["source"], values)
        for finding in row_findings:
            if finding["location"] in ("env", "headers") and "key" in finding:
                finding["key"] = secrets.printable(finding["key"], values)
        row["finding_score"] = sum(mcp.SEVERITY_WEIGHT[f["severity"]] for f in row_findings)
        row["finding_classes"] = sorted({f["class"] for f in row_findings})
        rows.append(row)
        for finding in row_findings:
            findings.append({**finding, "id": row["id"], "source": row["source"], "row_class": row["class"]})
    findings.sort(key=lambda f: (-mcp.SEVERITY_WEIGHT[f["severity"]], f["class"], f["source"], f["id"],
                                 f["location"], f.get("key", ""), f.get("detail", "")))
    ordered = rank(rows)
    unread = [{"source": secrets.printable(block["source"], values), "position": block["position"]} for block in unread]
    credentials = [r for r in ordered if r["transport"] is None]
    surfaces = [r for r in ordered if r["transport"] is not None]
    document = {
        "schema": SCHEMA,
        "as_of": today.isoformat(),  # from the caller, not from the input: hiding it would tell that a stored value holds it
        "result": "INCOMPLETE" if unread else "FINDINGS" if findings else "CLEAN",  # the same whatever ``--fail-on`` says
        "counts": {
            "access_paths": len(ordered),
            "by_class": _count(ordered, "class"),
            "credentials_by_tier": _count(credentials, "tier"),
            "mcp_by_tier": _count(surfaces, "tier"),
            "mcp_by_transport": _count(surfaces, "transport"),
            "findings": len(findings),
            "findings_by_severity": {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES
                                     if any(f["severity"] == s for f in findings)},
            "findings_by_class": _count(findings, "class"),
            "last_used_read": sum(1 for r in ordered if r["last_used"] == "READ"),
            "last_used_unread": sum(1 for r in ordered if r["last_used"] != "READ"),
            "files_read": files["read"],
            "files_without_servers": files["skipped"],
            "folder_entries_ignored": files.get("ignored", 0),
            "not_mcp_servers": sum(item["count"] for item in others),
            "unread_blocks": len(unread),
            "unread_fields": sum(r.get("unread_fields", 0) for r in ordered),
        },
        "unread_blocks": unread,
        "sections_not_audited": [{**item, "source": secrets.printable(item["source"], values)} for item in others],
        "files_not_audited": [secrets.printable(label, values) for label in files.get("not_audited", ())],
        "unread_sources": [
            {"source": "last-used time", "reason": "no config carries it; supply last_used_at in a declaration"},
            {"source": "provider-side permissions of each credential",
             "reason": "this tool reads declared tiers, never a provider API"},
            {"source": "live per-host MCP configuration beyond the files given", "reason": "only named files are read"},
        ],
        "rows": ordered,
        "findings": findings,
    }
    assert_names_only(document)
    return document


def assert_names_only(node):
    """Refuse the whole document if any key or string in it has a secret shape (SECRET_SHAPE_IN_OUTPUT)."""
    if isinstance(node, dict):
        for key, value in node.items():
            assert_names_only(str(key))
            assert_names_only(value)
    elif isinstance(node, (list, tuple)):
        for value in node:
            assert_names_only(value)
    elif isinstance(node, str) and secrets.shape_class(node):
        raise OutputRefused("SECRET_SHAPE_IN_OUTPUT")


BLOCK_SUFFIX = re.compile(r"(?::(?:project|block)-\d+)+$")
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_HELP = ("The README of access-path-audit lists what each finding class means. The message names the server and the position "
              "of the finding; the value itself is never in this report.")


def _no_link(text):
    """A message is shown as Markdown by some readers; a name in it must not become a link or a tag. The exact name stays in ``properties``."""
    return re.sub(r"(?i)www\.", "www .", text.translate(str.maketrans("[]<>", "()()")).replace("://", ": //"))


def _sarif_uri(source, uris):
    """The file behind a source label: its path as the caller typed it when that is relative, else its name."""
    for label in (source, BLOCK_SUFFIX.sub("", source)):
        if label in uris:
            assert_names_only(uris[label])  # before quoting, which can hide a shape
            return quote(uris[label], safe="/")
    return quote(source, safe="")


def render_sarif(document, uris=None):
    """Render findings as deterministic SARIF 2.1.0 with every property GitHub code scanning requires.

    ``uris`` maps a source label to its relative path (see ``cli.collect``). JSON carries no line numbers here, so every result points
    at line 1. No command word, argument, secret or absolute host path is written."""
    uris = uris or {}
    level_map = {"high": "error", "medium": "warning", "low": "note", "info": "note"}
    rule_ids = sorted({f["class"] for f in document["findings"]})
    rules = [
        {
            "id": rid,
            "name": rid,
            "shortDescription": {"text": f"access-path-audit finding class: {rid}"},
            "fullDescription": {"text": f"The audited configuration has a finding of class {rid}."},
            "help": {"text": SARIF_HELP},
        }
        for rid in rule_ids
    ]
    unread = document["unread_blocks"]
    if unread:
        rules.append({
            "id": "NOT_READ",
            "name": "NOT_READ",
            "shortDescription": {"text": "A block that looks like a server was not read"},
            "fullDescription": {"text": "The audit is incomplete: a block that looks like a server is in a place that the tool does not read."},
            "help": {"text": SARIF_HELP},
        })
    results = []
    for f in document["findings"]:
        loc_parts = [f["location"]]
        if f.get("key"):
            loc_parts.append(f"key={f['key']}")
        if f.get("detail"):
            loc_parts.append(f["detail"])
        uri = _sarif_uri(f["source"], uris)
        identity = "\0".join((uri, f["source"], f["id"], f["class"], *loc_parts))
        results.append({
            "ruleId": f["class"],
            "level": level_map.get(f["severity"], "note"),
            "message": {"text": _no_link(f"{f['id']}: {f['class']} ({', '.join(loc_parts)})")},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": 1, "startColumn": 1, "endLine": 1, "endColumn": 2},
                }
            }],
            "partialFingerprints": {"primaryLocationLineHash": hashlib.sha256(identity.encode()).hexdigest()[:32]},
            "properties": {
                "severity": f["severity"],
                "id": f["id"],
                "rowClass": f["row_class"],
                "location": f["location"],
                "sourceLabel": f["source"],
            },
        })
    for block in unread:
        uri = _sarif_uri(block["source"], uris)
        identity = "\0".join((uri, block["source"], "NOT_READ", block["position"]))
        results.append({
            "ruleId": "NOT_READ",
            "level": "warning",
            "message": {"text": f"{block['position']}: NOT_READ (looks like a server and was not read)"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri},
                                                "region": {"startLine": 1, "startColumn": 1, "endLine": 1, "endColumn": 2}}}],
            "partialFingerprints": {"primaryLocationLineHash": hashlib.sha256(identity.encode()).hexdigest()[:32]},
            "properties": {"sourceLabel": block["source"], "position": block["position"]},
        })
    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "access-path-audit",
                    "version": "1.0.1",
                    "rules": rules,
                }
            },
            "results": results,
            "properties": {
                "schema": document["schema"],
                "as_of": document["as_of"],
                "access_paths": document["counts"]["access_paths"],
                "findings": document["counts"]["findings"],
                "result": document["result"],
                "files_not_audited": document["files_not_audited"],
                "sections_not_audited": document["sections_not_audited"],
                **{key: document["counts"][key] for key in ("files_without_servers", "folder_entries_ignored", "not_mcp_servers", "unread_blocks", "unread_fields")},
            },
        }],
    }
    out = json.dumps(sarif, indent=1, sort_keys=True) + "\n"
    assert_names_only(out)
    return out


def render_json(document):
    out = json.dumps(document, indent=1, sort_keys=True) + "\n"
    assert_names_only(out)
    return out


def render_markdown(document, top=10):
    counts = document["counts"]
    sev = ", ".join(f"{k} {v}" for k, v in counts["findings_by_severity"].items()) or "none"
    lines = [
        f"Access-path audit as of {document['as_of']} ({document['schema']}); names, counts and finding classes only.",
        "",
        f"- result: {document['result']}",
        f"- access paths: {counts['access_paths']}; by class: "
        + (", ".join(f"{k} {v}" for k, v in counts["by_class"].items()) or "none"),
        "- credentials by tier: " + (", ".join(f"{k} {v}" for k, v in counts["credentials_by_tier"].items()) or "none"),
        "- MCP and browser surfaces by tier: "
        + (", ".join(f"{k} {v}" for k, v in counts["mcp_by_tier"].items()) or "none"),
        f"- findings: {counts['findings']} ({sev})",
        f"- last-used read: {counts['last_used_read']}; `LAST_USED_UNREAD`: {counts['last_used_unread']}",
        *([f"- fields of server entries that are not read: {counts['unread_fields']}"] if counts["unread_fields"] else []),
        "",
        "Highest by privilege x age (basis shown; `ROTATION_AGE_PROXY` is not idleness):",
        "",
        "| # | class | id | source | tier | privilege | age days | basis | findings |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for index, row in enumerate(document["rows"][:top], 1):
        age = row["idle_days"] if row["idle_days"] is not None else row["rotation_age_days"]
        lines.append(f"| {index} | {row['class']} | `{row['id']}` | `{row['source']}` | {row['tier']} | "
                     f"{row['privilege']} | {'-' if age is None else age} | {row['rank_basis']} | "
                     f"{len(row['finding_classes'])} |")
    if counts["files_without_servers"]:
        names = ", ".join(f"`{name}`" for name in document["files_not_audited"])
        lines += ["", f"Not audited: {counts['files_without_servers']} file(s) without a known server block: {names}."]
    if counts["folder_entries_ignored"]:
        lines += ["", f"Not opened in the folders given: {counts['folder_entries_ignored']} entries that are not `*.json` files."]
    by_file: dict = {}
    for item in document["sections_not_audited"]:
        by_file.setdefault(item["source"], []).append(item)
    lines += [text for source, items in by_file.items() for text in ("", f"In `{source}`, {not_servers(items)}.")]
    if document["unread_blocks"]:
        lines += ["", "## Not read", "", "These blocks look like servers and were not read, so this audit is incomplete:", ""]
        lines += [f"- `{block['source']}` `{block['position']}`" for block in document["unread_blocks"]]
    lines += ["", "Findings (class and key name only; a value is never printed in this report):", ""]
    if document["findings"]:
        lines += ["| severity | class | id | where | key | detail |", "|---|---|---|---|---|---|"]
        for f in document["findings"]:
            lines.append(f"| {f['severity']} | {f['class']} | `{f['id']}` | {f['location']} | "
                         f"{'`' + f['key'] + '`' if f.get('key') else '-'} | {f.get('detail', '-')} |")
    else:
        lines.append("None.")
    lines += ["", "Unread sources: " + "; ".join(u["source"] for u in document["unread_sources"])]
    out = "\n".join(lines) + "\n"
    assert_names_only(out)
    return out
