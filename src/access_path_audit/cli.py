"""Command line: read named files, print one audit document. No network, no environment read, no write but --output."""
from __future__ import annotations

import argparse
import datetime
import json
import os
import sys
import tempfile
from pathlib import Path

from . import __version__, census, credentials, mcp

MAX_BYTES = 2 * 1024 * 1024
EXIT_OK, EXIT_FINDINGS, EXIT_USAGE, EXIT_UNREADABLE, EXIT_OUTPUT_REFUSED = 0, 1, 2, 3, 4
FAIL_ON = {"none": None, "low": 1, "medium": 2, "high": 3}


class SourceUnreadable(Exception):
    pass


def _load(path):
    try:
        if path.stat().st_size > MAX_BYTES:
            raise SourceUnreadable("SOURCE_TOO_LARGE")
        return json.loads(path.read_text(encoding="utf-8"))
    except SourceUnreadable:
        raise
    except (OSError, ValueError):
        raise SourceUnreadable("SOURCE_UNREADABLE") from None


def _expand(paths):
    files = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            files += sorted(path.glob("*.json"))
        elif path.is_file():
            files.append(path)
        else:
            raise SourceUnreadable("SOURCE_MISSING")
    return files


def _labels(files):
    seen: dict = {}
    for path in files:
        seen[path.name] = seen.get(path.name, 0) + 1
        yield path, path.name if seen[path.name] == 1 else f"{path.name}#{seen[path.name]}"


def _tiers(path):
    if path is None:
        return {}
    document = _load(Path(path))
    if not isinstance(document, dict) or any(v not in mcp.MCP_TIER_WEIGHT for v in document.values()):
        raise SourceUnreadable("TIERS_INVALID")
    return {str(k): v for k, v in document.items()}


def collect(mcp_paths, declaration_paths, tiers, today):
    rows, read, skipped = [], 0, 0
    for path, label in _labels(_expand(mcp_paths)):
        document = _load(path)
        servers = mcp.extract_servers(document)
        if not servers:
            skipped += 1
            continue
        read += 1
        for suffix, name, entry in servers:
            rows.append(mcp.audit_server(label + suffix, name, entry, tiers.get(name)))
    for path, label in _labels(_expand(declaration_paths)):
        read += 1
        try:
            rows.append(credentials.declaration_row(label, _load(path), today))
        except credentials.DeclarationRefused as error:
            raise SourceUnreadable(str(error)) from None
    return census.build(rows, {"read": read, "skipped": skipped}, today)


def _parser():
    parser = argparse.ArgumentParser(
        prog="access-path-audit",
        description="Read-only audit of MCP server configs and credential declarations. Names and structure only.")
    parser.add_argument("--mcp", action="append", default=[], metavar="PATH",
                        help="an MCP config JSON file, or a directory of them (repeatable)")
    parser.add_argument("--declarations", action="append", default=[], metavar="PATH",
                        help="a credential declaration JSON file, or a directory of them (repeatable)")
    parser.add_argument("--tiers", metavar="FILE", help='JSON {"server-name": "T0".."T3"}; unlisted servers are UNRATED')
    parser.add_argument("--format", choices=("json", "markdown", "sarif"), default="json")
    parser.add_argument("--today", metavar="YYYY-MM-DD", help="the as-of date (default: the system date)")
    parser.add_argument("--top", type=int, default=10, help="rows in the markdown ranking (default 10)")
    parser.add_argument("--fail-on", choices=tuple(FAIL_ON), default="none",
                        help="exit 1 when a finding is at or above this severity (default: never)")
    parser.add_argument("--output", metavar="FILE", help="write the report here instead of stdout")
    parser.add_argument("--version", action="store_true", help="print the tool version and exit")
    return parser


def main(argv=None, *, stdout=None, stderr=None):
    stdout, stderr = stdout or sys.stdout, stderr or sys.stderr
    try:
        args = _parser().parse_args(argv)
        if args.version:
            stdout.write(f"access-path-audit {__version__}\n")
            return EXIT_OK
        today = datetime.date.fromisoformat(args.today) if args.today else datetime.date.today()
    except SystemExit as error:
        return EXIT_OK if error.code in (0, None) else EXIT_USAGE
    except ValueError:
        print("USAGE_INVALID_DATE", file=stderr)
        return EXIT_USAGE
    if args.top < 1:
        print("USAGE_INVALID_TOP: --top must be at least 1", file=stderr)
        return EXIT_USAGE
    if not args.mcp and not args.declarations:
        print("USAGE_NO_INPUT: give --mcp and/or --declarations", file=stderr)
        return EXIT_USAGE
    try:
        document = collect(args.mcp, args.declarations, _tiers(args.tiers), today)
        if args.format == "markdown":
            text = census.render_markdown(document, args.top)
        elif args.format == "sarif":
            text = census.render_sarif(document)
        else:
            text = census.render_json(document)
    except SourceUnreadable as error:
        print(f"AUDIT_REFUSED {error}", file=stderr)
        return EXIT_UNREADABLE
    except census.OutputRefused as error:
        print(f"AUDIT_REFUSED {error}", file=stderr)
        return EXIT_OUTPUT_REFUSED
    if args.output:
        target = Path(args.output)
        tmp_path: Path | None = None
        try:
            fd, tmp_name = tempfile.mkstemp(prefix=".access-path-audit-", dir=str(target.parent))
            tmp_path = Path(tmp_name)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(text)
            os.replace(tmp_path, target)
            tmp_path = None
        except OSError:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
            print("AUDIT_REFUSED OUTPUT_UNWRITABLE", file=stderr)
            return EXIT_UNREADABLE
    else:
        stdout.write(text)
    threshold = FAIL_ON[args.fail_on]
    if threshold and any(mcp.SEVERITY_WEIGHT[f["severity"]] >= threshold for f in document["findings"]):
        return EXIT_FINDINGS
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
