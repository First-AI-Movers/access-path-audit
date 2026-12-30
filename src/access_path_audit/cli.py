"""Command line: read named files, print one audit document. No network, no environment read, no write but --output."""
from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import stat
import sys
import tempfile
from pathlib import Path

from . import __version__, census, credentials, mcp, secrets

MAX_BYTES = 2 * 1024 * 1024
EXIT_OK, EXIT_FINDINGS, EXIT_USAGE, EXIT_UNREADABLE, EXIT_OUTPUT_REFUSED, EXIT_INCOMPLETE = 0, 1, 2, 3, 4, 5
FAIL_ON = {"none": None, "low": 1, "medium": 2, "high": 3}


class SourceUnreadable(Exception):
    pass


def _no_duplicates(pairs):
    """A name that stands twice would drop the first block, and its findings, without a word."""
    document = dict(pairs)
    if len(document) != len(pairs):
        raise SourceUnreadable("SOURCE_HAS_A_NAME_TWICE")
    return document


def _no_constant(_name):
    raise ValueError  # NaN and Infinity are no JSON


def _load(path):
    try:
        with path.open("rb") as source:
            data = source.read(MAX_BYTES + 1)  # by content, not by the size on record: a pipe has none
        if len(data) > MAX_BYTES:
            raise SourceUnreadable("SOURCE_TOO_LARGE")
        return json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
    except SourceUnreadable:
        raise
    except (OSError, ValueError, RecursionError):  # the last one: a file nested too deeply to read
        raise SourceUnreadable("SOURCE_UNREADABLE") from None


def _expand(paths, ignored):
    """The files behind ``paths``. ``ignored`` gets one item for each folder entry that is not opened."""
    files = []
    for raw in paths:
        try:
            path = Path(raw)
            if stat.S_ISDIR(path.stat().st_mode):
                names = os.listdir(path)
                found = sorted(path / name for name in names if name.endswith(".json"))
                ignored += [None] * (len(names) - len(found))
                if not found:
                    raise SourceUnreadable("FOLDER_HAS_NO_JSON_FILE")
                files += found
            else:
                files.append(path)
        except FileNotFoundError:
            raise SourceUnreadable("SOURCE_MISSING") from None
        except (OSError, ValueError):
            raise SourceUnreadable("SOURCE_UNREADABLE") from None
    return files


def _labels(files, seen):
    """``seen`` is shared by both inputs, so that no two files of a report have the same label, also as it is shown. A file name
    that ends like a label of a block gets a number, so that the two stay apart."""
    for path in files:
        label, number = path.name, 1
        while secrets.cleaned(label) in seen or census.BLOCK_SUFFIX.search(label):
            number += 1
            label = f"{path.name}#{number}"
        seen.add(secrets.cleaned(label))
        yield path, label


def _tiers(path):
    if path is None:
        return {}
    document = _load(Path(path))
    if not isinstance(document, dict) or any(not isinstance(v, str) or v not in mcp.MCP_TIER_WEIGHT for v in document.values()):
        raise SourceUnreadable("TIERS_INVALID")
    return {str(k): v for k, v in document.items()}


def _relative(path):
    """``path`` as typed when it stays below the current folder, else None, so that no host path is reported."""
    return None if path.anchor or ".." in path.parts else path.as_posix()  # on Windows ``\\x`` has a root but is not "absolute"


def _is_one_of(target, files):
    """Whether ``target`` leads to one of ``files``. The files on disk are compared and not the names: a link or another spelling is the same file."""
    try:
        own = target.stat()
    except FileNotFoundError:
        return False
    for path in files:
        try:
            if os.path.samestat(own, path.stat()):
                return True
        except FileNotFoundError:  # gone since it was read
            continue
    return False


def collect(mcp_paths, declaration_paths, tiers, today, uris=None, inputs=None):
    """The report document. ``uris``, when given, is filled with the relative path or the name behind each source label, and ``inputs``
    with every file that was read."""
    rows, values, read, skipped, places = [], set(), 0, 0, {}
    seen: set = set()
    unread, not_audited, ignored, others = [], [], [], []
    for number, (path, label) in enumerate(_labels(_expand(mcp_paths, ignored), seen), 1):
        document = _load(path)
        places[label] = path
        try:
            servers, blocks, sections, held = mcp.read_document(document)
        except mcp.ServersUnreadable:
            raise SourceUnreadable(f"SERVER_BLOCK_IS_NOT_AN_OBJECT:mcp-file-{number}") from None
        others += [{"source": label, "section": name, "count": count} for name, count in sections.items()]
        values |= held
        for position, block in enumerate(blocks, 1):
            unread.append({"source": label, "position": f"block[{position}]"})
            for part in block if isinstance(block, list) else [block]:
                if isinstance(part, dict):  # only for its credentials: none of them may show up as a name
                    values |= mcp.inspect_server(label, "", mcp.as_entry(part))[2]
        if not servers:
            skipped += 1
            not_audited.append(label)
            continue
        read += 1
        for suffix, name, entry in servers:
            row, findings, found = mcp.inspect_server(label + suffix, name, entry, tiers.get(name))
            rows.append((row, findings))
            values |= found
    for path, label in _labels(_expand(declaration_paths, ignored), seen):
        places[label] = path
        read += 1
        try:
            rows.append(credentials.declaration_row(label, _load(path), today))
        except credentials.DeclarationRefused as error:
            raise SourceUnreadable(str(error)) from None
    if inputs is not None:
        inputs += places.values()
    if not rows and not unread:  # no server and no declaration: a report would look like an all-clear
        raise SourceUnreadable("NOTHING_TO_AUDIT" + (f" ({census.not_servers(others)})" if others else ""))
    if uris is not None:
        known = secrets.spellings(values)
        for label, path in places.items():
            typed = _relative(path)
            uris[label] = typed if typed and secrets.printable(typed, known) == typed else secrets.printable(path.name, known)
            shown = secrets.printable(label, known)  # the label of a row, when a character of the name was replaced
            if shown != secrets.WITHHELD:
                uris.setdefault(shown, uris[label])
    files = {"read": read, "skipped": skipped, "not_audited": not_audited, "ignored": len(ignored)}
    return census.build(rows, files, today, values, unread, others)


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        """The usual message quotes the rejected word, which can be a password typed in the wrong place. Only the option is named."""
        option = re.match(r"argument ((?:--[a-z-]+)(?=:))", message)
        _say(self.format_usage() + f"{self.prog}: error: {'wrong or missing value for ' + option.group(1) if option else 'unknown option or word'}", sys.stderr)
        self.exit(EXIT_USAGE)


def _parser():
    parser = _Parser(
        prog="access-path-audit",
        description="Read-only audit of MCP server configs and credential declarations. The report holds names and structure only.")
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


def _say(message, stream):
    """One line on the error stream. When it cannot be written, the exit code still tells the result."""
    try:
        print(message, file=stream or open(os.devnull, "w"), flush=True)
    except (OSError, ValueError):
        if stream is sys.stderr:
            os.dup2(os.open(os.devnull, os.O_WRONLY), stream.fileno())


def main(argv=None, *, stdout=None, stderr=None):
    """``_main`` with a last guard: an unforeseen error is exit 3 and one fixed word, never a traceback that could quote the input."""
    try:
        return _main(argv, stdout=stdout, stderr=stderr)
    except KeyboardInterrupt:
        _say("AUDIT_REFUSED INTERRUPTED", stderr or sys.stderr)
        return EXIT_UNREADABLE
    except Exception:  # noqa: BLE001
        _say("AUDIT_REFUSED UNEXPECTED_ERROR", stderr or sys.stderr)
        return EXIT_UNREADABLE


def _main(argv, *, stdout, stderr):
    stdout, stderr = stdout or sys.stdout, stderr or sys.stderr
    try:
        args = _parser().parse_args(argv)
        if args.version:
            try:
                stdout.write(f"access-path-audit {__version__}\n")
                stdout.flush()
            except (OSError, ValueError):
                _say("AUDIT_REFUSED OUTPUT_UNWRITABLE", stderr)
                if stdout is sys.stdout:
                    os.dup2(os.open(os.devnull, os.O_WRONLY), stdout.fileno())
                return EXIT_UNREADABLE
            return EXIT_OK
        today = datetime.date.fromisoformat(args.today) if args.today is not None else datetime.date.today()
        if args.top < 0:
            _say("USAGE_INVALID_TOP", stderr)
            return EXIT_USAGE
    except SystemExit as error:
        try:
            sys.stdout.flush()
        except (OSError, ValueError):
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
            return EXIT_UNREADABLE
        return EXIT_OK if error.code in (0, None) else EXIT_USAGE
    except ValueError:
        _say("USAGE_INVALID_DATE", stderr)
        return EXIT_USAGE
    if not args.mcp and not args.declarations:
        _say("USAGE_NO_INPUT: give --mcp and/or --declarations", stderr)
        return EXIT_USAGE
    try:
        uris: dict = {}
        inputs = [] if args.tiers is None else [Path(args.tiers)]
        document = collect(args.mcp, args.declarations, _tiers(args.tiers), today, uris, inputs)
        if args.format == "markdown":
            text = census.render_markdown(document, args.top)
        elif args.format == "sarif":
            text = census.render_sarif(document, uris)
        else:
            text = census.render_json(document)
    except SourceUnreadable as error:
        _say(f"AUDIT_REFUSED {error}", stderr)
        return EXIT_UNREADABLE
    except census.OutputRefused as error:
        _say(f"AUDIT_REFUSED {error}", stderr)
        return EXIT_OUTPUT_REFUSED
    if args.output:
        target = Path(args.output)
        tmp_path: Path | None = None
        try:
            if _is_one_of(target, inputs):
                _say("USAGE_OUTPUT_IS_INPUT: the file named with --output is also an input; nothing was written", stderr)
                return EXIT_USAGE
            try:
                st = target.lstat()
            except FileNotFoundError:
                cur = os.umask(0o022)
                os.umask(cur)
                mode = 0o644 & ~cur
            else:
                if stat.S_ISLNK(st.st_mode):
                    raise OSError("refusing to write through a symlink")
                if not stat.S_ISREG(st.st_mode):
                    raise OSError("refusing to overwrite a non-regular file")
                mode = stat.S_IMODE(st.st_mode)
            fd, tmp_name = tempfile.mkstemp(prefix=".access-path-audit-", dir=str(target.parent))
            tmp_path = Path(tmp_name)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(text)
            os.chmod(tmp_path, mode)
            os.replace(tmp_path, target)
            tmp_path = None
        except (OSError, ValueError):
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
            _say("AUDIT_REFUSED OUTPUT_UNWRITABLE", stderr)
            return EXIT_UNREADABLE
    else:
        try:
            stdout.write(text)
            stdout.flush()
        except (OSError, ValueError):
            _say("AUDIT_REFUSED OUTPUT_UNWRITABLE", stderr)
            if stdout is sys.stdout:  # keep Python from trying again, and failing with its own exit code, when it closes
                os.dup2(os.open(os.devnull, os.O_WRONLY), stdout.fileno())
            return EXIT_UNREADABLE
    if document["unread_blocks"]:  # before --fail-on: what was not read can hold anything
        _say(f"AUDIT_INCOMPLETE NOT_READ blocks={len(document['unread_blocks'])}", stderr)
        return EXIT_INCOMPLETE
    threshold = FAIL_ON[args.fail_on]
    if threshold and any(mcp.SEVERITY_WEIGHT[f["severity"]] >= threshold for f in document["findings"]):
        return EXIT_FINDINGS
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
