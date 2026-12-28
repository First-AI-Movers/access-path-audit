"""Everything the CI entry script does with report paths and result names. It is started with ``python3 -I -B``.

The working directory is the repository under test and may hold a stranger's pull request: a link, a folder or an older report where
a report goes. A report is written to exactly the given path or not at all. A failure prints one fixed line, never a path or a traceback.

  prepare JSON SARIF INPUT...                  check both report paths, then remove an older report or link that stands there
  compare NAMES CODE FIELDS JSON SARIF TEXT    the result name in every report must be the same and fit the exit code; print name and fields
  place SOURCE PATH [SOURCE PATH]              put the finished reports in place, all of them or none

An empty path or INPUT stands for "not wanted".
"""
import json
import os
import re
import shutil
import sys
import tempfile
import unicodedata


class Refused(Exception):
    """(exit code, the fixed line)"""


def target(typed):
    """The full path of a report. Below the working directory no link is followed, and a relative path stays inside."""
    if any(unicodedata.category(char) in ("Cc", "Zl", "Zp") for char in typed):
        raise Refused(2, "a report path holds a control character")
    if "\\" in typed:  # a separator on Windows, where it can lead out of the repository
        raise Refused(2, "a report path holds a backslash; write it with '/'")
    if ".." in typed.split("/"):
        raise Refused(2, "a report path holds a '..' part")
    if typed.endswith(("/", "/.")) or typed == ".":
        raise Refused(2, "a report path names a folder, not a file")
    root, full = os.getcwd(), os.path.normpath(os.path.join(os.getcwd(), typed))
    parts, below = [], full
    while below != os.path.dirname(below):
        parts.append(below)
        below = os.path.dirname(below)
    # the first folder from the top that is the working directory; a link further down can lead out of it, back to it, or to it from its parent
    way = [*parts, below]
    top = next((n for n in range(len(way) - 1, -1, -1) if os.path.exists(way[n]) and os.path.samefile(way[n], root)), None)
    if top is not None:
        parts, below = way[:top], way[top]
        if any(os.path.islink(part) for part in parts[1:]):
            raise Refused(3, "a folder in a report path is a link")
    if not parts or os.path.lexists(full) and not os.path.islink(full) and not os.path.isfile(full):
        raise Refused(3, "a report path is taken by something that is not a file")
    folder = next(part for part in [*parts[1:], below] if os.path.lexists(part))
    if not os.path.isdir(folder) or not os.access(folder, os.W_OK | os.X_OK):
        raise Refused(3, "no file can be written at a report path")
    return full


def spot(path):
    """Where a name stands, with the links in its folder resolved; two spellings of one place are equal."""
    return os.path.join(os.path.realpath(os.path.dirname(os.path.abspath(path))), os.path.basename(path))


def spots_of_input(path):
    """The place of an input, of every link on the way to it, and of each file that a folder brings in."""
    files = [path]
    if os.path.isdir(path):
        files += [os.path.join(path, name) for name in os.listdir(path) if name.endswith(".json")]
    for file in files:
        for _ in range(40):
            yield spot(file)
            if not os.path.islink(file):
                break
            file = os.path.join(os.path.dirname(file), os.readlink(file))


def folded(place):
    return unicodedata.normalize("NFC", place).casefold()  # one file on a disk that ignores case


def prepare(paths, inputs):
    fulls, refused = [], None
    for typed in filter(None, paths):
        try:
            fulls.append(target(typed))
        except Refused as exc:
            refused = refused or exc
    places = [folded(spot(full)) for full in fulls]
    if len(places) == 2 and (places[0] == places[1] or places[0].startswith(places[1] + "/") or places[1].startswith(places[0] + "/")):
        refused = refused or Refused(2, "both report paths lead to one place")
    taken = {place for path in filter(None, inputs) for place in spots_of_input(path)}
    # the files of the runner that the entry script writes to: result lines behind a report would spoil both
    runner = {folded(place) for path in map(os.environ.get, ("GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY")) if path for place in spots_of_input(path)}
    for full, place in zip(fulls, places):
        if place in runner:
            refused = refused or Refused(2, "a report path is a file of the runner")
            continue
        if not os.path.lexists(full):
            continue
        if any(os.path.lexists(place) and os.path.samestat(os.lstat(place), os.lstat(full)) for place in taken):
            refused = refused or Refused(2, "a report path is one of the files to check")
        else:
            os.unlink(full)  # also when the run ends here: an older report must not pass for the result of this one
    if refused:
        raise refused


def name_in_json(path):
    with open(path, encoding="utf-8") as file:
        document = json.load(file)
    return document["result"], document


def name_in_sarif(path):
    with open(path, encoding="utf-8") as file:
        runs = json.load(file)["runs"]
    return runs[0]["properties"]["result"], runs[0]["properties"].get("findings")


def name_in_text(path):
    """The result, and the number of findings when the text has a line for it."""
    with open(path, encoding="utf-8") as file:
        text = file.read()
    names, numbers = (set(re.findall(line, text, re.M)) for line in (r"^- [Rr]esult: \**([A-Z_]+)\**[ \t]*$", r"^- [Ff]indings: ([0-9]+)\b"))
    return names.pop() if len(names) == 1 else None, int(numbers.pop()) if len(numbers) == 1 else None


def compare(names, code, fields, json_path, sarif_path, text_path):
    """``names`` is NAME=code:code,...; ``fields`` is a.b,a.c; a field that ends with ``?`` counts 0 when it is missing."""
    fitting = {name: codes.split(":") for name, codes in (item.split("=") for item in names.split(","))}
    try:
        name, document = name_in_json(json_path)
        if name not in fitting:
            raise Refused(3, "the report names no known result")
        if code not in fitting[name]:
            raise Refused(3, "the result in the report does not fit the exit code")
        others = [read(path) for read, path in ((name_in_sarif, sarif_path), (name_in_text, text_path)) if path]
        counts = []
        for field in fields.split(","):
            value = document
            for key in field.rstrip("?").split("."):
                value = value.get(key, 0) if field.endswith("?") else value[key]
            if type(value) is not int or value < 0:
                raise ValueError
            counts.append(value)
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError):
        raise Refused(3, "a report cannot be read") from None
    if any(other != name for other, _ in others):
        raise Refused(3, "the reports do not name the same result; did the input change during the run?")
    if any(found is not None and found != document["counts"].get("findings", found) for _, found in others):
        raise Refused(3, "the reports do not hold the same number of findings; did the input change during the run?")
    print(name, *counts)


def place(pairs):
    made, done = [], []
    try:
        for source, typed in pairs:
            full = target(typed)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            handle, fresh = tempfile.mkstemp(dir=os.path.dirname(full))
            made.append((fresh, full))
            with os.fdopen(handle, "wb") as out, open(source, "rb") as report:
                shutil.copyfileobj(report, out)
            mask = os.umask(0)
            os.umask(mask)
            os.chmod(fresh, 0o666 & ~mask)
        for fresh, full in made:
            os.replace(fresh, full)
            done.append(full)
    except BaseException:
        for path in [fresh for fresh, _ in made] + done:
            if os.path.lexists(path):
                os.unlink(path)
        raise


def main(args):
    try:
        if args[0] == "prepare":
            prepare(args[1:3], args[3:])
        elif args[0] == "compare":
            compare(*args[1:])
        else:
            place([pair for pair in zip(args[1:][::2], args[2:][::2]) if pair[1]])
    except Refused as exc:
        code, line = exc.args
    except (OSError, ValueError):
        code, line = 3, "a report path cannot be used"
    else:
        return 0
    print("error: " + line, file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
