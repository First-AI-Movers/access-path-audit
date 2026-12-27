"""MCP server configuration audit. Reads structure; never prints, stores or returns a value.

The report is built only from names (a server, an environment variable, a header), from positions such as ``args[2]``, and from words of
this source. A command word, an argument or a part of an address is never copied into it, because any of them can be a password.
"""
from __future__ import annotations

import functools
import ipaddress
import posixpath
import re
import shlex
from urllib.parse import unquote, urlsplit

from . import secrets

SEVERITY_WEIGHT = {"high": 3, "medium": 2, "low": 1, "info": 0}
MCP_TIER_WEIGHT = {"T0": 0, "T1": 1, "T2": 2, "T3": 4}
UNRATED_PRIVILEGE = 4  # an unrated surface is ranked as the widest, never as free
ENV_BREADTH_THRESHOLD = 8
BROWSER_RE = re.compile(r"browser|chrome|computer-use|playwright|puppeteer|selenium", re.I)
SHELLS = {"sh", "bash", "zsh", "dash", "ash", "ksh", "fish", "cmd", "powershell", "pwsh"}
SHELL_EXEC_FLAG = re.compile(r"^(?:-[a-z]*c|/c|/k|-command|-encodedcommand)$", re.I)
SHELL_WORD = re.compile(r"(?:[\w./-]*/)?(?:sh|bash|zsh|dash)\b")
SHELL_META = re.compile(r"[;&|`]|\$\(|&&|\|\|")
EXACT_SEMVER = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
URL_ARG = re.compile(r"^(?:https?|wss?)://", re.I)
#: An option that names the server to talk to; a ``--schema=`` is only a name.
ADDRESS_OPTION = re.compile(r"(?i)(?:url|uri|endpoint|host|server|address)$")
WRAPPER_VALUE_FLAGS = ("-u", "--unset", "-C", "--chdir", "-g", "--user", "--group")
HEADER_ARG = re.compile(r"^(?:-H|--header=)?\s*([A-Za-z][A-Za-z0-9-]*):(?!//)\s*(.+)$")
ARG_NAME = re.compile(r"^(?:-{1,2}[^\s=]+|[A-Za-z_][A-Za-z0-9_.:-]*)$")
ASSIGNMENT = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.S)
#: ``NAME=value``, ``Name: value`` or ``--name value`` as one item of a list.
LIST_ITEM = re.compile(r"^\s*(-{0,2}[A-Za-z_][\w.-]*)(?:\s*[:=]\s*|\s+)(.*)$", re.S)
GIT_SHA_FRAGMENT = re.compile(r"#[0-9a-f]{40}$")
GIT_SHA_REVISION = re.compile(r"@[0-9a-f]{40}(?:#.*)?$")

# runner -> subcommand tokens that precede the package argument
NODE_RUNNERS = {"npx": [()], "pnpx": [()], "pnx": [()], "bunx": [()], "npm": [("exec",), ("x",)], "pnpm": [("dlx",)], "yarn": [("dlx",)], "bun": [("x",)]}
PY_RUNNERS = {"uvx": [()], "pipx": [("run",)], "uv": [("tool", "run")]}
CONTAINER_RUNNERS = {"docker", "podman", "nerdctl"}
CONTAINER_VALUE_FLAGS = {
    "-e", "--env", "-v", "--volume", "--name", "-p", "--publish", "--env-file", "-w", "--workdir", "-u", "--user",
    "--network", "--net", "--mount", "--entrypoint", "-l", "--label", "--platform", "--memory", "-m", "--cpus",
    "--add-host", "--cap-add", "--cap-drop", "--pull", "--restart", "--gpus", "--device", "--runtime", "--hostname", "-h", "--dns",
    "--ip", "--shm-size", "--ulimit", "--tmpfs", "--security-opt", "--log-driver", "--log-opt", "--cidfile", "--pid", "--ipc", "--uts",
    "--userns", "--group-add", "--expose", "--link", "--network-alias", "--stop-signal", "--stop-timeout", "--sysctl", "--volumes-from",
    "--cpuset-cpus", "--cpu-shares", "-c", "--label-file", "--memory-swap", "-a", "--attach", "--annotation", "--cgroupns",
}
NODE_PACKAGE_FLAGS, NODE_VALUE_FLAGS = ("-p", "--package"), ("--registry", "--cache", "--node-options", "-c", "--call", "-w", "--workspace", "--userconfig", "--prefix", "--loglevel", "-C", "--dir", "--cwd", "--filter")
PY_ADDING_FLAGS = ("--with", "-w", "--with-editable")
PY_PACKAGE_FLAGS = ("--from", "--spec", *PY_ADDING_FLAGS)
PY_VALUE_FLAGS = ("-p", "--python", "--index-url", "-i", "--index", "--default-index", "--extra-index-url", "--with-requirements", "--directory", "--project",
                  "--env-file", "--cache-dir", "--config-file", "--refresh-package", "--pip-args", "--backend", "-c", "--constraints", "--find-links", "-f", "--extra", "--group", "--no-group", "--only-group", "--package",
                  "--allow-insecure-host", "-b", "--build-constraints", "-C", "--color", "--config-setting", "--config-settings-package", "--exclude-newer",
                  "--exclude-newer-package", "--fork-strategy", "--index-strategy", "--keyring-provider", "--link-mode", "--no-binary-package", "--no-build-package",
                  "--no-build-isolation-package", "--no-editable-package", "--no-extra", "--no-sources-package", "--overrides", "-P", "--upgrade-package", "--upgrade-group",
                  "--prerelease", "--prerelease-package", "--python-platform", "--python-preference", "--reinstall-package", "--resolution", "--tls-ca-store", "--torch-backend")

PYTHON = re.compile(r"^python(?:\d(?:\.\d+)?)?$")
#: The only launcher words a report can hold.
LAUNCHERS = SHELLS | set(NODE_RUNNERS) | set(PY_RUNNERS) | CONTAINER_RUNNERS | {"node", "deno", "python", "java", "dotnet", "ruby", "php", "perl", "go", "env", "sudo"}


class ServersUnreadable(Exception):
    """A server block is there, but it is not an object, so its servers cannot be read."""


def extract_servers(document):
    """(label_suffix, name, entry) for every MCP server a JSON document declares, by the common shapes."""
    found = []

    def take(holder, key, suffix=""):
        if key not in holder:
            return
        block = holder[key]
        if not isinstance(block, dict):  # ``null`` too: a block that is there is never passed over
            raise ServersUnreadable
        for name in sorted(block):
            found.append((suffix, str(name), block[name]))

    if not isinstance(document, dict):
        return found
    for key in ("mcpServers", "mcp_servers", "servers"):
        if key == "servers" and "openapi" in document:  # an API description has a list of ``servers`` of its own
            continue
        take(document, key)
    mcp = document.get("mcp")
    if isinstance(mcp, dict):
        take(mcp, "servers")
        take(mcp, "mcpServers")
    projects = document.get("projects")
    if isinstance(projects, dict):  # per-project blocks are labelled by position: their keys are host paths
        for index, key in enumerate(sorted(projects), 1):
            block = projects[key]
            if isinstance(block, dict):
                take(block, "mcpServers", f":project-{index}")
    return found


def _finding(severity, klass, location, key=None, detail=None):
    out = {"severity": severity, "class": klass, "location": location}
    if key is not None:
        out["key"] = key
    if detail is not None:
        out["detail"] = detail
    return out


def _strings(value):
    """A setting as text; JSON files also hold numbers."""
    return value if isinstance(value, str) else str(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _pairs(block):
    """``env`` or ``headers`` as ``(name, value, label for the report)``; None when it is neither an object nor a list of texts.
    An item of a list is one text that holds the value too, so its label is its position and never a part of that text."""
    if isinstance(block, list) and all(isinstance(item, str) for item in block):
        split = [(LIST_ITEM.match(item), item) for item in block]
        return [(*(found.groups() if found else (item, item)), f"item[{number}]") for number, (found, item) in enumerate(split, 1)]
    return [] if block is None else [(str(k), block[k], str(k)) for k in sorted(block, key=str)] if isinstance(block, dict) else None


def _loopback(host):
    try:
        return host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _scan_pairs(pairs, location, findings):
    """Env or header pairs: classify each value by shape, by its key name, by entropy. Returns ``(reference count, credential values)``.
    The values are only used to keep them out of the names in the report."""
    references, literals = 0, set()
    for name, value, key in pairs:
        if isinstance(value, (dict, list)):
            findings.append(_finding("low", "MALFORMED_ENTRY", location, key, "wrong-type"))
        value = _strings(value)
        if value is None or value == "":
            continue
        if secrets.is_reference(value) and not secrets.shape_class(value):
            references += 1
            continue
        elif secrets.shape_class(value):
            findings.append(_finding("high", "SECRET_SHAPED_LITERAL", location, key, secrets.shape_class(value)))
        elif secrets.secret_named(name) and not (key.startswith("item[") and name == value):
            findings.append(_finding("medium", "SECRET_NAMED_LITERAL", location, key))
        elif secrets.high_entropy(value):
            findings.append(_finding("medium", "HIGH_ENTROPY_LITERAL", location, key))
        else:
            continue
        literals.add(value)
    return references, literals


def _split_assignments(argv, findings):
    """``NAME=value`` words in front of a command are settings, not the command. Returns the argv without them and the credential values."""
    literals, number = set(), 0
    while number < len(argv) and ASSIGNMENT.match(argv[number]):
        name, value = ASSIGNMENT.match(argv[number]).groups()
        number += 1
        literals |= _scan_pairs([(name, value, f"setting[{number}]")], "command", findings)[1]
    return argv[number:], literals


def _query_secrets(url):
    """The literals in the query of an address that stand under a name like a secret's."""
    query = url.partition("#")[0].partition("?")[2]
    pairs = [[unquote(part.replace("+", " ")) for part in pair.partition("=")] for pair in query.split("&")]
    return [value for key, _, value in pairs if value and secrets.secret_named(key) and not secrets.is_reference(value)]


def _option_words(arg):
    """The words of one argument that holds an option and more, as in ``"--port 3000 --url ..."``; none for ``--prompt=use the --token option``."""
    words = _split(arg) if arg.startswith("-") and re.search(r"\s", arg) else []
    return words if len(words) > 1 and ("=" not in words[0] or words[1].startswith("-")) else []


def _several_words(arg, key, findings, start):
    """Findings and credential values in one argument that holds several words, as in ``"--port 3000 --api-key=..."``. Behind an option every word is
    read like an argument of its own; in any other text only a ``NAME=value``."""
    inner: list = []
    words = _option_words(arg)
    if words:
        literals = _scan_args(["", *words], inner)
    else:
        pairs = [word.partition("=") for word in _split(arg)]
        literals = {value for name, _, value in pairs if value and ARG_NAME.match(name) and secrets.secret_named(name) and not secrets.is_reference(value)}
        inner += [_finding("medium", "SECRET_NAMED_LITERAL", "args")] * bool(literals)
    for finding in inner:  # all of them stand in this one argument, and each kind counts once
        finding = {**finding, "key": key}
        if finding not in findings[start:]:
            findings.append(finding)
    return literals


def _scan_args(argv, findings):
    """Arguments after the launcher. A known shape, a flag or a ``NAME=value`` named like a secret is a finding by position, counted from 1.
    Returns the credential values."""
    literals, pending = set(), False

    for index, arg in enumerate(argv):
        if index == 0:
            continue
        waited, pending = pending, False
        start = len(findings)  # what follows from here belongs to this argument
        name, sep, value = arg.partition("=")
        if name in ("-e", "--env") and "=" in value:  # --env=NAME=value
            name, sep, value = value.partition("=")
        header = HEADER_ARG.match(arg)
        if header and (argv[index - 1] in ("-H", "--header") or arg.startswith(("-H", "--header="))):  # ``--header "Name: value"``
            name, sep, value = header.group(1), ":", header.group(2)
        for word in _option_words(arg) or [arg]:
            option, _, rest = word.partition("=")
            if option in ("-e", "--env") and "=" in rest:
                option, _, rest = rest.partition("=")
            address = value if word == arg and sep and ADDRESS_OPTION.search(name) else rest if ADDRESS_OPTION.search(option) else word
            if address.lower().startswith(("http://", "ws://")) and _plain_remote(address):
                plain = _finding("high", "REMOTE_NO_TLS", "args", f"args[{index}]", address.partition(":")[0].lower())
                if plain not in findings[start:]:
                    findings.append(plain)
        shape = secrets.shape_class(arg)
        if shape:
            findings.append(_finding("high", "SECRET_SHAPED_LITERAL", "args", f"args[{index}]", shape))
            label = HEADER_ARG.match(arg)  # only the value: its label is an ordinary name on another server
            literals.add(value if sep and value and ARG_NAME.match(name) else label.group(2) if label and not label.group(2).startswith("//") else arg)
            continue
        if URL_ARG.match(arg) or sep and URL_ARG.match(value):
            for secret in _query_secrets(arg if URL_ARG.match(arg) else value):
                findings.append(_finding("medium", "SECRET_NAMED_LITERAL", "args", f"args[{index}]"))
                literals.add(secret)
        if waited and not arg.startswith("--") and not (arg.startswith("-") and len(arg) == 2) and not (sep and secrets.is_reference(value)):
            named, value = True, arg  # first, because a value can hold a ``=`` of its own
        elif sep and ARG_NAME.match(name):
            named = secrets.secret_named(name)
            if not named and not header and re.search(r"\s", value) and (found := _several_words(arg, f"args[{index}]", findings, start)):
                literals |= found
        elif re.search(r"\s", arg) and not (header and arg.startswith("-H")) and (found := _several_words(arg, f"args[{index}]", findings, start)):
            literals |= found
            continue
        else:
            last = arg.split()[-1] if arg.strip() else ""  # the word that waits for a value
            pending = last.startswith("-") and not (sep and ARG_NAME.match(name)) and secrets.secret_named(last)
            continue
        if named and value and not secrets.is_reference(value):
            findings.append(_finding("medium", "SECRET_NAMED_LITERAL", "args", f"args[{index}]"))
            literals.add(value)
    return literals


def _launcher(argv):
    if not argv:
        return ""
    name = posixpath.basename(str(argv[0]).replace("\\", "/")).lower()
    for suffix in (".exe", ".cmd", ".bat"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
    return "python" if PYTHON.match(name) else name if name in LAUNCHERS else "other"


def _first_positional(args, value_flags=()):
    words = _runner_words(args, value_flags, ())
    return words[1]


def _runner_words(args, value_flags, package_flags):
    """``(values of the package flags, first word that is no option)``. What follows that word belongs to the program, not to the runner."""
    packages, index = [], 0
    while index < len(args):
        arg = args[index]
        name, sep, value = arg.partition("=")
        if name in package_flags:
            packages += [value] if sep else args[index + 1:index + 2]
            index += 1 if sep else 2
        elif not arg.startswith("-"):
            return packages, arg
        elif not sep and (arg in value_flags or secrets.secret_named(arg)):
            index += 2
        else:
            index += 1
    return packages, None


def _after_subcommands(argv, choices, value_flags):
    """The arguments after the runner's own subcommand words, or None when this call starts no package."""
    for choice in choices:
        index, wanted = 1, list(choice)
        while wanted and index < len(argv):
            arg = argv[index]
            if arg == wanted[0]:
                wanted.pop(0)
            elif not arg.startswith("-") and not argv[index - 1].startswith("-"):  # behind an option we do not know, a word may be its value
                break
            index += 2 if arg in value_flags else 1
        if not wanted:
            return argv[index:]
    return None


def _behind_settings(argv, options=False):
    """``argv`` from its first word that is no ``NAME=value`` (and no option)."""
    at = 0
    while at < len(argv) and (ASSIGNMENT.match(argv[at]) or options and argv[at].startswith("-")):
        at += 2 if options and argv[at] in WRAPPER_VALUE_FLAGS else 1
    return argv[at:]


def _inner(argv):
    """The command behind ``env``, ``cmd /c`` and ``sh -c "one simple command"``; ``argv`` itself when there is none."""
    for _ in range(4):
        launcher = _launcher(argv)
        if launcher in ("env", "sudo"):
            rest = _behind_settings(argv[1:], options=True)
        elif launcher in SHELLS:
            at = next((i for i, a in enumerate(argv) if i and SHELL_EXEC_FLAG.match(a)), None)
            if at is None:
                return argv
            rest = argv[at + 1:]
            if len(rest) == 1 or launcher not in ("cmd", "powershell", "pwsh"):
                if not rest or SHELL_META.search(rest[0]):
                    return argv
                rest = _split(rest[0])
        else:
            return argv
        rest = _behind_settings(rest)
        if not rest:
            return argv
        argv = rest
    return argv


def _split(command):
    return list(_split_once(command))


@functools.lru_cache(maxsize=256)
def _split_once(command):
    if len(command) > 100_000:  # quotes and escapes are read word by word, which takes long in such a text
        return command.split()
    windows = re.match(r"^([A-Za-z]:\\.*?\.(?:exe|cmd|bat))(?:\s+(.*))?$", command, re.I | re.S)
    if windows:  # its folders may hold spaces and dashes: ``OneDrive - Company``
        return [windows.group(1), *(windows.group(2) or "").split()]
    if re.match(r"^[A-Za-z]:\\", command):  # a Windows path: its backslashes are no escapes
        return command.split()
    try:
        return shlex.split(command)
    except ValueError:
        return command.split()


def _node_pin(spec):
    if spec.startswith(("./", "../", "/", "~", ".\\")) or re.match(r"^[A-Za-z]:[\\/]", spec):
        return None  # a local path is not a registry launch
    if spec.startswith(("git+", "http://", "https://", "github:")):
        return None if GIT_SHA_FRAGMENT.search(spec) else "unpinned-url"
    if spec.startswith("@"):
        _name, sep, version = spec[1:].partition("@")
    else:
        _name, sep, version = spec.partition("@")
    if not sep:
        return "no-version"
    if version == "latest":
        return "latest-tag"
    return None if EXACT_SEMVER.match(version) else "range-or-tag"


def _python_pin(spec):
    if spec in (".", "..") or spec.startswith(("./", "../", "/", "~")):
        return None  # a local path is not a registry launch
    if "://" in spec:
        return None if GIT_SHA_REVISION.search(spec) else "unpinned-url"
    exact = re.search(r"==\s*\d[\w.+-]*$", spec) or re.search(r"@\s*v?\d+\.\d+\.\d+", spec)
    if exact and "*" not in spec:
        return None
    if "==" not in spec and "@" not in spec:
        return "no-version"
    return "range-or-tag"


def _values(argv, flag):
    """The values of ``flag`` in ``argv``, as ``flag value`` or ``flag=value``."""
    return [value for at, arg in enumerate(argv) for value in ([arg.partition("=")[2]] if arg.startswith(flag + "=") else argv[at + 1:at + 2] if arg == flag else [])]


def _requirements(text):
    """The parts of ``a,b==1.0``."""
    parts, depth = [], 0
    for piece in text.split(","):
        if parts and (depth > 0 or not piece.strip()[:1].isalpha()):
            parts[-1].append(piece)
        else:
            parts.append([piece])
            depth = 0
        depth += piece.count("[") - piece.count("]")
    return [",".join(part).strip() for part in parts]


def _image_pin(image):
    if "@sha256:" in image:
        return None
    name = image.split("@", 1)[0]
    last = name.rsplit("/", 1)[-1]
    if ":" in last:
        tag = last.rpartition(":")[2]
        return "latest-tag" if tag == "latest" else "tag-not-digest"
    return "no-tag"


def _unpinned(argv, findings):
    argv = _inner(argv)
    launcher, pins = _launcher(argv), []
    if launcher in NODE_RUNNERS or launcher in PY_RUNNERS:
        node = launcher in NODE_RUNNERS
        flags = (NODE_VALUE_FLAGS, NODE_PACKAGE_FLAGS) if node else (PY_VALUE_FLAGS, PY_PACKAGE_FLAGS)
        if launcher in ("pnpm", "pnpx", "pnx"):
            flags = (tuple(flag for flag in NODE_VALUE_FLAGS if flag != "-w"), NODE_PACKAGE_FLAGS)  # a plain switch there
        rest = _after_subcommands(argv, NODE_RUNNERS[launcher] if node else PY_RUNNERS[launcher], flags[0])
        if rest is None:  # ``uv run`` starts a program of the project; only what ``--with`` adds is a package
            rest = _after_subcommands(argv, [("run",)], flags[0]) if launcher == "uv" else None
            if rest is None:
                return
            packages, word = _runner_words(rest, PY_VALUE_FLAGS, PY_ADDING_FLAGS)
            word = word if word and "://" in word else None  # a script from an address is no program of the project
        else:
            packages, word = _runner_words(rest, *flags)
        if node:  # ``pnpm --package=x dlx y``: the option may stand in front of the subcommand as well
            front = argv[1:len(argv) - len(rest)]
            packages = _values(front, "--package") + packages
        # ``--package`` and ``--from`` name the package, and the word is then a program inside it; ``--with`` only adds one.
        named = [p for p in packages if p] if node else _runner_words(rest, (*PY_VALUE_FLAGS, *PY_ADDING_FLAGS), ("--from", "--spec"))[0]
        if not node:  # ``--with a,b==1.0`` adds two packages; a comma in ``x[a,b]`` or ``x>=1,<2`` separates none
            packages = [part for text in packages for part in _requirements(text)]
        specs = packages + ([word] if word and not named else [])
        pins = [(_node_pin if node else _python_pin)(spec) for spec in specs if spec]
    elif launcher in CONTAINER_RUNNERS and "run" in argv[1:]:
        image = _first_positional(argv[argv.index("run") + 1:], value_flags=CONTAINER_VALUE_FLAGS)
        pins = [_image_pin(image)] if image else []
    for pin in sorted({pin for pin in pins if pin}):
        findings.append(_finding("low" if pin == "tag-not-digest" else "medium", "UNPINNED_LAUNCH", "command", launcher, pin))


def _pipes_to_shell(text):
    """Whether the command behind a ``|`` is a shell, also behind settings, ``env`` and ``sudo``. Word by word, so that no input can make it slow."""
    for part in re.split(r"(?<!\|)\|&?(?!\|)", text)[1:]:  # not ``||``, which means "or"
        words = _behind_settings(part.split())
        for _ in range(4):
            if _launcher(words) not in ("env", "sudo"):
                break
            words = _behind_settings(words[1:], options=True)
        if words and SHELL_WORD.match(words[0]):
            return True
    return False


def _shell_wrapped(argv, launcher, raw_command, findings):
    outer = argv
    for _ in range(4):  # what stands in front of the shell does not matter
        if _launcher(outer) not in ("env", "sudo") or len(outer) < 2:
            break
        outer = _behind_settings(outer[1:], options=True)
    shell = _launcher(outer) in SHELLS and any(SHELL_EXEC_FLAG.match(a) for a in outer[1:])
    # ``git|bash`` as an argument of a program that is no shell is a list of words, not a pipe.
    text = " ".join([raw_command if isinstance(raw_command, str) else "", *(a for a in argv if shell or not re.match(r"^[^\s|]+\|[^\s|]+", a))])
    if _pipes_to_shell(text):
        findings.append(_finding("high", "SHELL_WRAPPED", "command", launcher, "pipe-to-shell"))
    elif shell:
        findings.append(_finding("medium", "SHELL_WRAPPED", "command", launcher, "shell-c"))
    elif isinstance(raw_command, str) and SHELL_META.search(raw_command):
        findings.append(_finding("medium", "SHELL_WRAPPED", "command", launcher, "shell-metacharacters"))


def _plain_remote(url):
    """Whether an ``http://`` or ``ws://`` address leaves this machine; one that cannot be read counts as if it did."""
    host = re.match(r"^[a-z]+://(?:[^/?#]*@)?(\[[^\]]*\]|[^/?#:]*)", url, re.I)
    return bool(host and host.group(1)) and not _loopback(host.group(1).strip("[]").lower())


def _scan_url(url, findings):
    """``(kind of host, credential values)``. The host itself is not returned: it is part of the address, not a name."""
    literals, seen = set(), len(findings)

    def found(severity, klass, place, value, detail=None):
        findings.append(_finding(severity, klass, "url", place, detail))
        literals.add(value)

    if secrets.is_reference(url) and not secrets.shape_class(url):
        return "UNRESOLVED_REFERENCE", literals
    # By patterns of its own, because an address that cannot be read (``:${PORT}``) can hold a credential as well.
    parts = re.match(r"^(?:(?:([A-Za-z][A-Za-z0-9+.-]*):)?//)?(?:([^/?#]*)@)?([^/?#]*)([^?#]*)(?:\?([^#]*))?(?:#(.*))?$", url, re.S)
    if parts:
        scheme, login, _place, path, query, fragment = (part or "" for part in parts.groups())
        user, _, password = login.partition(":")
        if password and not secrets.is_reference(password):
            found("high", "SECRET_SHAPED_LITERAL", "userinfo", password, "url_userinfo")
        elif secrets.shape_class(user):
            found("high", "SECRET_SHAPED_LITERAL", "userinfo", user, secrets.shape_class(user))
        for place, text in (("path", unquote(path)), ("fragment", unquote(fragment))):
            if secrets.shape_class(text):
                found("high", "SECRET_SHAPED_LITERAL", place, text.strip("/"), secrets.shape_class(text))
        for number, pair in enumerate(filter(None, query.split("&")), 1):
            key, _, value = (unquote(part.replace("+", " ")) for part in pair.partition("="))
            if secrets.shape_class(value or key):
                found("high", "SECRET_SHAPED_LITERAL", f"query[{number}]", value or key, secrets.shape_class(value or key))
            elif value and secrets.secret_named(key) and not secrets.is_reference(value):
                found("medium", "SECRET_NAMED_LITERAL", f"query[{number}]", value)
        if scheme.lower() in ("http", "ws") and _plain_remote(url):
            findings.append(_finding("high", "REMOTE_NO_TLS", "url", detail=scheme.lower()))
    if secrets.shape_class(url) and len(findings) == seen and not re.match(r"^[^/?#]*//[^/?#@]*:\d+[?#]", url):  # a port and an ``@`` behind it are no login
        found("high", "SECRET_SHAPED_LITERAL", "address", url, secrets.shape_class(url))
    try:
        host = (urlsplit(url).hostname or "").lower()
        _ = urlsplit(url).port  # raises ValueError on a malformed port
    except ValueError:
        findings.append(_finding("low", "MALFORMED_URL", "url"))
        return None, literals
    return ("loopback" if _loopback(host) else "remote" if host else None), literals


def _broad_env(entry, env, argv, findings):
    reasons = []
    if len(env) > ENV_BREADTH_THRESHOLD:
        reasons.append(f"env-count-{len(env)}")
    if "*" in {name for name, _value, _label in env}:
        reasons.append("env-wildcard")
    for key in ("envFile", "env_file", "envfile"):
        if entry.get(key):
            reasons.append("env-file")
    for key in ("inheritEnv", "inherit_env", "inheritEnvironment"):
        if entry.get(key) is True:
            reasons.append("inherit-all")
    if any(str(a) == "--env-file" or str(a).startswith("--env-file=") for a in argv[1:]):
        reasons.append("env-file-flag")
    passthrough = sum(1 for i, a in enumerate(argv[1:], 1) if str(a) in ("-e", "--env") and i + 1 < len(argv)
                      and "=" not in str(argv[i + 1]))
    if passthrough > ENV_BREADTH_THRESHOLD:
        reasons.append(f"container-passthrough-{passthrough}")
    for reason in sorted(set(reasons)):
        findings.append(_finding("medium", "BROAD_ENV_PASSTHROUGH", "env", detail=reason))


def audit_server(source, name, entry, tier=None):
    """One MCP server -> (row, findings). ``tier`` is an optional operator rating T0..T3."""
    return inspect_server(source, name, entry, tier)[:2]


def inspect_server(source, name, entry, tier=None):
    """``audit_server`` with the credential values as a third item. They only serve to keep them out of the report's names."""
    findings: list = []
    if not isinstance(entry, dict):
        row = _row(source, name, "mcp_server", tier, "unknown", "", None, False, 0, findings)
        findings.append(_finding("low", "MALFORMED_ENTRY", "entry", detail="not-an-object"))
        return row, findings, set()
    command, args = entry.get("command"), entry.get("args")
    env, headers = (_pairs(entry.get(key)) for key in ("env", "headers"))
    if isinstance(args, str):
        args = _split(args)
    if not isinstance(args, (list, type(None))) or env is None or headers is None or not isinstance(command, (str, list, type(None))) \
            or any(not isinstance(entry.get(key), (str, type(None))) for key in ("url", "serverUrl", "httpUrl")):
        findings.append(_finding("low", "MALFORMED_ENTRY", "entry", detail="wrong-type"))
    args = args if isinstance(args, list) else []
    env, headers = env or [], headers or []
    argv: list = []
    if isinstance(command, str) and command.strip():
        if args:
            first = _split(command)  # ``npx -y`` is a command and an option; ``C:\\Program Files\\x.exe`` is one path
            # A program path can hold spaces: ``/opt/node 20/bin/npx``. Its second word is then neither an option nor a path of its own.
            second = first[1] if len(first) > 1 else ""
            path = re.match(r"(?:[A-Za-z]:)?[\\/~.]", command) and _launcher([command]) != "other"
            option = re.match(r"--?\w[^/\\]*$", second) and _launcher(first) != "other"
            whole = not second or path and not option and not re.match(r"/|[A-Za-z]:\\", second) \
                or bool(re.search(r"[/\\]", command)) and not (any(re.match(r"--\w[\w-]*(?:=|$)", word) or secrets.shape_class(word) for word in first[1:]) or re.match(r"--?\w", second) or ASSIGNMENT.match(first[0]) or _launcher(first) != "other")
            argv = ([command] if whole else first) + [str(a) for a in args]
        else:
            argv = _split(command)
    elif isinstance(command, list):
        argv = [str(a) for a in command] + [str(a) for a in args]
    urls = [entry[k].strip() for k in ("url", "serverUrl", "httpUrl") if isinstance(entry.get(k), str)]
    argv, literals = _split_assignments(argv, findings)
    launcher = _launcher(argv)
    host = None
    for url in dict.fromkeys(urls):
        kind, more = _scan_url(url, findings)
        host = host or kind
        literals |= more
    references = 0
    for pairs, location in ((env, "env"), (headers, "headers")):
        count, more = _scan_pairs(pairs, location, findings)
        references += count
        literals |= more
    if argv:
        literals |= _scan_args(argv, findings)
        _shell_wrapped(argv, launcher, command, findings)
        _unpinned(argv, findings)
    _broad_env(entry, env, argv, findings)
    transport = "remote" if urls else ("stdio" if argv else "unknown")
    if transport == "unknown":
        findings.append(_finding("low", "MALFORMED_ENTRY", "entry", detail="no-command-or-url"))
    klass = "browser_connector" if BROWSER_RE.search(name) else "mcp_server"
    row = _row(source, name, klass, tier, transport, launcher, host, entry.get("disabled") is True,
               references, findings)
    row["env_keys"] = len(env)
    row["header_keys"] = len(headers)
    findings.sort(key=lambda f: (-SEVERITY_WEIGHT[f["severity"]], f["class"], f["location"], f.get("key", ""),
                                 f.get("detail", "")))
    return row, findings, literals


def _row(source, name, klass, tier, transport, launcher, host, disabled, references, findings):
    tier = tier if tier in MCP_TIER_WEIGHT else "UNRATED"
    return {
        "class": klass,
        "id": name,
        "source": source,
        "tier": tier,
        "privilege": MCP_TIER_WEIGHT.get(tier, UNRATED_PRIVILEGE),
        "transport": transport,
        "launcher": launcher,
        "host": host,
        "disabled": disabled,
        "env_references": references,
        "rotation_age_days": None,
        "idle_days": None,
        "last_used": "LAST_USED_UNREAD",
    }
