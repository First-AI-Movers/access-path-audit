"""MCP server configuration audit. Reads each value to classify it; never prints, stores or transmits one.

The report is built only from names (a server, an environment variable, a header), from positions such as ``args[2]``, and from words of
this source. A command word, an argument or a part of an address is never copied into it, because any of them can be a password.
"""
from __future__ import annotations

import functools
import ipaddress
import json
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
#: ``-c`` among other options of a shell in one word: ``-ce``, ``-lc``, ``-ceuo``.
SHELL_CLUSTER = re.compile(r"-[abefhiklmnoprstuvxBCDEHOPT]*c[abefhiklmnoprstuvxBCDEHOPT]*$")
SHELL_WORD = re.compile(r"(?:[\w./-]*/)?(?:sh|bash|zsh|dash)\b")
WINDOWS_SHELLS = ("cmd", "powershell", "pwsh")
NUMBER_ADDRESS = re.compile(r"(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}$")
#: The options of these shells behind which no value stands; any other word behind an option is taken for its value.
WINDOWS_SWITCH = re.compile(r"(?i)--?(?:no[a-z]*|sta|mta|l|login|i|interactive)$|/")
#: The options of bash and fish that take the next word, besides ``-o`` and ``-O``.
SHELL_VALUE_OPTIONS = ("--rcfile", "--init-file", "--features", "--debug-output", "--profile")
#: The long options of the other shells that take no value. Behind one that is not known here a value may stand.
SHELL_SWITCHES = frozenset("""--login --norc --noprofile --posix --restricted --verbose --version --help --interactive --debugger --noediting --private
--no-config --no-execute --dump-strings --dump-po-strings""".split())
#: The same for their short options; ``-o`` and ``-O`` take one, and ``fish`` has letters of its own.
SHORT_SWITCHES = re.compile(r"[-+][abcefhiklmnprstuvxBCDEHPT]*$")
FISH_SWITCHES = re.compile(r"-[cilNnPvh]+$")
#: A word that names a script file is never the value of an option that we do not know.
SCRIPT_FILE = re.compile(r"(?i)\.(?:sh|bash|zsh|ksh|fish|ps1|psm1|bat|cmd)$")
#: What runs a text that is piped into it, beside the shells.
EVALUATORS = ("iex", "invoke-expression")
SHELL_OPERATORS = ";&|()\n"
#: What a script fills in at run time: a command substitution, a positional parameter, a PowerShell variable.
SUBSTITUTION = re.compile(r"\$\([^()]*\)|`[^`]*`|\$[0-9@*]|\$env:[A-Za-z_][A-Za-z0-9_]*", re.I)
#: ``C:\\Program Files\\nodejs\\npx.cmd`` without quotes at the start of a command: its folders may hold spaces.
WINDOWS_PROGRAM = re.compile(r"((?:^|[;&|\n])[ \t]*)([A-Za-z]:\\[^\"';&|\n]*?\.(?:exe|cmd|bat))(?=[ \t;&|\n]|$)", re.I)
#: Words of a shell that stand in front of a command.
SHELL_PREFIXES = {"exec", "then", "do", "else", "elif", "if", "while", "until", "nohup", "time", "command", "!", "{"}
SHELL_META = re.compile(r"[;&|`]|\$\(|&&|\|\|")
EXACT_SEMVER = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
URL_ARG = re.compile(r"^(?:https?|wss?)://", re.I)
ANY_ADDRESS = re.compile(r"^[a-z][a-z0-9+.:-]+://", re.I)  # two characters at least: ``C://nodejs/node.exe`` is a path
#: A scheme, ``://`` and something behind it.
FULL_ADDRESS = re.compile(r"^[a-z][a-z0-9+.:-]+://\S", re.I)
#: A web address as Node and browsers read it: ``http:/host``, ``http:\\host`` and ``http:host.example`` lead to that host.
WEB_SCHEME = re.compile(r"(?i)(https?|wss?):(?:[/\\]+|(?=[^/\\\s]*[.\[]))")
#: An option that names the server to talk to; a ``--schema=`` is only a name.
ADDRESS_OPTION = re.compile(r"(?i)(?:url|uri|endpoint|host|server|address)$")
#: The name of a setting that holds an address only as a name, such as the one of an XML namespace.
NAMES_A_SCHEMA = re.compile(r"(?i)xmlns|(?:namespace|schema)_ur[il]$")
W3C_NAME = re.compile(r"(?i)http:/{2}www\.w3\.org(?:[/?#]|$)")
#: How a container names the machine it runs on.
HOST_OF_THE_CONTAINER = frozenset(("host.docker.internal", "gateway.docker.internal", "host.containers.internal"))
#: The names in a connection string (ADO.NET, ODBC, Azure), without spaces, ``_`` and ``-``; one of them must be there.
CONNECTION_FIELDS = frozenset("""server host hostname datasource address addr networkaddress endpoint blobendpoint defaultendpointsprotocol
endpointsuffix driver dsn dbq provider database initialcatalog userid user username uid password pwd accountname accountkey sharedaccesskeyname
sharedaccesskey sharedaccesssignature""".split())
CONNECTION_NAME = re.compile(r"[A-Za-z][\w .-]{0,60}$")
#: How the name of a secret ends there: ``Password``, but neither ``passwordPolicy`` nor ``SharedAccessKeyName``.
CONNECTION_SECRET = re.compile(r"(?i)(?:password|passwd|passphrase|pwd|pass|secret|token|signature|credential|(?:api|access|account|private|secret)[ _-]?key)$")
WRAPPER_VALUE_FLAGS = ("-u", "--unset", "-C", "--chdir", "-g", "--user", "--group")
HEADER_ARG = re.compile(r"^(?:-H|--header=)?\s*([A-Za-z][A-Za-z0-9-]*):(?!//)\s*(.+)$")
ARG_NAME = re.compile(r"^(?:-{1,2}[^\s=]+|[A-Za-z_][A-Za-z0-9_.:-]*)$")
ASSIGNMENT = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.S)
#: ``NAME=value``, ``Name: value`` or ``--name value`` as one item of a list.
LIST_ITEM = re.compile(r"^\s*(-{0,2}[A-Za-z_][\w.-]*)(?:\s*[:=]\s*|\s+)(.*)$", re.S)
GIT_SHA_FRAGMENT = re.compile(r"#[0-9a-f]{40}$")
#: The https addresses that npm reads as a git repository; for any other one the text behind ``#`` pins nothing.
GIT_HOST = re.compile(r"https?://(?:www\.)?(?:github\.com|gitlab\.com|bitbucket\.org)/[^/?#]+/[^/?#]+/?(?:#|$)")
GIT_SHA_REVISION = re.compile(r"@[0-9a-f]{40}(?:#.*)?$")

# runner -> subcommand tokens that precede the package argument
NODE_RUNNERS = {"npx": [()], "pnpx": [()], "pnx": [()], "bunx": [()], "npm": [("exec",), ("x",)], "pnpm": [("dlx",)], "yarn": [("dlx",)], "bun": [("x",)]}
PY_RUNNERS = {"uvx": [()], "pipx": [("run",)], "uv": [("tool", "run")]}
CONTAINER_RUNNERS = {"docker", "podman", "nerdctl"}
#: The options of ``docker run`` and ``podman run``, by whether a value follows (Docker's CLI reference data and the podman-run manual).
CONTAINER_VALUE_FLAGS = set("""
--add-host --annotation --arch --attach --authfile --blkio-weight --blkio-weight-device --cap-add --cap-drop --cert-dir --cgroup-conf --cgroup-parent
--cgroupns --cgroups --chrootdirs --cidfile --conmon-pidfile --cpu-count --cpu-percent --cpu-period --cpu-quota --cpu-rt-period --cpu-rt-runtime
--cpu-shares --cpus --cpuset-cpus --cpuset-mems --creds --decryption-key --detach-keys --device --device-cgroup-rule --device-read-bps
--device-read-iops --device-write-bps --device-write-iops --dns --dns-opt --dns-option --dns-search --domainname --entrypoint --env --env-file
--env-merge --expose --gidmap --gpus --group-add --group-entry --health-cmd --health-interval --health-log-destination --health-max-log-count
--health-max-log-size --health-on-failure --health-retries --health-start-interval --health-start-period --health-startup-cmd
--health-startup-interval --health-startup-retries --health-startup-success --health-startup-timeout --health-timeout --hostname --hosts-file
--hostuser --image-volume --init-path --io-maxbandwidth --io-maxiops --ip --ip6 --ipc --isolation --kernel-memory --label --label-file --link
--link-local-ip --log-driver --log-opt --mac-address --memory --memory-reservation --memory-swap --memory-swappiness --mount --name --net --net-alias
--network --network-alias --oom-score-adj --os --passwd-entry --personality --pid --pidfile --pids-limit --platform --pod --pod-id-file --preserve-fd
--preserve-fds --publish --pull --rdt-class --requires --restart --retry --retry-delay --runtime --sched-policy --sdnotify --seccomp-policy --secret
--security-opt --shm-size --shm-size-systemd --stop-signal --stop-timeout --storage-opt --subgidname --subuidname --sysctl --systemd --timeout --tmpfs
--tz --uidmap --ulimit --umask --unsetenv --user --userns --uts --variant --volume --volume-driver --volumes-from --workdir -a -c -e -h -l -m -p -u -v
-w
""".split())
CONTAINER_SWITCHES = set("""
--detach --disable-content-trust --env-host --help --http-proxy --init --interactive --no-healthcheck --no-hostname --no-hosts --oom-kill-disable
--passwd --permissive --privileged --publish-all --quiet --read-only --read-only-tmpfs --replace --rm --rmi --rootfs --sig-proxy --tls-verify --tty
--unsetenv-all --use-api-socket -P -d -i -q -t
""".split())
NODE_PACKAGE_FLAGS, NODE_VALUE_FLAGS = ("-p", "--package"), ("--registry", "--cache", "--node-options", "-c", "--call", "-w", "--workspace", "--userconfig", "--prefix", "--loglevel",
                                                    "--cafile", "--globalconfig", "--script-shell", "--shell", "--logs-dir", "--init-module", "--scope", "-C", "--dir", "--cwd", "--filter")
PY_ADDING_FLAGS = ("--with", "-w", "--with-editable")
PY_PACKAGE_FLAGS = ("--from", "--spec", *PY_ADDING_FLAGS)
PY_VALUE_FLAGS = ("-p", "--python", "--index-url", "-i", "--index", "--default-index", "--extra-index-url", "--with-requirements", "--directory", "--project",
                  "--env-file", "--cache-dir", "--config-file", "--refresh-package", "--pip-args", "--backend", "-c", "--constraints", "--find-links", "-f", "--extra", "--group", "--no-group", "--only-group", "--package",
                  "--allow-insecure-host", "-b", "--build-constraints", "-C", "--color", "--config-setting", "--config-settings-package", "--exclude-newer",
                  "--exclude-newer-package", "--fork-strategy", "--index-strategy", "--keyring-provider", "--link-mode", "--no-binary-package", "--no-build-package",
                  "--no-build-isolation-package", "--no-editable-package", "--no-extra", "--no-sources-package", "--overrides", "-P", "--upgrade-package", "--upgrade-group",
                  "--prerelease", "--prerelease-package", "--python-platform", "--python-preference", "--reinstall-package", "--resolution", "--tls-ca-store", "--torch-backend")

#: ``name:tag``, ``registry/name`` or ``name@sha256:...``; no path, address or text with a space.
IMAGE_REFERENCE = re.compile(r"^(?![./~])(?!.*://)(?=[^\s]*[/:@])[^\s]+$")
URL_FIELDS = ("url", "serverUrl", "httpUrl")
SWITCH_FIELDS = ("disabled", "enabled", "inheritEnv", "inherit_env", "inheritEnvironment")
#: The fields of a server entry that the audit reads. Any other one is counted as not read.
READ_FIELDS = {"command", "args", "env", "environment", "headers", "envFile", "env_file", "envfile", *URL_FIELDS, *SWITCH_FIELDS}
#: What ``type`` says about a server, without ``-`` and ``_``.
TRANSPORT_TYPES = {"stdio", "local", "remote", "http", "sse", "streamablehttp", "ws", "websocket"}
#: The keys that could start a server, in any spelling, and what ``type`` calls something else.
SERVER_KEYS = {"command", "url", "serverurl", "httpurl"}
OTHER_TYPES = {"command", "prompt", "agent", "git", "svn", "hg", "vcs", "shell", "process"}
#: The one list of sections at the top level of a file that hold no MCP server, each with the clients whose own documentation or schema
#: says what stands there. What could start something in them is counted under the name written here; it is not audited.
OTHER_SECTIONS = frozenset((
    "author", "contributors", "maintainers", "bugs", "funding", "repository", "license", "licenses",  # package.json; author: also plugin.json
    "contributes",  # package.json of a VS Code extension
    "hooks",  # Claude Code settings and plugins, Cursor
    "lspServers", "monitors",  # Claude Code plugins
    "statusLine", "subagentStatusLine", "fileSuggestion", "footerLinksRegexes", "sandbox", "sshHostCommands",  # Claude Code settings
    "extraKnownMarketplaces", "strictKnownMarketplaces", "blockedMarketplaces",  # Claude Code settings: where plugins may come from
    "allowedMcpServers", "deniedMcpServers",  # Claude Code settings: patterns that servers are compared with, not servers
    "tasks", "launch", "configurations", "inputs", "json.schemas",  # VS Code tasks, launch, workspace and settings files
    "lsp", "formatter",  # Zed and opencode
    "languages", "agent_servers", "granted_extension_capabilities",  # Zed
    "identities", "enterprise",  # opencode
))
#: The names of blocks that hold MCP servers. Inside a section of the list above such a block is not read, and that is told.
SERVER_BLOCKS = {"mcpservers", "mcp_servers", "servers", "context_servers", "mcp.servers"}
#: Stands for an item of a list that is no text and no number. It is told as a wrong type and is never made text.
UNREAD_WORD = "\0"
PYTHON = re.compile(r"^python(?:\d(?:\.\d+)?)?$")
#: The only launcher words a report can hold.
LAUNCHERS = SHELLS | set(NODE_RUNNERS) | set(PY_RUNNERS) | CONTAINER_RUNNERS | {"node", "deno", "python", "java", "dotnet", "ruby", "php", "perl", "go", "env", "sudo"}


class ServersUnreadable(Exception):
    """A server block is there, but it is not an object, so its servers cannot be read."""


def extract_servers(document):
    """(label_suffix, name, entry) for every MCP server a JSON document declares, by the common shapes."""
    return read_document(document)[0]


def read_document(document):
    """``(servers, unread blocks, other sections, credential values in those sections)``. The servers come from the known places; an unread
    block is any other object that could start one. The third item is ``{name: count}`` for the sections of ``OTHER_SECTIONS``."""
    found, names = [], {}

    def add(suffix, name, entry):
        names[suffix, name] = names.get((suffix, name), 0) + 1
        if names[suffix, name] > 1:  # ``mcp.servers.x`` beside ``mcp.x``: two entries, so two labels
            suffix += f":block-{names[suffix, name]}"
        found.append((suffix, name, entry))

    def take(holder, key, suffix=""):
        if key not in holder:
            return
        block = holder[key]
        if not isinstance(block, dict):  # ``null`` too: a block that is there is never passed over
            raise ServersUnreadable
        for name in sorted(block):
            add(suffix, str(name), block[name])

    wrong = None
    if isinstance(document, dict):
        for key in ("mcpServers", "mcp_servers", "servers", "context_servers", "mcp.servers"):  # the last two: Zed, VS Code settings
            if key == "servers" and "openapi" in document and isinstance(document.get(key), list):  # the addresses of an API
                continue
            take(document, key)
        mcp = document.get("mcp")
        if isinstance(mcp, dict):
            take(mcp, "servers")
            take(mcp, "mcpServers")
            for name in sorted(mcp):  # opencode: ``mcp.<name>`` with a ``type``
                entry = mcp[name]
                if name not in ("servers", "mcpServers") and isinstance(entry, dict) and entry.get("type") in ("local", "remote"):
                    add("", str(name), entry)
        elif mcp:
            wrong = mcp
        projects = document.get("projects")
        if isinstance(projects, dict):  # per-project blocks are labelled by position: their keys are host paths
            for index, key in enumerate(sorted(projects), 1):
                block = projects[key]
                if isinstance(block, dict):
                    take(block, "mcpServers", f":project-{index}")
    return found, *_unread(document, [entry for _, _, entry in found if isinstance(entry, dict)], wrong)


def _empty(value):
    return value is None or value == [] or value == {} or isinstance(value, str) and not value.strip()


def _server_keys(node, entries):
    """The keys of ``node`` that could start a server, in any spelling. A key whose value was read as a server is that server's name."""
    return [key for key, value in node.items() if key.casefold() in SERVER_KEYS and not _empty(value) and id(value) not in entries]


def _understood(node, key):
    """Whether the audit can read what stands under ``key`` of a server entry."""
    value = node[key]
    if key != "command":
        return key in URL_FIELDS and isinstance(value, str)
    if isinstance(value, dict):  # Zed wrote ``{"path": ..., "args": ..., "env": ...}``
        return isinstance(value.get("path"), str)
    return isinstance(value, str) or isinstance(value, list) and all(_strings(item) is not None for item in value)


def _own_commands(document):
    """Whether ``command`` at the top level is opencode's table of prompts, ``{"build": {"template": ...}}``, and not a program."""
    block = document.get("command")
    return isinstance(document.get("mcp"), dict) and isinstance(block, dict) and all(isinstance(value, dict) for value in block.values())


def _credentials(node):
    """The credential values of an object that is not audited. They only serve to keep them out of the report's names."""
    return inspect_server("", "", as_entry(node))[2] | _scan_pairs([(key, value, key) for key, value in node.items()], "env", [])[1]


def _unread(document, servers, wrong):
    """``(blocks, sections, values)``: every object at any depth that could start a server and was not read as one, how many of them stand in
    each section that holds no servers, and the credentials there. ``wrong``: an ``mcp`` block of a wrong type."""
    entries = {id(entry) for entry in servers}
    commands = [entry["command"] for entry in servers if isinstance(entry.get("command"), dict)]
    # ``env`` and ``headers`` of a server were read: their keys are the names of variables. What stands under them is walked.
    maps = {id(holder.get(key)) for holder in (*servers, *commands) for key in ("env", "environment", "headers") if isinstance(holder.get(key), dict)}
    openapi = isinstance(document, dict) and ("openapi" in document or "swagger" in document)
    found = [] if wrong is None else [wrong]
    sections, values = {}, set()
    names = OTHER_SECTIONS | {"command"} if isinstance(document, dict) and _own_commands(document) else OTHER_SECTIONS
    todo = [(document, None)]
    while todo:  # no recursion: a file can be nested deeply
        node, section = todo.pop()
        if isinstance(node, list):
            todo += [(item, section) for item in node[::-1]]
        if not isinstance(node, dict):
            continue
        blocks = [key for key, value in node.items() if section and key.casefold() in SERVER_BLOCKS and not _empty(value)]
        found += [node[key] for key in blocks]
        todo += [(value, key if node is document and key in names else None if key in blocks else section) for key, value in list(node.items())[::-1]]
        keys = [] if id(node) in maps else _server_keys(node, entries)
        if section:
            values |= _credentials(node)
            if keys:
                sections[section] = sections.get(section, 0) + 1
            continue
        if node is document and "command" in names:
            keys = [key for key in keys if key != "command"]
        if not keys:
            continue
        if id(node) in entries:
            if not all(_understood(node, key) for key in keys):
                found.append(node)
        elif not _another_thing(node) and not (openapi and all(key.casefold() == "url" for key in keys)):
            found.append(node)
    return found, dict(sorted(sections.items())), values


def _transport_type(value):
    return isinstance(value, str) and value.lower().replace("-", "").replace("_", "") in TRANSPORT_TYPES


def _another_thing(node):
    """A hook, a repository or a task says so in ``type``."""
    return isinstance(node.get("type"), str) and node["type"].lower() in OTHER_TYPES


def as_entry(node):
    """``node`` with the known fields in their own spelling, so that the credentials of an unread block are found."""
    known = {name.casefold(): name for name in READ_FIELDS}
    return {known.get(key.casefold(), key): value for key, value in node.items()}


def _flat(entry):
    """``(entry, fields lost)``. A ``command`` written as an object with ``path``, ``args`` and ``env``, as Zed did, takes the flat form."""
    command = entry.get("command")
    if not (isinstance(command, dict) and isinstance(command.get("path"), str)):
        return entry, 0
    flat, lost = {**entry, "command": command["path"]}, len(set(command) - {"path", "args", "env"})
    for key in ("args", "env"):
        if key in command:
            lost += entry.get(key) not in (None, command[key])
            flat[key] = command[key]
    return flat, lost


def _unread_fields(entry):
    count = 0
    for key, value in entry.items():
        if key == "type":
            count += not _transport_type(value)
        elif key == "source":  # Zed once wrote where a server came from
            count += value not in ("custom", "extension")
        else:
            count += key not in READ_FIELDS or key in SWITCH_FIELDS and not isinstance(value, (bool, type(None)))
    return count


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


def _list_words(items, location, findings):
    words = []
    for number, item in enumerate(items, 1):
        text = _strings(item)
        if text is None:
            findings.append(_finding("low", "MALFORMED_ENTRY", location, f"item[{number}]", "wrong-type"))
        words.append(UNREAD_WORD if text is None else text)
    return words


def _pairs(block):
    """``env`` or ``headers`` as ``(name, value, label for the report)``; None when it is neither an object nor a list.
    An item of a list is a text that holds the value too, or an object with ``name`` and ``value``; its label is its position."""
    if isinstance(block, list):
        pairs = []
        for number, item in enumerate(block, 1):
            pairs.append(_item(item, f"item[{number}]"))
            more = [value for key, value in item.items() if key not in ("name", "value")] if isinstance(item, dict) and "name" in item else []
            if any(isinstance(value, (dict, list)) for value in more):
                pairs.append(("", more, f"item[{number}]"))  # told as a wrong type
        return pairs
    return [] if block is None else [(str(k), block[k], str(k)) for k in sorted(block, key=str)] if isinstance(block, dict) else None


def _item(item, label):
    if isinstance(item, str):
        found = LIST_ITEM.match(item)
        return (*(found.groups() if found else (item, item)), label)
    if isinstance(item, dict) and isinstance(item.get("name"), str):
        return item["name"], item.get("value"), label
    return "", [item], label  # not a setting: told as a wrong type, and the other items are still read


class _Object(list):
    """A JSON object as its pairs, so that a name which stands twice loses no value."""


def _one_level(text):
    """``(name, text)`` for what a value holds: the query of an address, the texts of a JSON text, the parts of a connection string."""
    text = secrets.expand_defaults(text).strip()
    if ANY_ADDRESS.match(text):
        for pair in text.partition("#")[0].partition("?")[2].split("&"):
            name, _, value = (unquote(part.replace("+", " ")) for part in pair.partition("="))
            yield name, value
    elif text.startswith(("{", "[")):
        try:
            todo = [("", json.loads(text, object_pairs_hook=_Object))]
        except (ValueError, RecursionError):
            return
        while todo:
            name, node = todo.pop()
            if isinstance(node, _Object):
                todo += node
            elif isinstance(node, list):
                todo += [(name, item) for item in node]
            elif isinstance(node, str):  # not a number: ``maxTokens`` is no secret
                yield name, node
    elif ";" in text and "=" in text:  # ``Server=x;Password=y``
        for name, value in _connection_parts(text):
            yield "password" if CONNECTION_SECRET.search(name) else "", next(filter(secrets.is_reference, secrets.unwrapping(value)), secrets.unwrapped(value))


def _connection_parts(text):
    """``(name, raw value)`` for each part of a connection string; none when the text is no such string: every part is ``name=value``, and one
    name at least is known from connection strings. A ``;`` inside quotes or braces separates nothing."""
    parts, at, known, ends, last_value, rests = [], 0, False, {}, 0, 0
    while at < len(text):
        end = text.find(";", at) % (len(text) + 1)
        equals = text.find("=", at, end)
        if equals < 0:
            piece = text[at:end].strip()
            # behind a known name it is a remark, as in "Server=x;Password=y; # prod", or one word: a switch, or the rest of a value with a ";" in it
            if piece and not (known and piece.startswith(("#", "--", "//"))):
                if not known or re.search(r"[\s(]", piece):  # "server.start(token)" is a program
                    return []
                rests += 1
                if parts and rests <= 4 and not secrets.is_reference(parts[-1][1]):
                    parts.append((parts[-1][0], text[last_value:end].strip()))
            at = end + 1
            continue
        name, start = text[at:equals].strip(), equals + 1
        if not CONNECTION_NAME.match(name):
            if known and "(" not in name:
                at = end + 1
                continue
            return []
        while text[start:start + 1].isspace():
            start += 1
        closing = {'"': '"', "'": "'", "{": "}"}.get(text[start:start + 1])
        plain = text[start:end].strip()
        whole = plain[1:].endswith(closing or "\0") and any(map(secrets.is_reference, secrets.unwrapping(plain)))  # ``{{P}}`` ends where it seems to
        if closing and not whole and len(text) <= 100_000:  # as in ``_split``: quotes are not read in a longer text
            last = _closed(text, closing, start + 1, ends)
            after = text.find(";", last) % (len(text) + 1)
            if last > 0 and not text[last + 1:after].strip():
                end = after
        value, last_value, rests = text[start:end].strip(), start, 0
        parts.append((name, value))
        # ``PWD=/tmp;HOME=/x`` are two settings of a shell: a password that looks like a path makes no connection string by itself
        known = known or re.sub(r"[ _-]", "", name.casefold()) in CONNECTION_FIELDS and not (CONNECTION_SECRET.search(name) and re.match(r"[/~$]|[A-Za-z]:\\", value))
        at = end + 1
    return parts if known else []


def _closed(text, closing, start, ends):
    """The place of the ``closing`` sign, -1 when there is none; two of them in a row stand for the sign itself. ``ends``: what is known already."""
    first = place = text.find(closing, start)
    if first < 0 or (closing, first) in ends:
        return ends.get((closing, first), -1)
    while place >= 0 and text[place + 1:place + 2] == closing:
        place = text.find(closing, place + 2)
    ends[closing, first] = place
    return place


def _as_client_reads(url):
    """A web address as the URL standard of Node and browsers has it: ``\\`` is ``/``, and how many of them stand there does not matter."""
    text = re.sub(r"[\t\n\r]", "", url).strip("".join(map(chr, range(33))))
    found = WEB_SCHEME.match(text)
    if not found:
        return url
    head, mark, tail = re.match(r"([^?#]*)([?#]?)(.*)", text[found.end():], re.S).groups()
    return found.group(1) + "://" + head.replace("\\", "/") + mark + tail


def _held_secrets(value):
    """The credentials inside a value that is itself a structure, also one structure inside another. Every scanner asks here."""
    read = _as_client_reads(value)
    found = [read] if read != value and secrets.shape_class(read) and not secrets.shape_class(value) else []
    if "{" not in value and "[" not in value and "://" not in value and ";" not in value:  # no structure: most values, and quickly
        return found
    todo = [(value, 0)]
    while todo:
        value, depth = todo.pop()
        for name, text in _one_level(value):
            if text and (secrets.shape_class(text) or secrets.secret_named(name) and not secrets.is_reference(text) and not secrets.only_references(text)):
                found.append(text)
            if depth < 3:
                todo.append((text, depth + 1))
    return found


def _loopback(host):
    """Whether a host name in small letters is this machine, also as ``localhost.`` and as ``127.1`` or ``0x7f000001``, which clients accept."""
    host = host.removesuffix(".")
    try:
        if NUMBER_ADDRESS.match(host):
            parts = [int(part, 16 if part.startswith("0x") else 8 if part.startswith("0") else 10) for part in host.split(".")]
            return (parts[0] >> 24 if len(parts) == 1 else parts[0]) == 127
        return host == "localhost" or host in HOST_OF_THE_CONTAINER or ipaddress.ip_address(host).is_loopback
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
        if location != "headers" and ADDRESS_OPTION.search(name) and not NAMES_A_SCHEMA.search(name) and not W3C_NAME.match(value) \
                and (scheme := _unencrypted(value)):
            findings.append(_finding("medium", "REMOTE_NO_TLS", location, key, scheme))  # a setting is no proof of a connection
        held = _held_secrets(value)
        shape = next(filter(None, map(secrets.shape_class, [value, *held])), None)
        if shape:
            findings.append(_finding("high", "SECRET_SHAPED_LITERAL", location, key, shape))
        elif held or secrets.secret_named(name) and not (key.startswith("item[") and name == value):
            findings.append(_finding("medium", "SECRET_NAMED_LITERAL", location, key))
        elif secrets.high_entropy(value):
            findings.append(_finding("medium", "HIGH_ENTROPY_LITERAL", location, key))
        else:
            continue
        literals.update((value, *held))
    return references, literals


def _split_assignments(argv, findings):
    """``NAME=value`` words in front of a command are settings, not the command. Returns the argv without them and the credential values."""
    literals, number = set(), 0
    while number < len(argv) and ASSIGNMENT.match(argv[number]):
        name, value = ASSIGNMENT.match(argv[number]).groups()
        number += 1
        literals |= _scan_pairs([(name, value, f"setting[{number}]")], "command", findings)[1]
    return argv[number:], literals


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
    _add_once(inner, key, findings, start)
    return literals


def _add_once(inner, key, findings, start):
    """What was found inside one argument stands at its position, and each kind counts once."""
    for finding in inner:
        finding = {**finding, "key": key}
        if finding not in findings[start:]:
            findings.append(finding)


def _script_commands(script, windows):
    """The commands of a shell script, each as its words. What is filled in at run time stands as ``<sub>``, which is a reference."""
    script = script.replace("\\\n", " ")
    script = WINDOWS_PROGRAM.sub(r'\1"\2"', script)
    for _ in range(4):  # ``$(a $(b))``
        script, count = SUBSTITUTION.subn("<sub>", script)
        if not count:
            break
    if len(script) <= 100_000:  # as in ``_split``: quotes are not read in a longer text
        lexer = shlex.shlex(script, posix=True, punctuation_chars=SHELL_OPERATORS)
        lexer.whitespace, lexer.whitespace_split, lexer.commenters = " \t\r", True, ""
        if windows:
            lexer.escape = ""  # a backslash is a part of a path there
        try:
            return _at_operators(list(lexer))
        except ValueError:
            pass
    return _at_operators([word.strip("\"'") for word in re.split(r"([;&|()\n])|[ \t\r]+", script) if word])


def _at_operators(words):
    commands: list = [[]]
    for word in words:
        if word and not word.strip(SHELL_OPERATORS):
            commands.append([])
        elif commands[-1] or word not in SHELL_PREFIXES:
            commands[-1].append(word)
    return [command for command in commands if command]


def _exec_flag(shell, word):
    """Whether a command text stands behind this option of ``shell``. Ask only for a word among its own options: see ``_own_script``."""
    low = word.lower().replace("--", "-", 1) if shell in ("powershell", "pwsh") else word.lower()
    if shell == "cmd":  # ``/d/s/c`` in one word, and ``/r``, an old name of ``/c``
        return bool(re.match(r"(?:/[a-z](?::\w+)?)*/[ckr]", low))
    if shell in WINDOWS_SHELLS:  # the start of a name stands for the name
        return low[:1] in ("-", "/") and len(low) > 1 and (
            low[1:] in ("cwa", "ec") or any(name.startswith(low[1:]) for name in ("command", "encodedcommand", "commandwithargs")))
    return bool(SHELL_CLUSTER.match(word)) or word == "--command" or shell == "fish" and word in ("-C", "--init-command")


def _own_script(argv, at, kind):
    """``(whether a command text is asked for, its place or None, where to read on)`` for the shell, ``env`` or package runner at ``at``. Its options
    end at the first word that is neither an option nor the value of one: what follows belongs to that script or program. Behind an option of a shell
    that we do not know, one word may be its value, unless it names a script file. An option that asks for a text is never the value of another."""
    asked, windows = False, kind in WINDOWS_SHELLS
    for place in range(at + 1, len(argv)):
        word, before = argv[place], argv[place - 1]
        asks = not secrets.secret_named(word) and (
            bool(re.match(r"(?:-[0iv]*S|--split-string)$", word)) if kind == "env" else word in ("-c", "--call") if kind in NODE_RUNNERS
            else _exec_flag(kind, word))
        value = place > at + 1 and not asks and (
            before in NODE_VALUE_FLAGS + NODE_PACKAGE_FLAGS and before not in ("-c", "--call") if kind in NODE_RUNNERS
            else before in WRAPPER_VALUE_FLAGS if kind == "env"
            else before[:1] in ("-", "/") and not WINDOWS_SWITCH.match(before) and not SCRIPT_FILE.search(word) if windows
            else before in SHELL_VALUE_OPTIONS or bool(re.match(r"[-+][A-Za-z]*[oO]$", before)))
        if asked and (windows or not value and word[:1] not in ("-", "+")):
            return True, place, place
        if value:
            continue
        if word[:1] not in ("-", "+") and not (word[:1] == "/" and (kind == "cmd" or windows and word[1:].isalpha())):
            if kind == "env" and ASSIGNMENT.match(word) or kind in NODE_RUNNERS and word in ("exec", "x", "dlx"):
                continue
            if place > at + 1 and kind in SHELLS and not windows and not SCRIPT_FILE.search(word) and before[:1] in ("-", "+") and "=" not in before \
                    and before not in SHELL_SWITCHES and not (FISH_SWITCHES if kind == "fish" else SHORT_SWITCHES).match(before):
                continue
            return asked, None, place
        if windows and kind != "cmd" and re.match(r"--?f(?:i(?:le?)?)?$", word, re.I):  # behind ``-File`` stands the script
            return asked, None, place + 1
        asked = asked or asks
        if word == "--" and not asked and not windows and kind not in NODE_RUNNERS:
            return asked, None, place + 1
    return asked, None, len(argv)


def _scripts(argv):
    """``{place of a command text: what runs it}``."""
    found, at = {}, 0
    while at < len(argv):
        option, sep, value = argv[at].partition("=")
        entry = at > 0 and argv[at - 1] == "--entrypoint" or bool(sep) and option == "--entrypoint"
        kind = _launcher([value if sep and entry and option == "--entrypoint" else argv[at]])
        if entry and kind in SHELLS and (images := _images(argv[at + 1:])):
            at += 1 + images[-1]  # the options of the shell that starts in a container stand behind the image
        if kind not in SHELLS and kind != "env" and kind not in NODE_RUNNERS:
            at += 1
            continue
        _, place, at = _own_script(argv, at, kind)
        while place is not None:
            found[place] = kind
            at = place + (kind not in WINDOWS_SHELLS)  # there the text goes on in the next words, and can itself start with a shell
            if kind != "fish":
                break
            _, place, at = _own_script(argv, place, kind)  # ``fish -C TEXT -c TEXT`` runs both
    return found


def _scan_args(argv, findings, depth=0):
    """Arguments after the launcher. A known shape, a flag or a ``NAME=value`` named like a secret is a finding by position, counted from 1.
    Returns the credential values."""
    literals, pending, scripts = set(), False, _scripts(argv)

    for index, arg in enumerate(argv):
        if index == 0:
            continue
        waited, pending = pending, False
        if arg == UNREAD_WORD:
            continue
        start = len(findings)  # what follows from here belongs to this argument
        if depth < 4 and index in scripts:  # a script: each command is read by itself
            shape, inner = secrets.shape_class(arg), []
            if shape:
                findings.append(_finding("high", "SECRET_SHAPED_LITERAL", "args", f"args[{index}]", shape))
                literals.add(arg)
            for words in _script_commands(arg, scripts[index] in WINDOWS_SHELLS):
                literals |= _scan_args(["", *words], inner, depth + 1)
            _add_once(inner, f"args[{index}]", findings, start)
            continue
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
            if scheme := _unencrypted(address):
                plain = _finding("high", "REMOTE_NO_TLS", "args", f"args[{index}]", scheme)
                if plain not in findings[start:]:
                    findings.append(plain)
        inside = value if sep and not ANY_ADDRESS.match(arg) and (ARG_NAME.match(name) or ANY_ADDRESS.match(value)) else arg
        held = _held_secrets(inside) or (_held_secrets(arg) if ";" in arg and not arg.startswith("-") else [])
        shape = secrets.shape_class(arg) or next(filter(None, map(secrets.shape_class, held)), None)
        if shape:
            findings.append(_finding("high", "SECRET_SHAPED_LITERAL", "args", f"args[{index}]", shape))
            label = HEADER_ARG.match(arg)  # only the value: its label is an ordinary name on another server
            literals.add(value if sep and value and ARG_NAME.match(name) else label.group(2) if label and not label.group(2).startswith("//") else arg)
            literals.update(held)
            continue
        if held:
            _add_once([_finding("medium", "SECRET_NAMED_LITERAL", "args")], f"args[{index}]", findings, start)
            literals.update(held)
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
            pending = last.startswith("-") and not (sep and ARG_NAME.match(name)) and secrets.secret_named(last) and not last.endswith("-stdin")
            continue
        if named and value and not secrets.is_reference(value):
            _add_once([_finding("medium", "SECRET_NAMED_LITERAL", "args")], f"args[{index}]", findings, start)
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


def _container_option(arg):
    """Whether the option takes the next word as its value; None for an option that we do not know."""
    if "=" in arg or arg == "--" or arg in CONTAINER_SWITCHES:
        return False
    if arg in CONTAINER_VALUE_FLAGS or secrets.secret_named(arg):
        return True
    if not arg.startswith("--"):  # ``-it``, ``-p8080:80``, ``-itp``
        for at, letter in enumerate(arg[1:], 1):
            if f"-{letter}" in CONTAINER_VALUE_FLAGS:
                return at == len(arg) - 1
            if f"-{letter}" not in CONTAINER_SWITCHES:
                return None
        return False
    return None


def _images(args):
    """The place of the word of ``docker run`` that is the image. Behind an option that we do not know it can be the option's value, so the next word
    that looks like an image reference is judged as well: a value must not make a launch look pinned."""
    found, index, unsure = [], 0, False
    while index < len(args):
        arg = args[index]
        if arg.startswith("-"):
            takes = _container_option(arg)
            unsure = takes is None
            index += 2 if takes else 1
            continue
        if not found or IMAGE_REFERENCE.match(arg):
            found.append(index)
        if not unsure or len(found) > 1:
            break
        index, unsure = index + 1, False
    return found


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


def _env_words(argv):
    """``env -S 'npx -y x'`` with the words of the text in the place of the option."""
    for at in range(1, len(argv)):
        word = argv[at]
        if argv[at - 1] in WRAPPER_VALUE_FLAGS:
            continue
        if not word.startswith("-") and not ASSIGNMENT.match(word):
            break
        found = re.match(r"(?:-[0iv]*S|--split-string(?:=|$))(.*)", word, re.S)
        if found:
            text, rest = (found.group(1), argv[at + 1:]) if found.group(1) else (" ".join(argv[at + 1:at + 2]), argv[at + 2:])
            return [argv[0], *argv[1:at], *_split(text), *rest]
    return argv


def _behind_wrapper(argv):
    """``argv`` without the ``env`` or ``sudo`` in front."""
    return _behind_settings((_env_words(argv) if _launcher(argv) == "env" else argv)[1:], options=True)


def _inner_commands(argv, launcher):
    """The commands that a package runner or a container starts, each as its words."""
    if launcher in NODE_RUNNERS:  # only options of the runner: what stands behind the package is the package's own
        texts = [argv[at] for at, runner in _scripts(argv).items() if runner in NODE_RUNNERS]
        for at, word in enumerate(argv[1:], 1):
            if not word.startswith("-") and word not in ("exec", "x", "dlx") and argv[at - 1] not in NODE_VALUE_FLAGS + NODE_PACKAGE_FLAGS:
                break
            texts += [word.partition("=")[2]] if word.startswith("--call=") else []
        return [words for text in texts for words in _script_commands(text, False)]
    if launcher not in CONTAINER_RUNNERS or "run" not in argv[1:]:
        return []
    args = argv[argv.index("run") + 1:]
    images = _images(args)
    if not images:
        return []
    at = images[-1]
    return [_values(args[:at], "--entrypoint")[-1:] + args[at + 1:]]


def _commands(argv, depth=0):
    """The commands that ``argv`` starts: itself, what stands behind ``env``, ``cmd /c`` and ``sh -c``, and what ``npx -c`` or a container runs."""
    for _ in range(4):
        launcher = _launcher(argv)
        if launcher in ("env", "sudo"):
            rest = _behind_wrapper(argv)
        elif launcher in SHELLS:
            places, windows = _scripts(argv), launcher in WINDOWS_SHELLS
            texts = [[argv[at]] for at in places if places[at] == "fish"] if launcher == "fish" else [argv[at:] for at in list(places)[:1]]
            if not texts or depth > 3:
                return [argv]
            # ``cmd /c a b`` is one command line in several words; ``sh -c a b`` runs ``a`` only
            parts = [part for rest in texts for part in (_at_operators(rest) if windows and len(rest) > 1 else _script_commands(rest[0], windows))]
            return [command for part in parts if _behind_settings(part) for command in _commands(_behind_settings(part), depth + 1)] or [argv]
        else:
            break
        rest = _behind_settings(rest)
        if not rest:
            break
        argv = rest
    inner = map(_behind_settings, _inner_commands(argv, _launcher(argv)) if depth <= 3 else [])
    return [argv, *(command for words in inner if words for command in _commands(words, depth + 1))]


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


def _local_path(spec):
    """A path on this machine in any system: ``./x``, ``..\\x``, ``C:\\x``, ``C:x`` or ``\\\\host\\share``. It is not a registry launch."""
    return spec in (".", "..") or spec.startswith(("./", "../", "/", "~", ".\\", "..\\", "\\")) or bool(re.match(r"^[A-Za-z]:", spec))


def _node_pin(spec):
    if _local_path(spec):
        return None
    if spec.startswith(("git+", "http://", "https://", "github:")):
        git = spec.startswith(("git+", "github:")) or GIT_HOST.match(spec)
        return None if git and GIT_SHA_FRAGMENT.search(spec) else "unpinned-url"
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
    if _local_path(spec):
        return None
    if "://" in spec:
        return None if "git+" in spec and GIT_SHA_REVISION.search(spec) else "unpinned-url"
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
    found = {(_launcher(command), pin) for command in _commands(argv) for pin in _pins(command) if pin}
    for launcher, pin in sorted(found):
        findings.append(_finding("low" if pin == "tag-not-digest" else "medium", "UNPINNED_LAUNCH", "command", launcher, pin))


def _pins(argv):
    """What is wrong with the version of each package that one command starts."""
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
                return []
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
        args = argv[argv.index("run") + 1:]
        pins = [_image_pin(args[at]) for at in _images(args) if args[at]]
    return pins


def _pipes_to_shell(text):
    """Whether the command behind a ``|`` is a shell, also behind settings, ``env`` and ``sudo``. Word by word, so that no input can make it slow."""
    for part in re.split(r"(?<!\|)\|&?(?!\|)", text)[1:]:  # not ``||``, which means "or"
        words = _behind_settings(part.split())
        for _ in range(4):
            if _launcher(words) not in ("env", "sudo"):
                break
            words = _behind_settings(words[1:], options=True)
        first = words[0].rstrip(";&)}'\"") if words else ""
        if words and (SHELL_WORD.match(words[0]) or _launcher([first]) in SHELLS or first.lower() in EVALUATORS):
            return True
    return False


def _shell_wrapped(argv, launcher, raw_command, findings):
    outer = argv
    for _ in range(4):  # what stands in front of the shell does not matter
        if _launcher(outer) not in ("env", "sudo") or len(outer) < 2:
            break
        outer = _behind_wrapper(outer)
    shell = _launcher(outer) in SHELLS and _own_script(outer, 0, _launcher(outer))[0]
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


def _unencrypted(text):
    """``http`` or ``ws`` when ``text`` is such an address to another machine. When one of its two readings leaves this machine, it counts."""
    address = secrets.expand_defaults(text)
    read = _as_client_reads(address)
    return read.partition(":")[0].lower() if read.lower().startswith(("http://", "ws://")) and (_plain_remote(address) or _plain_remote(read)) else ""


def _scan_url(url, findings):
    """``(kind of host, credential values)``. The host itself is not returned: it is part of the address, not a name."""
    literals, seen = set(), len(findings)

    def found(severity, klass, place, value, detail=None):
        findings.append(_finding(severity, klass, "url", place, detail))
        literals.add(value)

    if secrets.is_reference(url) and not secrets.shape_class(url):
        return "UNRESOLVED_REFERENCE", literals
    url = secrets.expand_defaults(url)
    read = _as_client_reads(url)
    other: list = []
    if read != url:  # the credentials as the other reading has them
        literals |= _scan_url(read, other)[1]
    # By patterns of its own, because an address that cannot be read (``:${PORT}``) can hold a credential as well.
    parts = re.match(r"^(?:(?:([A-Za-z][A-Za-z0-9+.-]*):)?//)?(?:([^/?#]*)@)?([^/?#]*)([^?#]*)(?:\?([^#]*))?(?:#(.*))?$", url, re.S)
    if parts:
        _scheme, login, _place, path, query, fragment = (part or "" for part in parts.groups())
        user, _, password = login.partition(":")
        if password and not secrets.only_references(password):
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
            elif held := _held_secrets(value):
                found("medium", "SECRET_NAMED_LITERAL", f"query[{number}]", value)
                literals.update(held)
        scheme = read.partition(":")[0].lower()
        if scheme in ("http", "ws") and (_plain_remote(url) or _plain_remote(read)):  # when one of the two readings leaves this machine, it counts
            findings.append(_finding("high", "REMOTE_NO_TLS", "url", detail=scheme))
    if secrets.shape_class(url) and len(findings) == seen and not re.match(r"^[^/?#]*//[^/?#@]*:\d+[?#]", url):  # a port and an ``@`` behind it are no login
        found("high", "SECRET_SHAPED_LITERAL", "address", url, secrets.shape_class(url))
    findings += [finding for finding in other if "SECRET" in finding["class"] and finding not in findings]
    malformed = not FULL_ADDRESS.match(url) and not secrets.starts_with_reference(url)
    try:
        hosts = [(urlsplit(form).hostname or "").lower() for form in (url, read)]
        host = next((name for name in hosts if name and not _loopback(name)), hosts[0])
        _ = urlsplit(url).port  # raises ValueError on a malformed port
    except ValueError:
        host, malformed = None, True
    if malformed:
        findings.append(_finding("low", "MALFORMED_URL", "url"))
    if host is None:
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
        row["unread_fields"] = 0
        return row, findings, set()
    entry, lost = _flat(entry)
    unread = lost + _unread_fields(entry)
    command, args = entry.get("command"), entry.get("args")
    env, more_env, headers = (_pairs(entry.get(key)) for key in ("env", "environment", "headers"))  # ``environment``: opencode
    env = None if env is None or more_env is None else env + more_env
    unread += sum(len(set(item) - {"name", "value"}) for key in ("env", "headers") if isinstance(entry.get(key), list)
                  for item in entry[key] if isinstance(item, dict) and "name" in item)
    if isinstance(args, str):
        args = _split(args)
    if not isinstance(args, (list, type(None))) or env is None or headers is None or not isinstance(command, (str, list, type(None))) \
            or any(not isinstance(entry.get(key), (str, type(None))) for key in URL_FIELDS):
        findings.append(_finding("low", "MALFORMED_ENTRY", "entry", detail="wrong-type"))
    args = _list_words(args, "args", findings) if isinstance(args, list) else []
    if isinstance(command, list):
        command = _list_words(command, "command", findings)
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
            argv = ([command] if whole else first) + args
        else:
            argv = _split(command)
    elif isinstance(command, list):
        argv = command + args
    unread += bool(args) and not argv  # arguments without a program are not scanned
    urls = [entry[k].strip() for k in URL_FIELDS if isinstance(entry.get(k), str)]
    argv, literals = _split_assignments(argv, findings)
    launcher = _launcher(argv)
    host = None
    if argv and ANY_ADDRESS.match(argv[0]):  # no program: nothing is started, so it must not pass in silence
        findings.append(_finding("low", "MALFORMED_ENTRY", "command", detail="address-as-command"))
        literals |= _scan_url(argv[0], [])[1]  # only so that a password in it shows up in no name
    for url in dict.fromkeys(urls):
        if not url:  # the field is there, and there is no address in it
            findings.append(_finding("low", "MALFORMED_URL", "url"))
            continue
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
        _unpinned([word for word in argv if word != UNREAD_WORD], findings)
    _broad_env(entry, env, argv, findings)
    transport = "remote" if urls else ("stdio" if argv else "unknown")
    if transport == "unknown":
        findings.append(_finding("low", "MALFORMED_ENTRY", "entry", detail="no-command-or-url"))
    klass = "browser_connector" if BROWSER_RE.search(name) else "mcp_server"
    row = _row(source, name, klass, tier, transport, launcher, host, entry.get("disabled") is True or entry.get("enabled") is False,
               references, findings)
    row["unread_fields"] = unread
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
