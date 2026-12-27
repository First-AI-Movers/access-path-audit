"""MCP server configuration audit. Reads structure; never prints, stores or returns a value."""
from __future__ import annotations

import posixpath
import re
import shlex
from urllib.parse import parse_qsl, urlsplit

from . import secrets

SEVERITY_WEIGHT = {"high": 3, "medium": 2, "low": 1, "info": 0}
MCP_TIER_WEIGHT = {"T0": 0, "T1": 1, "T2": 2, "T3": 4}
UNRATED_PRIVILEGE = 4  # an unrated surface is ranked as the widest, never as free
ENV_BREADTH_THRESHOLD = 8
BROWSER_RE = re.compile(r"browser|chrome|computer-use|playwright|puppeteer|selenium", re.I)
SHELLS = {"sh", "bash", "zsh", "dash", "ash", "ksh", "fish", "cmd", "powershell", "pwsh"}
SHELL_EXEC_FLAGS = {"-c", "-lc", "-ic", "-ilc", "/c", "/k", "-command", "-encodedcommand"}
PIPE_TO_SHELL = re.compile(r"\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ash|ksh|fish)\b")
SHELL_META = re.compile(r"[;&|`]|\$\(|&&|\|\|")
LOOPBACK = {"localhost", "127.0.0.1", "::1", "[::1]"}
EXACT_SEMVER = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
SAFE_NAME = re.compile(r"^[@A-Za-z0-9._/-]+$")
GIT_SHA_FRAGMENT = re.compile(r"#[0-9a-f]{40}$")

# runner -> subcommand tokens that precede the package argument
NODE_RUNNERS = {"npx": (), "bunx": (), "npm": ("exec",), "pnpm": ("dlx", "exec"), "yarn": ("dlx",), "bun": ("x",)}
PY_RUNNERS = {"uvx": (), "pipx": ("run",), "uv": ("tool", "run")}
CONTAINER_RUNNERS = {"docker", "podman", "nerdctl"}
CONTAINER_VALUE_FLAGS = {
    "-e", "--env", "-v", "--volume", "--name", "-p", "--publish", "--env-file", "-w", "--workdir", "-u", "--user",
    "--network", "--net", "--mount", "--entrypoint", "-l", "--label", "--platform", "--memory", "-m", "--cpus",
    "--add-host", "--cap-add", "--cap-drop", "--pull", "--restart",
}


def extract_servers(document):
    """(label_suffix, name, entry) for every MCP server a JSON document declares, by the common shapes."""
    found = []

    def take(block, suffix=""):
        if isinstance(block, dict):
            for name in sorted(block):
                found.append((suffix, str(name), block[name]))

    if not isinstance(document, dict):
        return found
    for key in ("mcpServers", "mcp_servers", "servers"):
        take(document.get(key))
    mcp = document.get("mcp")
    if isinstance(mcp, dict):
        take(mcp.get("servers"))
        take(mcp.get("mcpServers"))
    projects = document.get("projects")
    if isinstance(projects, dict):  # per-project blocks are labelled by position: their keys are host paths
        for index, key in enumerate(sorted(projects), 1):
            block = projects[key]
            if isinstance(block, dict):
                take(block.get("mcpServers"), f":project-{index}")
    return found


def _finding(severity, klass, location, key=None, detail=None):
    out = {"severity": severity, "class": klass, "location": location}
    if key is not None:
        out["key"] = key
    if detail is not None:
        out["detail"] = detail
    return out


def _strings(value):
    return value if isinstance(value, str) else None


def _scan_pairs(pairs, location, findings):
    """Env or header pairs: classify each value by shape, by its key name, by entropy. Returns reference count."""
    references = 0
    for key in sorted(pairs, key=str):
        value = _strings(pairs[key])
        key = str(key)
        if value is None or value == "":
            continue
        if secrets.is_reference(value):
            references += 1
        elif secrets.shape_class(value):
            findings.append(_finding("high", "SECRET_SHAPED_LITERAL", location, key, secrets.shape_class(value)))
        elif secrets.secret_named(key):
            findings.append(_finding("medium", "SECRET_NAMED_LITERAL", location, key))
        elif secrets.high_entropy(value):
            findings.append(_finding("medium", "HIGH_ENTROPY_LITERAL", location, key))
    return references


def _scan_env_assignment(assignment, findings):
    key, _, value = assignment.partition("=")
    if not key or not value or secrets.is_reference(value):
        return
    if secrets.shape_class(value):
        findings.append(_finding("high", "SECRET_SHAPED_LITERAL", "args", key, secrets.shape_class(value)))
    elif secrets.secret_named(key):
        findings.append(_finding("medium", "SECRET_NAMED_LITERAL", "args", key))


def _scan_args(argv, findings):
    """Arguments after the launcher. A flag named like a secret, or a secret shape, is a finding by flag or position."""
    pending = None
    pending_env = False
    for index, arg in enumerate(argv):
        if index == 0:
            continue
        text = str(arg)
        if pending_env:
            pending_env = False
            if "=" in text and not text.startswith("-"):
                _scan_env_assignment(text, findings)
                continue
        if pending is not None:
            flag, pending = pending, None
            if not text.startswith("-") and not secrets.is_reference(text):
                findings.append(_finding("medium", "SECRET_NAMED_LITERAL", "args", flag))
                continue
        if text in ("-e", "--env"):
            pending_env = True
            continue
        if text.startswith("--env=") and "=" in text[len("--env="):]:
            _scan_env_assignment(text[len("--env="):], findings)
            continue
        if text.startswith("-") and "=" in text:
            flag, _, value = text.partition("=")
            if secrets.shape_class(value):
                findings.append(_finding("high", "SECRET_SHAPED_LITERAL", "args", flag.lstrip("-"),
                                         secrets.shape_class(value)))
            elif secrets.secret_named(flag) and value and not secrets.is_reference(value):
                findings.append(_finding("medium", "SECRET_NAMED_LITERAL", "args", flag.lstrip("-")))
            continue
        if text.startswith("-"):
            if secrets.secret_named(text):
                pending = text.lstrip("-")
            continue
        if secrets.shape_class(text):
            findings.append(_finding("high", "SECRET_SHAPED_LITERAL", "args", f"args[{index}]", secrets.shape_class(text)))


def _launcher(argv):
    if not argv:
        return ""
    name = posixpath.basename(str(argv[0]).replace("\\", "/")).lower()
    for suffix in (".exe", ".cmd", ".bat"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
    return name


def _first_positional(args, value_flags=()):
    skip = False
    for arg in args:
        if skip:
            skip = False
            continue
        if arg in value_flags:
            skip = True
            continue
        if arg.startswith("-"):
            continue
        return arg
    return None


def _package_arg(argv, subcommands, from_flags):
    """The package or image argument after the runner's own subcommand tokens and flags, else None."""
    rest = list(argv[1:])
    if subcommands:
        # Match an exact ordered subcommand sequence when multi-token (e.g. "uv tool run"),
        # or any one alias token when single-choice runners pass alternatives (e.g. pnpm "dlx"|"exec").
        matched = False
        if len(subcommands) > 1 and subcommands[0] in ("tool",):
            pos = 0
            temp = rest
            all_ok = True
            for token in subcommands:
                if token in temp:
                    pos = temp.index(token) + 1
                    temp = temp[pos:]
                else:
                    all_ok = False
                    break
            if all_ok:
                rest = temp
                matched = True
        else:
            for token in subcommands:
                if token in rest:
                    rest = rest[rest.index(token) + 1:]
                    matched = True
                    break
        if not matched:
            return None
    for index, arg in enumerate(rest):
        if arg in from_flags and index + 1 < len(rest):
            return rest[index + 1]
        if arg.startswith(tuple(f + "=" for f in from_flags)):
            return arg.split("=", 1)[1]
    return _first_positional(rest, value_flags=("--registry", "--cache", "--node-options", "-c", "--call"))


def _node_pin(spec):
    if spec.startswith(("./", "../", "/", "~", ".\\")) or re.match(r"^[A-Za-z]:[\\/]", spec):
        return None  # a local path is not a registry launch
    if spec.startswith(("git+", "http://", "https://", "github:", "gitlab:", "bitbucket:")):
        return None if GIT_SHA_FRAGMENT.search(spec) else ("url", "unpinned-url")
    if spec.startswith("@"):
        name, sep, version = spec[1:].partition("@")
        name = "@" + name
    else:
        name, sep, version = spec.partition("@")
    if not sep:
        return (name, "no-version")
    if version == "latest":
        return (name, "latest-tag")
    return None if EXACT_SEMVER.match(version) else (name, "range-or-tag")


def _python_pin(spec):
    if spec.startswith(("./", "../", "/", "~")):
        return None  # a local path is not a registry launch
    if "://" in spec:
        return None if GIT_SHA_FRAGMENT.search(spec) else ("url", "unpinned-url")
    name = re.split(r"[=<>!~@\[;]", spec, maxsplit=1)[0]
    exact = re.search(r"==\s*\d[\w.+-]*$", spec) or re.search(r"@\s*v?\d+\.\d+\.\d+", spec)
    if exact and "*" not in spec:
        return None
    if "==" not in spec and "@" not in spec:
        return (name, "no-version")
    return (name, "range-or-tag")


def _image_pin(image):
    if "@sha256:" in image:
        return None
    name = image.split("@", 1)[0]
    last = name.rsplit("/", 1)[-1]
    if ":" in last:
        name, _, tag = name.rpartition(":")
        return (name, "latest-tag") if tag == "latest" else (name, "tag-not-digest")
    return (name, "no-tag")


def _unpinned(argv, launcher, findings):
    pin = None
    if launcher in NODE_RUNNERS:
        if launcher in ("npm", "pnpm", "yarn", "bun") and not any(t in argv[1:] for t in NODE_RUNNERS[launcher]):
            return
        spec = _package_arg(argv, NODE_RUNNERS[launcher], ("-p", "--package"))
        pin = _node_pin(spec) if spec else None
    elif launcher in PY_RUNNERS:
        if PY_RUNNERS[launcher] and not any(t in argv[1:] for t in PY_RUNNERS[launcher]):
            return
        spec = _package_arg(argv, PY_RUNNERS[launcher], ("--from",))
        pin = _python_pin(spec) if spec else None
    elif launcher in CONTAINER_RUNNERS and "run" in argv[1:]:
        rest = argv[argv.index("run") + 1:]
        image = _first_positional(rest, value_flags=CONTAINER_VALUE_FLAGS)
        pin = _image_pin(image) if image else None
    if pin is None:
        return
    name, kind = pin
    severity = "low" if kind == "tag-not-digest" else "medium"
    if not SAFE_NAME.match(name):
        name = "UNPRINTABLE_NAME"
    findings.append(_finding(severity, "UNPINNED_LAUNCH", "command", name, kind))


def _shell_wrapped(argv, launcher, raw_command, findings):
    joined = " ".join(str(a) for a in argv)
    if launcher in SHELLS and any(str(a).lower() in SHELL_EXEC_FLAGS for a in argv[1:]):
        kind = "pipe-to-shell" if PIPE_TO_SHELL.search(joined) else "shell-c"
        findings.append(_finding("high" if kind == "pipe-to-shell" else "medium", "SHELL_WRAPPED", "command",
                                 launcher, kind))
    elif launcher not in SHELLS and isinstance(raw_command, str) and SHELL_META.search(raw_command):
        findings.append(_finding("medium", "SHELL_WRAPPED", "command", launcher, "shell-metacharacters"))


def _scan_url(url, findings):
    """Returns the host only (never userinfo, path or query), or None."""
    if secrets.is_reference(url):
        return "UNRESOLVED_REFERENCE"
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        _ = parts.port  # raises ValueError on a malformed port
    except ValueError:
        findings.append(_finding("low", "MALFORMED_URL", "url"))
        return None
    if parts.username is not None or parts.password is not None:
        password = parts.password or ""
        if password and not secrets.is_reference(password):
            findings.append(_finding("high", "SECRET_SHAPED_LITERAL", "url", "userinfo", "url_userinfo"))
    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        if value and secrets.secret_named(key) and not secrets.is_reference(value):
            findings.append(_finding("medium", "SECRET_NAMED_LITERAL", "url", key))
        elif secrets.shape_class(value):
            findings.append(_finding("high", "SECRET_SHAPED_LITERAL", "url", key, secrets.shape_class(value)))
    if not host and parts.scheme in ("http", "ws", "https", "wss"):
        findings.append(_finding("low", "MALFORMED_URL", "url"))
        return None
    if parts.scheme in ("http", "ws") and host not in LOOPBACK:
        findings.append(_finding("high", "REMOTE_NO_TLS", "url", detail=parts.scheme))
    return host or None


def _broad_env(entry, env, argv, findings):
    reasons = []
    if len(env) > ENV_BREADTH_THRESHOLD:
        reasons.append(f"env-count-{len(env)}")
    if "*" in {str(k) for k in env}:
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
    findings: list = []
    if not isinstance(entry, dict):
        row = _row(source, name, "mcp_server", tier, "unknown", "", None, False, 0, findings)
        findings.append(_finding("low", "MALFORMED_ENTRY", "entry", detail="not-an-object"))
        return row, findings
    command = entry.get("command")
    raw_args = entry.get("args")
    args = raw_args if isinstance(raw_args, list) else []
    if raw_args is not None and not isinstance(raw_args, list):
        findings.append(_finding("low", "MALFORMED_ENTRY", "args", detail="args-not-a-list"))
    argv: list = []
    if isinstance(command, str) and command.strip():
        if args:
            argv = [command] + [str(a) for a in args]
        else:
            try:
                argv = shlex.split(command)
            except ValueError:
                argv = command.split()
    elif isinstance(command, list):
        argv = [str(a) for a in command] + [str(a) for a in args]
    url = next((entry[k] for k in ("url", "serverUrl", "httpUrl") if isinstance(entry.get(k), str)), None)
    env = entry.get("env") if isinstance(entry.get("env"), dict) else {}
    headers = entry.get("headers") if isinstance(entry.get("headers"), dict) else {}
    launcher = _launcher(argv)
    host = None
    if url is not None:
        host = _scan_url(url, findings)
    references = _scan_pairs(env, "env", findings) + _scan_pairs(headers, "headers", findings)
    if argv:
        _scan_args(argv, findings)
        _shell_wrapped(argv, launcher, command, findings)
        _unpinned(argv, launcher, findings)
    _broad_env(entry, env, argv, findings)
    transport = "remote" if url is not None else ("stdio" if argv else "unknown")
    if transport == "unknown":
        findings.append(_finding("low", "MALFORMED_ENTRY", "entry", detail="no-command-or-url"))
    klass = "browser_connector" if BROWSER_RE.search(name) else "mcp_server"
    row = _row(source, name, klass, tier, transport, launcher, host, entry.get("disabled") is True,
               references, findings)
    row["env_keys"] = len(env)
    row["header_keys"] = len(headers)
    findings.sort(key=lambda f: (-SEVERITY_WEIGHT[f["severity"]], f["class"], f["location"], f.get("key", ""),
                                 f.get("detail", "")))
    return row, findings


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
        "owner": None,
    }
