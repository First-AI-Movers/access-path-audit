# access-path-audit

A read-only audit of the ways into your systems that your AI tooling configuration creates: MCP servers and
credentials. It reads **names and structure only**. It never reads, prints, stores or transmits a secret value.

Every installed MCP server, browser connector and token is another path in, and an unused one still holds access. This
tool answers three questions from files you point it at: what paths exist, which ones look riskiest to keep, and which
configurations carry a credential literal or a risky launch pattern.

## What it never does

- No network calls. No environment-variable reads. No provider API calls.
- No writes, except to the one file you name with `--output`.
- No secret value in any output. A value is classified by shape or by the name of its key, and only the **key name and
  the finding class** are reported. If any produced string still has a credential shape (for example a server
  *named* like a token), the whole report is refused (`SECRET_SHAPE_IN_OUTPUT`, exit 4) and nothing is printed.
- No host paths in the report: files are labelled by file name, and per-project blocks by position.
- It does not execute any server, resolve any `${VAR}` reference or contact any URL it finds.

## Install and run

Python 3.10 or newer, standard library only.

```bash
pip install .            # or run in place: PYTHONPATH=src python3 -m access_path_audit ...
access-path-audit --mcp .mcp.json --format markdown
access-path-audit --mcp ./configs/ --declarations ./declarations/ --tiers tiers.json --fail-on high
```

| Option | Meaning |
|---|---|
| `--mcp PATH` | An MCP config JSON file, or a directory of them (`*.json`, not recursive). Repeatable. |
| `--declarations PATH` | A credential declaration file or directory (schema below). Repeatable. |
| `--tiers FILE` | Optional JSON `{"server-name": "T0".."T3"}` rating your MCP servers. Unlisted servers are `UNRATED` and ranked as the widest, never as free. |
| `--format json\|markdown\|sarif` | Default `json`. `sarif` emits deterministic SARIF 2.1.0 for code-scanning tools. |
| `--today YYYY-MM-DD` | The as-of date, for reproducible output. Default: the system date. |
| `--top N` | Rows in the markdown ranking (default 10; must be at least 1). |
| `--fail-on none\|low\|medium\|high` | Exit 1 when a finding is at or above that severity. Default `none`. |
| `--output FILE` | Write the report atomically to this file instead of stdout. |
| `--version` | Print the tool version and exit 0. |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | The audit was built and written (and, with `--fail-on`, no finding reached the threshold). |
| 1 | `--fail-on` threshold reached. |
| 2 | Usage error (no input, bad date, `--top < 1`, unknown option). |
| 3 | A source is unreadable, too large (over 2 MiB), not JSON, or a declaration is refused. Never a partial pass. |
| 4 | The output itself carried a secret shape and was refused. |

## Inputs

**MCP configs.** The common JSON shapes are read: `mcpServers`, `mcp_servers`, `servers`, `mcp.servers`, and the
per-project `projects.*.mcpServers` blocks. Each server may carry `command`, `args`, `env`, `url` (or `serverUrl`,
`httpUrl`), `headers`, `disabled`, `envFile`, `inheritEnv`. A JSON file with no server block is counted and skipped.

**Credential declarations** (`access-path-declaration/v1`) describe a credential without holding it. One JSON object per
file:

```json
{
  "schema": "access-path-declaration/v1",
  "name": "ci-deploy-key",
  "class": "deploy_key",
  "tier": "write",
  "issuer": "git-host",
  "scope": "one repository",
  "owner": "platform-team",
  "rotated_at": "2025-06-01",
  "expires_at": "2027-06-01",
  "last_used_at": "2026-12-01"
}
```

`name` and `tier` (`none`, `read`, `write`, `production`, `admin`) are required; the rest are optional. A declaration
with a field named like a value (`value`, `secret`, `token`, `password`, `key`, ...) or a string with a credential shape
is **refused whole**, so the tool can never become a way to ingest a secret.

## Findings

| Class | Severity | Meaning |
|---|---|---|
| `SECRET_SHAPED_LITERAL` | high | A value in `env`, `headers`, `args` or a URL has a known credential shape (cloud key, token prefix, JWT, private key block, `Bearer` literal, URL password). |
| `SECRET_NAMED_LITERAL` | medium | A non-empty literal sits under a key named like a secret (`*_TOKEN`, `*_API_KEY`, `Authorization`, `--password`). A `${VAR}` reference is not a literal. |
| `HIGH_ENTROPY_LITERAL` | medium | A long random-looking string in `env` or `headers`. |
| `REMOTE_NO_TLS` | high | A `http://` or `ws://` URL to a non-loopback host. |
| `UNPINNED_LAUNCH` | medium (low for a tag-not-digest image) | `npx`/`bunx`/`pnpm dlx`/`uvx`/`pipx run`/`docker run` without an exact version or digest, including `@latest`. |
| `SHELL_WRAPPED` | medium (high for pipe-to-shell) | The server is started through `bash -c`, `cmd /c`, `pwsh -Command` or a command string with shell metacharacters. |
| `BROAD_ENV_PASSTHROUGH` | medium | More than 8 environment variables, an env file, a wildcard, or `inheritEnv`. |
| `MALFORMED_ENTRY`, `MALFORMED_URL` | low | The entry cannot be read as a server. |
| `ROTATION_UNDECLARED`, `EXPIRED_STILL_DECLARED`, `PRIVILEGED_LAST_USED_UNREAD` | low, medium, medium | Declaration hygiene. |

## How the ranking is honest

Rows are ranked by **privilege x age**. `LAST_USED_UNREAD` is the default state: no config file records when an access
path was last used, so the tool says so instead of guessing. When a declaration supplies `last_used_at` the basis is
`IDLE_DAYS`. Otherwise it falls back to rotation age, always labelled `ROTATION_AGE_PROXY`: an ordering aid for "justify or
retire", never a claim that the path is idle. Rows with no age evidence follow, ordered by privilege and finding count.

## Sample (synthetic)

Built from the files in `examples/` (all invented; the domains are reserved test names). Regenerate with:

```bash
PYTHONPATH=src python3 -m access_path_audit --mcp examples/mcp.json --declarations examples/declarations \
  --tiers examples/tiers.json --today 2026-12-24 --format markdown
```

Access-path audit as of 2026-12-24 (access-path-audit/v1); names, counts and finding classes only.

- access paths: 7; by class: api_token 1, browser_connector 1, deploy_key 1, mcp_server 4
- credentials by tier: admin 1, write 1
- MCP and browser surfaces by tier: T1 2, T2 2, T3 1
- findings: 7 (high 1, medium 5, low 1)
- last-used read: 0; `LAST_USED_UNREAD`: 7

Top 10 by privilege x age (basis shown; `ROTATION_AGE_PROXY` is not idleness):

| # | class | id | source | tier | privilege | age days | basis | findings |
|---|---|---|---|---|---|---|---|---|
| 1 | api_token | `cloud-admin-token` | cloud-admin-token.json | admin | 4 | 769 | ROTATION_AGE_PROXY | 1 |
| 2 | deploy_key | `ci-deploy-key` | ci-deploy-key.json | write | 2 | 571 | ROTATION_AGE_PROXY | 0 |
| 3 | browser_connector | `web-browser` | mcp.json | T3 | 4 | - | NO_AGE_EVIDENCE | 1 |
| 4 | mcp_server | `files` | mcp.json | T2 | 2 | - | NO_AGE_EVIDENCE | 2 |
| 5 | mcp_server | `ticket-bridge` | mcp.json | T2 | 2 | - | NO_AGE_EVIDENCE | 1 |
| 6 | mcp_server | `reports` | mcp.json | T1 | 1 | - | NO_AGE_EVIDENCE | 2 |
| 7 | mcp_server | `docs-search` | mcp.json | T1 | 1 | - | NO_AGE_EVIDENCE | 0 |

Findings (class and key name only; a value is never read into this report):

| severity | class | id | where | key | detail |
|---|---|---|---|---|---|
| high | REMOTE_NO_TLS | `ticket-bridge` | url | - | http |
| medium | BROAD_ENV_PASSTHROUGH | `files` | env | - | env-file-flag |
| medium | PRIVILEGED_LAST_USED_UNREAD | `cloud-admin-token` | declaration | - | admin |
| medium | SECRET_NAMED_LITERAL | `reports` | env | `REPORTS_API_KEY` | - |
| medium | SHELL_WRAPPED | `reports` | command | `bash` | shell-c |
| medium | UNPINNED_LAUNCH | `web-browser` | command | `example-browser-mcp` | latest-tag |
| low | UNPINNED_LAUNCH | `files` | command | `example/files-mcp` | tag-not-digest |

Unread sources: last-used time; provider-side permissions of each credential; live per-host MCP configuration beyond the files given

A test pins this section to the tool's real output, so it cannot drift.

## Run with Docker

```bash
docker build -t access-path-audit .
docker run --rm -v "$PWD:/data:ro" access-path-audit --mcp /data/mcp.json --format markdown
```

## Limits

- Heuristics, not proof. A clean report means no known pattern matched; it is not a guarantee that no secret is present.
- JSON only. TOML and YAML configs are not read; convert them or declare the servers in a JSON file.
- Shape detection covers common credential prefixes and is deliberately conservative to avoid echoing anything.
- Tiers for MCP servers are your own rating. The tool does not infer what a server can do.
- Static view of the files given: it does not know what is running, and it does not read provider-side permissions.

## Development

```bash
pip install pytest ruff
ruff check --select E9,F .
python -m pytest
```

CI (`.github/workflows/ci.yml`) runs both on Python 3.10 to 3.13. Each action in that workflow is pinned to a
full commit SHA, with its major tag kept as a comment.

## Licence and security

Apache License 2.0, see `LICENSE` and `NOTICE`. Report vulnerabilities as described in `SECURITY.md`.
