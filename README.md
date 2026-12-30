# access-path-audit

A read-only audit of the ways into your systems that your AI tooling configuration creates: MCP servers and
credentials. It reports **names and structure only**. It stores and transmits nothing, and it is built never to print a secret value.

Every installed MCP server, browser connector and token is another path in, and an unused one still holds access. This
tool answers three questions from files you point it at: what paths exist, which ones look riskiest to keep, and which
configurations carry a credential literal or a risky launch pattern.

## What it never does

- No network calls and no provider API calls. Its own code reads no environment variable (Python itself reads a few, for language and
  terminal width).
- No writes, except to the one file you name with `--output` (through a temporary file beside it, which stays only if the process is killed).
  **That file is replaced without asking. Never name your own settings file.** The tool refuses (exit 2) when that file is one of the files it reads.
- No secret value in the report. The tool does read each value, to see what shape it has, but it never prints, stores or transmits one.
  A value is classified by its shape or by the name of its key, and only the **key name and the
  finding class** are reported. A name that holds a stored credential, or looks random, is replaced by `NAME_WITHHELD`; this
  is a second net, and it works by comparing: only a value that the tool recognised as a credential is compared, not every word of an address. Another separator does not hide it (`ab-1_c` and `ab_1-c` are one), if it has at least 8 letters and digits. A stored credential of 4 or 5 characters, such as `ab-12`, counts in a name only where no letter or
  digit touches it, and a shorter one only when it is the whole name. A part of a name, which is what stands between two separators, or the whole name, hides the name too when it has at least 8 characters and a digit and is at least half of a stored credential: `WinterHorse937` beside `UniqueWinterHorse93742`. This catches the simple case only. An ordinary name can be hidden by this too, for example `CONTEXT7_API_KEY` when its value is the placeholder `YOUR_CONTEXT7_API_KEY`; the finding stays. If any produced
  string still has a known credential shape, the whole report is refused (`SECRET_SHAPE_IN_OUTPUT`, exit 4) and nothing is printed.
- No command word, argument or address is copied into the report, because each of them can be a password. The report names the
  position instead (`args[2]`, counted from 1 behind the program; words that `command` itself holds behind the program count too), the program only if it is a well-known launcher, and a host only as `remote`,
  `loopback` or `UNRESOLVED_REFERENCE`.
- When `env` or `headers` is written as a list, an item is reported by its position (`item[2]`), because one text holds the name and the value.
- What it does print: server names, the names of environment variables and headers, declaration names and file names, and next to them counts, ages in days, your own ratings and the date of the audit. These numbers, scores
  and the date are worked out by the tool; none of them is read out of a stored value. A password made of digits, such as `03-04`, `12` or `100000`, can be equal to one of them by chance; the report does not hide such a number. A password that is the same date as a `rotated_at` or `last_used_at` can be worked out from the age in days. The date of the audit comes from you or your clock, not from a file, so it is always shown, also when a stored password holds it: hiding it would tell exactly that. A password
  typed as such a *name* cannot always be recognised, so read a report before you share it. A piece of a password is shown when it is shorter than that, has letters only, has another letter or digit glued to it, such as `xWinterHorse937`, or is cut up by separators inside a longer name, such as `srv-winter-horse-937`.
- No host paths in the report: files are labelled by file name (in SARIF by the relative path that you typed), and per-project blocks by position.
- It does not execute any server, resolve any `${VAR}` reference or contact any URL it finds.

## Install and run

Python 3.10 or newer, standard library only.

Install into a virtual environment: current Ubuntu and Debian refuse `pip install` outside one. There, `python3 -m venv` needs the system package `python3-venv`.

```bash
python3 -m venv env
. env/bin/activate
pip install .            # in this folder only, without installing: PYTHONPATH=src python3 -m access_path_audit ...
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
| `--top N` | Rows in the markdown ranking (default 10). |
| `--fail-on none\|low\|medium\|high` | Exit 1 when a finding is at or above that severity. Default `none`. |
| `--output FILE` | Write the report atomically to this file instead of stdout. |
| `--version` | Print the tool version and exit 0. |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | The audit was built and written (and, with `--fail-on`, no finding reached the threshold). |
| 1 | `--fail-on` threshold reached, and nothing that could start a server was left unread. |
| 2 | Usage error (no input, bad date, unknown option). |
| 3 | A source is unreadable, too large (over 2 MiB), not JSON, or holds the same name twice in one block or a server block that is not an object; a folder has no JSON file; all inputs together hold no declaration and no MCP server (`NOTHING_TO_AUDIT`; other known sections are named behind it); the report cannot be written; a declaration is refused; or the tool failed. Never a partial pass. |
| 4 | The output itself carried a secret shape and was refused. |
| 5 | **Incomplete**: the report is written, but something that could start a server was not read. It takes the place of 0 and 1, with any `--fail-on`. |

Our checker for known exploited vulnerabilities (KEV) uses 4 for INCOMPLETE. Here 4 has meant "secret shape in the output" since 0.1.0, and a published code never
changes its meaning.

**The result by name.** Every report says it, so that a wrapper never has to interpret a number: `result` at the top of the JSON, `result` in
the SARIF run properties, and a `- result:` line in Markdown. It does not depend on `--fail-on`. A refusal (exit 2, 3 or 4) writes no report and
so has no name.

| `result` | Meaning |
|---|---|
| `INCOMPLETE` | Something that could start a server was not read. It takes precedence over the other two. |
| `FINDINGS` | At least one finding. |
| `CLEAN` | Every object that could start a server was read, except in the sections that the report names as "not MCP servers, not audited", and except objects whose `type` says that they are something else, and there is no finding. It says nothing about what the tool cannot see; read the limits below. |

## Inputs

**MCP configs.** The common JSON shapes are read: `mcpServers`, `mcp_servers`, `servers`, `mcp.servers` (a block `servers` inside a block `mcp`, and
the flat key `"mcp.servers"` of VS Code settings), the per-project `projects.*.mcpServers` blocks, Zed's `context_servers` (also with `command` as an object with `path`, `args` and `env`, which older
versions wrote) and opencode's `mcp.<name>` with `"type": "local"` or `"remote"`, `environment` and `enabled`. Each server may carry `command`, `args`, `env`, `url` (or `serverUrl`,
`httpUrl`), `headers`, `disabled`, `envFile`, `inheritEnv`. `env` and `headers` may be an object, a list of texts (`NAME=value`)
or a list of objects with `name` and `value`. A JSON file with no server block is counted and listed by label as not audited.

**What is not read is told.**

- Every object in the file, at any depth, with a key `command`, `url`, `serverUrl` or `httpUrl` (in upper or lower case letters, with any
  value that is not empty) that was not read as a server makes the run `INCOMPLETE`, unless its `type` says it is something else (`command`,
  `prompt`, `agent`, `git`, `svn`, `hg`, `vcs`, `shell`, `process`). This includes a server entry whose start command or address the tool cannot
  read: an entry is read only with the exact spelling, so `"URL"` in a server entry is noticed and not read. It is named by file and position
  (`block[2]`), never by its key.
  The `env` and `headers` tables of a server are not such objects: their keys are names of variables.
- In an OpenAPI or Swagger file, an object whose only such key is `url` is an address of the API, not a server.
- **Sections that are not MCP servers.** Some sections at the top level of a file start or name other things, and their client's own documentation says so:
  hooks, language servers, formatters, tasks, a status line, an author's address. The tool counts what could start something in them and names the
  section in every format ("not MCP servers, not audited: formatter 1, hooks 2"), but it does **not audit** them, and they do not make the run `INCOMPLETE`.
  This is the whole list: `author`, `contributors`, `maintainers`, `bugs`, `funding`, `repository`, `license`, `licenses`; `contributes` (VS Code extension); `hooks`, `lspServers`, `monitors`,
  `statusLine`, `subagentStatusLine`, `fileSuggestion`, `footerLinksRegexes`, `sandbox`, `sshHostCommands`, `extraKnownMarketplaces`, `strictKnownMarketplaces`,
  `blockedMarketplaces`, `allowedMcpServers`, `deniedMcpServers` (Claude Code); `tasks`, `launch`, `configurations`, `inputs`, `json.schemas` (VS Code); `lsp`,
  `formatter`, `languages`, `agent_servers`, `granted_extension_capabilities`, `identities`, `enterprise` (Zed, opencode); and opencode's table of prompts
  `command` beside an `mcp` block. A block with the name of a server block (`mcpServers`, `servers`, ...) inside such a section makes the run
  `INCOMPLETE`. So does the same start command under any other name.
- So some files that are no MCP config still read `INCOMPLETE` beside one: a JSON schema with a property named `url` or `command`, a
  `marketplace.json` whose plugins come from an address, monitors written into the `experimental` section of a `plugin.json`, and a `tasks.json` that is only a list of tasks without a `type`.
- An item of `args`, of a command list, of `env` or of `headers` that is not a text or a number is `MALFORMED_ENTRY`; it is never read as text. `true`, `false` and `null` as the
  value of a name in `env` or `headers` are passed over.
- Two entries of one file with one name are both listed, the second with `:block-2` behind its source. Entries of `projects` have `:project-1` and so on instead.
- A field of a server entry that the tool does not read (`cwd`, `oauth`, `timeout`, `settings`, ...) is counted (`unread_fields`). That does not
  make the run incomplete.
- A folder entry that is not a `*.json` file, subfolders included, is counted (`folder_entries_ignored`). A subfolder named `*.json` ends the run with exit 3.

**Values inside values.** The search for secrets also looks inside the following. The checks for unpinned launches and for addresses without encryption are made
for a shell script that the server starts. Inside a JSON text, a query or a connection string an unpinned launch is not looked for, and an address without encryption is mostly missed. A shell script stored in `env` or `headers` is not read.

- a shell script (`bash -c`, `sh -ce`, `cmd /c`, `pwsh -Command` and the other spellings of that option), and the text behind `env -S` and `npx -c`: each command in it is read by itself. `$(...)`, backticks, `$1`, `$@` and `$env:X`
  count as references.
- a JSON text: texts that stand under a name like a secret's, or have a credential shape.
- the query of an address of any scheme (`https:`, `postgresql:`, ...), also in `env`, `headers` and `args`.
- a web address in the reading of Node and browsers as well: `http:/host` and `http:\\host` lead to `host`, and a `\` ends the name of the host. When one of
  the two readings leaves this machine without encryption, it is `REMOTE_NO_TLS`.
- a connection string such as `Server=db;Password=...`: its parts are `name=value`, and at least one name is a known one (`Server`, `Host`, `Data Source`,
  `Endpoint`, `Driver`, `User Id`, `Password`, ...). Behind a known name a part may also be one word or a remark (`#`, `--`, `//`); any other text ends the
  reading, because it is a program. A password in quotes or braces may hold a `;`.
- a default, `${VAR:-default}`: it is what is stored, also in an address. An exact version inside a default, such as `foo@${V:-1.2.3}`, is still reported as unpinned.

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

`name` and `tier` (`none`, `read`, `write`, `production`, `admin`) are required; the rest are optional. `name` has up to 121 letters, digits and `._:/@-`, no space, and starts with a letter or a digit. `issuer`, `scope`, `owner` and `notes` hold a text or a list of texts. A declaration
with an unknown field, a field named like a value (`value`, `secret`, `token`, `password`, `key`, ...) or a string with a credential shape
is **refused whole**, so the tool can never become a way to ingest a secret.

## Findings

| Class | Severity | Meaning |
|---|---|---|
| `SECRET_SHAPED_LITERAL` | high | A value in `env`, `headers`, `args` or a URL has a known credential shape (cloud key, token prefix, JWT, private key block, `Bearer` literal, URL password, also as the default of a reference). |
| `SECRET_NAMED_LITERAL` | medium | A non-empty literal sits under a key named like a secret (`*_TOKEN`, `*_API_KEY`, `Authorization`, `--password`), also inside a JSON text, a URL query or a shell script. A `${VAR}` reference is not a literal; the default in `${VAR:-default}` is. |
| `HIGH_ENTROPY_LITERAL` | medium | A random-looking string of 32 characters or more in `env` or `headers`, made of letters, digits and `+/_=-`. A string of hexadecimal digits only is not reported. |
| `REMOTE_NO_TLS` | high (medium in a setting) | A `http://` or `ws://` URL to another machine, in a URL field, as an argument (behind `NAME=` or `--name=` only when the name ends in one of the words below), in a shell script, or in a setting (`env`, or `NAME=value` before the command) whose name ends in `URL`, `URI`, `ENDPOINT`, `HOST`, `SERVER` or `ADDRESS`, also as the default of a reference. The names under which a container of Docker or Podman reaches its own host count as this machine. Left out are settings with `XMLNS` in the name or with a name that ends in `NAMESPACE_URI`, `NAMESPACE_URL`, `SCHEMA_URI` or `SCHEMA_URL`, and settings whose value is itself an `http://www.w3.org` address (without a port, and not as the default of a reference). |
| `UNPINNED_LAUNCH` | medium (low for a tag-not-digest image) | `npx`/`bunx`/`npm exec`/`pnpm dlx`/`uvx`/`pipx run`/`docker run` without an exact version or digest, including `@latest`. Not `pnpm exec`, which only runs what is installed already. A local path is no package, and a commit behind `#` pins only a git address. Every command of a shell script is checked, and what `env -S`, `npx -c` or a container starts. |
| `SHELL_WRAPPED` | medium (high for pipe-to-shell) | The server is started through `bash -c`, `cmd /c`, `pwsh -Command` or a command string with shell metacharacters. Pipe-to-shell is a pipe into a shell, `iex` or `Invoke-Expression`. |
| `BROAD_ENV_PASSTHROUGH` | medium | More than 8 names in `env`, 9 or more `-e NAME` without a value, an env file, the name `*`, or `inheritEnv`. |
| `MALFORMED_ENTRY`, `MALFORMED_URL` | low | The entry, an item of a list or an address cannot be read; also a `url` field that is empty, blank or no address (`scheme://...`; a text that starts with a reference is let be), and an address in the place of the program. |
| `ROTATION_UNDECLARED`, `EXPIRED_STILL_DECLARED`, `PRIVILEGED_LAST_USED_UNREAD` | low, medium, medium | Declaration hygiene. |

## How the ranking is honest

Rows are ranked by **privilege x age**; rows with a known last use come first, then rows with a rotation date. `LAST_USED_UNREAD` is the default state: no config file records when an access
path was last used, so the tool says so instead of guessing. When a declaration supplies `last_used_at` the basis is
`IDLE_DAYS`. Otherwise it falls back to rotation age, always labelled `ROTATION_AGE_PROXY`: an ordering aid for "justify or
retire", never a claim that the path is idle. Rows with no age evidence follow, ordered by privilege and by the findings, weighted by severity.

## Sample (synthetic)

Built from the files in `examples/` (all invented; the domains are reserved test names). Regenerate with:

```bash
PYTHONPATH=src python3 -m access_path_audit --mcp examples/mcp.json --declarations examples/declarations \
  --tiers examples/tiers.json --today 2026-12-24 --format markdown
```

Access-path audit as of 2026-12-24 (access-path-audit/v1); names, counts and finding classes only.

- result: FINDINGS
- access paths: 7; by class: api_token 1, browser_connector 1, deploy_key 1, mcp_server 4
- credentials by tier: admin 1, write 1
- MCP and browser surfaces by tier: T1 2, T2 2, T3 1
- findings: 7 (high 1, medium 5, low 1)
- last-used read: 0; `LAST_USED_UNREAD`: 7

Highest by privilege x age (basis shown; `ROTATION_AGE_PROXY` is not idleness):

| # | class | id | source | tier | privilege | age days | basis | findings |
|---|---|---|---|---|---|---|---|---|
| 1 | api_token | `cloud-admin-token` | `cloud-admin-token.json` | admin | 4 | 769 | ROTATION_AGE_PROXY | 1 |
| 2 | deploy_key | `ci-deploy-key` | `ci-deploy-key.json` | write | 2 | 571 | ROTATION_AGE_PROXY | 0 |
| 3 | browser_connector | `web-browser` | `mcp.json` | T3 | 4 | - | NO_AGE_EVIDENCE | 1 |
| 4 | mcp_server | `files` | `mcp.json` | T2 | 2 | - | NO_AGE_EVIDENCE | 2 |
| 5 | mcp_server | `ticket-bridge` | `mcp.json` | T2 | 2 | - | NO_AGE_EVIDENCE | 1 |
| 6 | mcp_server | `reports` | `mcp.json` | T1 | 1 | - | NO_AGE_EVIDENCE | 2 |
| 7 | mcp_server | `docs-search` | `mcp.json` | T1 | 1 | - | NO_AGE_EVIDENCE | 0 |

Findings (class and key name only; a value is never printed in this report):

| severity | class | id | where | key | detail |
|---|---|---|---|---|---|
| high | REMOTE_NO_TLS | `ticket-bridge` | url | - | http |
| medium | BROAD_ENV_PASSTHROUGH | `files` | env | - | env-file-flag |
| medium | PRIVILEGED_LAST_USED_UNREAD | `cloud-admin-token` | declaration | - | admin |
| medium | SECRET_NAMED_LITERAL | `reports` | env | `REPORTS_API_KEY` | - |
| medium | SHELL_WRAPPED | `reports` | command | `bash` | shell-c |
| medium | UNPINNED_LAUNCH | `web-browser` | command | `npx` | latest-tag |
| low | UNPINNED_LAUNCH | `files` | command | `docker` | tag-not-digest |

Unread sources: last-used time; provider-side permissions of each credential; live per-host MCP configuration beyond the files given

A test pins this section to the tool's real output, so it cannot drift.

## Run with Docker

```bash
docker build -t access-path-audit .
docker run --rm -v "$PWD:/data:ro" access-path-audit --mcp /data/mcp.json --format markdown
```

## Use it as a GitHub Action

```yaml
      - uses: OWNER/access-path-audit@FULL_40_CHARACTER_COMMIT_SHA # OWNER is the owner of this repository
        with:
          mcp-path: .mcp.json
          fail-on: high
          sarif-path: access-path-audit.sarif
```

Give paths relative to the repository root, so that code scanning opens the right file. The step fails on findings at or
above `fail-on` (default `high`), on an incomplete audit and on any run that the tool refuses. Outputs: `result` (`CLEAN`, `FINDINGS`, `INCOMPLETE` when a part of the input was not read, `SECRET_SHAPE_REFUSED` or
`ERROR`), `finding-count`, `high-count` and `report-path`. After an error the counts are empty, not
zero. The action needs Python 3.10 or later on the runner and
installs nothing. For GitLab, `templates/access-path-audit.yml` is a CI/CD component with the same settings.

Before the check starts, an older report or a link at a report path is removed. All reports are made first, must name the same result, and only
then go to their places, so a run that ends with `ERROR` leaves none behind, except an older one at a path that is refused. A report path that holds a `..` part, that leads through a linked folder of
the repository, that holds a backslash, that is a file the runner keeps for outputs or the job summary, or that is one of the files to check is refused. Such a file is never removed: if somebody links a checked
file, or its folder, to an older report, that report stays where it is, and the step ends with `ERROR`. So publish a report only when the step did not end with `ERROR`. An absolute report path is written where it says, also outside the repository. Do not put a
secret into a path: the output `report-path` and the log of the runner show it.
On GitLab only the JSON report is kept as an artifact; to keep the SARIF report as well, add its path to `artifacts: paths` of the job. A job that fails before the check starts, for example because the tool cannot be cloned, can still upload an older report that is committed at the report path.

## Limits

- A name that holds a piece of a password is not always recognised. Read a report before you share it.
- Heuristics, not proof. The tool knows a list of common forms; a credential or a launch written in another way is missed. A clean report means no known pattern matched; it is not a guarantee that no secret is present.
  Known misses: an option value that itself starts with `--`, a credential written percent-encoded as the user name of an address, output redirection (`> file`),
  `npm -p PACKAGE exec ...` (the program is taken for the package), and a program path in quotes when the arguments stand in `args`. In a command text above 100,000 characters quotes are not read.
- Credential shapes known: AWS access key IDs (`AKIA`, `ASIA`), GitHub, GitLab (`glpat-`), Slack (`xox`, then `a`, `b`, `p`, `r` or `s`, then `-`), Google (`AIza`),
  Stripe (`sk_`, `rk_`), npm, PyPI, SendGrid, DigitalOcean, Shopify (`shpat_`, `shpca_`, `shppa_`, `shpss_`), Linear (`lin_api_`), HashiCorp Vault (`hvs.`, `hvb.`),
  Telegram, keys that start with `sk-`, JWT, private key blocks, `Bearer`/`Basic` values and a password in an address. Any other token, also another kind of these
  vendors, is found only by the name it stands under, or, often, when it has 32 random characters or more, in `env` and `headers`; never when it has hexadecimal
  digits only.
- Shell scripts are read by simple rules, not as a shell reads them. Not read as commands: what stands inside `$(...)` or backticks, a command text given to
  `eval`, `busybox sh -c` or `docker exec`, `pwsh -EncodedCommand`, and a PowerShell setting such as `$env:API_KEY='...'`. A line of a here-document is read like a command.
- Inside a JSON text a number is not read (so that `maxTokens` is no finding). JSON with comments, YAML and encoded (such as base64) text are not
  opened, and at most four structures inside one another.
- A name decides alone: `tokenUrl` or `maxTokens` with a text value is reported as `SECRET_NAMED_LITERAL`.
- A Windows-relative path such as `.\tools\server` inside one command text (not in `args`) loses its backslashes and is reported as an unpinned package.
  A full Windows path behind `cmd /c` in one command text loses them too, and an unpinned launch there is missed.
- A package glued to the option (`cmd /cnpx ...`) is not judged; the launch itself is `SHELL_WRAPPED`.
- Behind a `docker run` option that the tool does not know, the next word and the one after it can both be judged, so an extra `UNPINNED_LAUNCH` is possible.
- JSON only. TOML and YAML configs are not read; convert them or declare the servers in a JSON file. JSON with comments or trailing commas
  (JSONC), which Zed and opencode accept, is refused as unreadable (exit 3).
- Outside the known places only the four keys above are noticed. Not noticed: a start line under another name (`cmd`, `run`, `executable`,
  `server_url`), an object whose `type` says it is something else, and a server inside a JSON text.
- Values in fields that are counted as not read are not scanned, also a literal `clientSecret` under `oauth` and Zed's extension `settings`.
  A password there, or in any other part that is neither audited, listed as a section nor told as not read, is not known to the tool, so it cannot withhold it from a name.
- `NAME=value` behind `docker run -e` or behind the program `env` counts as an argument, so the rules for settings do not apply there. `api_key={text}` in
  single braces is read as a placeholder in a JSON text and in the query of an address in `env`, `headers` or `args`.
- A file named only in an entry is not opened: a start script, an `envFile`, a `{file:...}` reference.
- A name in `--tiers` that matches no server has no effect; the server it was meant for stays `UNRATED`.
- A symbolic link to a file or folder is followed.
- A credential without a known shape is not recognised as the user name of an address, behind `#` in an address, as `-pPASSWORD` or
  `/password:VALUE`, behind an option such as `--auth`, `--pat`, `--key` or `-u user:PASSWORD`, among several settings in one argument that commas separate, or in a
  JDBC address without `?`, a JAAS line or a Redis string with commas. It is then no finding, and it is not withheld when it is typed again as a name.
  The same is true for `--header NAME VALUE` as two arguments, behind a bare word (`token VALUE`), in YAML text, and when another option stands
  between the name and the value.
- Tiers for MCP servers are your own rating. The tool does not infer what a server can do.
- SARIF names a file by the path you typed when that path is relative and stays below the current folder, so run it from the root of the
  repository. For an absolute path, or one with `..`, only the file name is written, and a code-scanning alert then does not open the
  right file. Every result points at line 1: the tool reads structure, not lines.
- Inside a repository you do not trust, use the installed command `access-path-audit`, never `python3 -m access_path_audit`. With `-m`,
  Python looks for modules in the current folder first, so a file such as `json.py` in that repository would run.
- Static view of the files given: it does not know what is running, and it does not read provider-side permissions.

## Development

In the virtual environment from above:

```bash
pip install pytest ruff
ruff check --select E9,F .
python -m pytest
```

CI (`.github/workflows/ci.yml`) runs both on Python 3.10 to 3.13. Each action in that workflow is pinned to a
full commit SHA, with its major tag kept as a comment.

The tests have no limit in seconds: they compare the reading time of a hard input with that of one half as long, on the same computer.
Tried on 30 December 2026 on small ARM boards, an NVIDIA Jetson Orin Nano and two Raspberry Pi 4 with 8 GB: the sample audit gives the
published result in 0.2 to 0.3 seconds with about 24 MiB of memory, and all 1,111 tests of version 1.0.2 pass, in 5 to 10 minutes.
(With 1.0.1, up to 6 tests failed there, all of them on a limit in seconds.)

## If you used version 0.1.0

Version 0.1.0 could print a password in its report when the password stood in the start command, for example as an option before the
package name (`npx --api-key VALUE package`) or as a setting before the command (`API_KEY=VALUE npx ...`). Version 0.1.1 fixes this.

1. Update to 0.1.1 or later.
2. Look through your old reports and change every password or key that appears in one.
3. Then delete the old reports, and every copy you shared.

## Licence and security

Apache License 2.0, see `LICENSE` and `NOTICE`. Report vulnerabilities as described in `SECURITY.md`.

## Your responsibility

This software is free and open source. You decide whether to install it. You are responsible for checking it first, and for the machines, accounts, data and AI agents you use it with. This applies to the whole code, to parts of it and to single lines, and also when an AI agent installs or runs it for you.

As far as the law allows, it comes "as is", without any warranty, and Hernani Holding B.V. and the contributors are not liable for damage from its use. The full terms are sections 7 and 8 of the Apache License 2.0 in `LICENSE`. This section explains them and does not change them.
